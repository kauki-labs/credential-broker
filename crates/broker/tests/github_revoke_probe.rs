//! Unit and integration tests for GitHub installation-token revoke probe retry/backoff behavior.

use std::{
    collections::VecDeque,
    io::Write,
    net::SocketAddr,
    num::NonZeroUsize,
    os::unix::fs::OpenOptionsExt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use clap::Parser;
use credential_broker::{
    cli::Args,
    openbao::OpenBaoClient,
    source::{CredentialSource, SourceError},
    sources::{OpenBaoTransitGithub, RevokeProbeBackoff},
};
use http_body_util::Full;
use hyper::{
    body::Bytes, server::conn::http1, service::service_fn, Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use tempfile::TempDir;
use tokio::net::TcpListener;

struct StubGithubProbeServer {
    addr: SocketAddr,
    delete_count: Arc<AtomicUsize>,
    probe_count: Arc<AtomicUsize>,
    probe_timestamps: Arc<Mutex<Vec<Instant>>>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl StubGithubProbeServer {
    async fn start(probe_responses: Vec<(StatusCode, &'static str)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub github probe server");
        let addr = listener.local_addr().expect("local_addr");

        let delete_count = Arc::new(AtomicUsize::new(0));
        let probe_count = Arc::new(AtomicUsize::new(0));
        let probe_timestamps = Arc::new(Mutex::new(Vec::new()));
        let queue = Arc::new(Mutex::new(VecDeque::from(probe_responses)));

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let delete_c = delete_count.clone();
        let probe_c = probe_count.clone();
        let ts_c = probe_timestamps.clone();
        let queue_c = queue.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Ok((stream, _)) = listener.accept() => {
                        let io = TokioIo::new(stream);
                        let delete_c = delete_c.clone();
                        let probe_c = probe_c.clone();
                        let ts_c = ts_c.clone();
                        let queue_c = queue_c.clone();

                        tokio::spawn(async move {
                            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let delete_c = delete_c.clone();
                                let probe_c = probe_c.clone();
                                let ts_c = ts_c.clone();
                                let queue_c = queue_c.clone();
                                async move {
                                    let method = req.method().clone();
                                    let path = req.uri().path().to_string();

                                    if method == Method::DELETE && path == "/installation/token" {
                                        delete_c.fetch_add(1, Ordering::SeqCst);
                                        return Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(StatusCode::NO_CONTENT)
                                                .body(Full::new(Bytes::default()))
                                                .expect("response"),
                                        );
                                    }

                                    if method == Method::GET && path == "/installation/repositories" {
                                        probe_c.fetch_add(1, Ordering::SeqCst);
                                        ts_c.lock().expect("lock timestamps").push(Instant::now());
                                        let (status, body) = queue_c
                                            .lock()
                                            .expect("lock queue")
                                            .pop_front()
                                            .unwrap_or((StatusCode::OK, r#"{"total_count":1}"#));
                                        return Ok(Response::builder()
                                            .status(status)
                                            .body(Full::new(Bytes::from_static(body.as_bytes())))
                                            .expect("response"));
                                    }

                                    Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::default()))
                                        .expect("response"))
                                }
                            });
                            let _ = http1::Builder::new().serve_connection(io, service).await;
                        });
                    }
                    _ = &mut shutdown_rx => break,
                }
            }
        });

        Self {
            addr,
            delete_count,
            probe_count,
            probe_timestamps,
            shutdown_tx: Some(shutdown_tx),
        }
    }
}

impl Drop for StubGithubProbeServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn stub_openbao_client() -> (TempDir, Arc<OpenBaoClient>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().expect("tempdir");
    let token_path = dir.path().join("bao.token");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&token_path)
        .expect("create token file");
    f.write_all(b"stub-token-unused-by-revoke\n")
        .expect("write token");
    let client = Arc::new(
        OpenBaoClient::from_token_file("http://127.0.0.1:1", &token_path)
            .expect("stub openbao client"),
    );
    (dir, client)
}

#[tokio::test]
async fn github_revoke_probe_should_succeed_when_propagation_lags_before_401() {
    let stub = StubGithubProbeServer::start(vec![
        (StatusCode::OK, r#"{"total_count":1}"#),
        (StatusCode::OK, r#"{"total_count":1}"#),
        (StatusCode::UNAUTHORIZED, r#"{"message":"Bad credentials"}"#),
    ])
    .await;
    let (_dir, bao) = stub_openbao_client();
    let source = OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-app-key",
        format!("http://{}", stub.addr),
        bao,
    );

    let result = source.revoke("ghs_test_propagation_lag_token").await;
    assert!(
        result.is_ok(),
        "expected revoke to succeed once propagation clears, got: {:?}",
        result
    );
    assert_eq!(stub.delete_count.load(Ordering::SeqCst), 1);
    assert_eq!(stub.probe_count.load(Ordering::SeqCst), 3);

    // Verify real backoff elapsed between retries (default initial delay 250ms then 500ms)
    let ts = stub.probe_timestamps.lock().expect("lock timestamps");
    assert_eq!(ts.len(), 3);
    assert!(
        ts[1].duration_since(ts[0]) >= Duration::from_millis(150),
        "expected backoff before retry 1, got {:?}",
        ts[1].duration_since(ts[0])
    );
    assert!(
        ts[2].duration_since(ts[1]) >= Duration::from_millis(350),
        "expected doubled backoff before retry 2, got {:?}",
        ts[2].duration_since(ts[1])
    );
}

#[tokio::test]
async fn github_revoke_probe_should_succeed_immediately_on_first_401() {
    let stub = StubGithubProbeServer::start(vec![(
        StatusCode::UNAUTHORIZED,
        r#"{"message":"Bad credentials"}"#,
    )])
    .await;
    let (_dir, bao) = stub_openbao_client();
    let source = OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-app-key",
        format!("http://{}", stub.addr),
        bao,
    )
    .with_revoke_probe_backoff(RevokeProbeBackoff {
        max_attempts: NonZeroUsize::new(6).expect("non-zero"),
        initial_delay: Duration::from_secs(5),
        max_duration: Duration::from_secs(10),
    });

    let started = Instant::now();
    let result = source.revoke("ghs_immediate_401").await;
    assert!(result.is_ok(), "expected Ok(()), got {:?}", result);
    assert_eq!(stub.probe_count.load(Ordering::SeqCst), 1);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "happy-path 401 should not sleep, elapsed {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn github_revoke_probe_should_fail_closed_after_exhausting_attempts_without_trailing_sleep() {
    let stub = StubGithubProbeServer::start(vec![
        (StatusCode::OK, r#"{"total_count":1}"#),
        (StatusCode::OK, r#"{"total_count":1}"#),
        (StatusCode::OK, r#"{"total_count":1}"#),
    ])
    .await;
    let (_dir, bao) = stub_openbao_client();
    let source = OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-app-key",
        format!("http://{}", stub.addr),
        bao,
    )
    .with_revoke_probe_backoff(RevokeProbeBackoff {
        max_attempts: NonZeroUsize::new(3).expect("non-zero"),
        // Delays between attempts: 50ms + 100ms = 150ms. A buggy trailing 200ms sleep would exceed 150ms after the last probe.
        initial_delay: Duration::from_millis(50),
        max_duration: Duration::from_secs(5),
    });

    let result = source.revoke("ghs_still_active_token").await;
    match result {
        Err(SourceError::Upstream(msg)) => {
            assert_eq!(
                msg,
                "revoke probe failed after 3 attempts: token still valid"
            );
        }
        other => panic!(
            "expected Upstream(\"revoke probe failed after 3 attempts: token still valid\"), got {:?}",
            other
        ),
    }
    assert_eq!(stub.delete_count.load(Ordering::SeqCst), 1);
    assert_eq!(stub.probe_count.load(Ordering::SeqCst), 3);

    let last_probe_at = *stub
        .probe_timestamps
        .lock()
        .expect("lock timestamps")
        .last()
        .expect("at least one probe");
    assert!(
        last_probe_at.elapsed() < Duration::from_millis(150),
        "must not sleep after the final failed probe (elapsed {:?})",
        last_probe_at.elapsed()
    );
}

#[tokio::test]
async fn github_revoke_probe_should_fail_immediately_on_unexpected_status_and_scrub_token() {
    let secret_token = "ghs_secret_must_not_leak_in_error";
    let stub = StubGithubProbeServer::start(vec![
        (StatusCode::OK, r#"{"total_count":1}"#),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"message":"upstream boom for ghs_secret_must_not_leak_in_error"}"#,
        ),
        (StatusCode::UNAUTHORIZED, r#"{"message":"Bad credentials"}"#),
    ])
    .await;
    let (_dir, bao) = stub_openbao_client();
    let source = OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-app-key",
        format!("http://{}", stub.addr),
        bao,
    )
    .with_revoke_probe_backoff(RevokeProbeBackoff {
        max_attempts: NonZeroUsize::new(4).expect("non-zero"),
        initial_delay: Duration::from_millis(5),
        max_duration: Duration::from_secs(5),
    });

    let result = source.revoke(secret_token).await;
    match result {
        Err(SourceError::Upstream(msg)) => {
            assert!(
                msg.contains("revoke probe unexpected status 500") && msg.contains("attempt 2"),
                "unexpected error message: {}",
                msg
            );
            assert!(
                !msg.contains(secret_token),
                "error leaked raw token: {}",
                msg
            );
            assert!(
                msg.contains("[REDACTED]"),
                "expected redacted token marker: {}",
                msg
            );
        }
        other => panic!("expected Upstream unexpected status error, got {:?}", other),
    }
    assert_eq!(stub.probe_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn github_revoke_probe_should_run_single_probe_when_max_attempts_is_one() {
    let stub = StubGithubProbeServer::start(vec![
        (StatusCode::OK, r#"{"total_count":1}"#),
        (StatusCode::UNAUTHORIZED, r#"{"message":"Bad credentials"}"#),
    ])
    .await;
    let (_dir, bao) = stub_openbao_client();
    let source = OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-app-key",
        format!("http://{}", stub.addr),
        bao,
    )
    .with_revoke_probe_backoff(RevokeProbeBackoff {
        max_attempts: NonZeroUsize::new(1).expect("non-zero"),
        initial_delay: Duration::from_secs(5),
        max_duration: Duration::from_secs(10),
    });

    let started = Instant::now();
    let result = source.revoke("ghs_single_shot").await;
    match result {
        Err(SourceError::Upstream(msg)) => {
            assert_eq!(
                msg,
                "revoke probe failed after 1 attempt: token still valid"
            );
        }
        other => panic!("expected 1-attempt failure, got {:?}", other),
    }
    assert_eq!(stub.probe_count.load(Ordering::SeqCst), 1);
    assert!(started.elapsed() < Duration::from_secs(1));
}

fn base_cli_args(extra: &[&str]) -> Args {
    let mut argv = vec![
        "credential-broker",
        "--policy",
        "/tmp/policy.json",
        "--tls-cert",
        "/tmp/cert.pem",
        "--tls-key",
        "/tmp/key.pem",
        "--client-ca",
        "/tmp/ca.pem",
        "--audit-log",
        "/tmp/audit.jsonl",
    ];
    argv.extend_from_slice(extra);
    Args::try_parse_from(argv).expect("parse args")
}

#[test]
fn cli_args_should_validate_github_revoke_probe_bounds() {
    assert!(base_cli_args(&[]).validate().is_ok());
    assert!(base_cli_args(&[
        "--github-revoke-probe-attempts",
        "1",
        "--github-revoke-probe-initial-delay-ms",
        "0",
        "--github-revoke-probe-max-duration-ms",
        "1"
    ])
    .validate()
    .is_ok());
    // 2 attempts with 10s delay = 10s total sleep (exactly at default 10s max_duration).
    assert!(base_cli_args(&[
        "--github-revoke-probe-attempts",
        "2",
        "--github-revoke-probe-initial-delay-ms",
        "10000"
    ])
    .validate()
    .is_ok());
    // 10s is the maximum allowed overall probe deadline (leaving 5s for DELETE inside 15s drain).
    assert!(base_cli_args(&[
        "--github-revoke-probe-attempts",
        "2",
        "--github-revoke-probe-initial-delay-ms",
        "10000",
        "--github-revoke-probe-max-duration-ms",
        "10000"
    ])
    .validate()
    .is_ok());

    assert!(base_cli_args(&["--github-revoke-probe-attempts", "0"])
        .validate()
        .is_err());
    assert!(base_cli_args(&["--github-revoke-probe-attempts", "21"])
        .validate()
        .is_err());
    assert!(
        base_cli_args(&["--github-revoke-probe-max-duration-ms", "0"])
            .validate()
            .is_err()
    );
    assert!(
        base_cli_args(&["--github-revoke-probe-max-duration-ms", "10001"])
            .validate()
            .is_err()
    );
    // 20 attempts with 100ms delay would explode exponentially past max_duration.
    assert!(base_cli_args(&[
        "--github-revoke-probe-attempts",
        "20",
        "--github-revoke-probe-initial-delay-ms",
        "100"
    ])
    .validate()
    .is_err());
    assert!(
        base_cli_args(&["--github-revoke-probe-initial-delay-ms", "10001"])
            .validate()
            .is_err()
    );
}
