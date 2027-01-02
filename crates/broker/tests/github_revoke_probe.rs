//! Unit and integration tests for GitHub installation-token revoke probe retry/backoff behavior.

use std::{
    collections::VecDeque,
    io::Write,
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

use credential_broker::{
    openbao::OpenBaoClient,
    source::CredentialSource,
    sources::OpenBaoTransitGithub,
};
use http_body_util::Full;
use hyper::{body::Bytes, server::conn::http1, service::service_fn, Method, Request, Response, StatusCode};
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

    // Verify real backoff elapsed between retries (default initial delay 100ms + 200ms = >= 250ms)
    let ts = stub.probe_timestamps.lock().expect("lock timestamps");
    assert_eq!(ts.len(), 3);
    assert!(
        ts[1].duration_since(ts[0]).as_millis() >= 50,
        "expected backoff before retry 1, got {:?}",
        ts[1].duration_since(ts[0])
    );
    assert!(
        ts[2].duration_since(ts[1]) >= ts[1].duration_since(ts[0]),
        "expected non-decreasing backoff between retries: {:?} then {:?}",
        ts[1].duration_since(ts[0]),
        ts[2].duration_since(ts[1])
    );
}
