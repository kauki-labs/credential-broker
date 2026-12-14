//! Tests for OpenBao Kubernetes Auth, proactive token refresh, 403 retry,
//! custom CA, resolve host override, and mutually exclusive CLI args.

use std::{
    io::Write,
    net::SocketAddr,
    os::unix::fs::symlink,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use credential_broker::openbao::{read_k8s_jwt_file, OpenBaoAuth, OpenBaoClientBuilder};

// ============================================================================
// Fake OpenBao Server for Auth, Token Refresh, and 403 Retry
// ============================================================================

struct FakeOpenBaoAuthServer {
    pub addr: SocketAddr,
    pub login_count: Arc<AtomicUsize>,
    #[allow(dead_code)]
    pub kv_read_count: Arc<AtomicUsize>,
    pub simulate_403_once: Arc<Mutex<bool>>,
    pub simulate_403_for_token: Arc<Mutex<Option<String>>>,
    pub lease_duration_secs: Arc<AtomicUsize>,
    pub last_received_token: Arc<Mutex<Option<String>>>,
    pub last_received_jwt: Arc<Mutex<Option<String>>>,
    pub last_received_role: Arc<Mutex<Option<String>>>,
    pub fail_login: Arc<Mutex<bool>>,
    _shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

impl FakeOpenBaoAuthServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let login_count = Arc::new(AtomicUsize::new(0));
        let kv_read_count = Arc::new(AtomicUsize::new(0));
        let simulate_403_once = Arc::new(Mutex::new(false));
        let simulate_403_for_token: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let lease_duration_secs = Arc::new(AtomicUsize::new(60));
        let last_received_token = Arc::new(Mutex::new(None));
        let last_received_jwt = Arc::new(Mutex::new(None));
        let last_received_role = Arc::new(Mutex::new(None));
        let fail_login = Arc::new(Mutex::new(false));

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let lc = login_count.clone();
        let kvc = kv_read_count.clone();
        let s403 = simulate_403_once.clone();
        let s403_tok = simulate_403_for_token.clone();
        let lds = lease_duration_secs.clone();
        let lrt = last_received_token.clone();
        let lrj = last_received_jwt.clone();
        let lrr = last_received_role.clone();
        let fl = fail_login.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Ok((stream, _)) = listener.accept() => {
                        let io = TokioIo::new(stream);
                        let lc = lc.clone();
                        let kvc = kvc.clone();
                        let s403 = s403.clone();
                        let s403_tok = s403_tok.clone();
                        let lds = lds.clone();
                        let lrt = lrt.clone();
                        let lrj = lrj.clone();
                        let lrr = lrr.clone();
                        let fl = fl.clone();

                        tokio::spawn(async move {
                            let service = service_fn(move |req: Request<Incoming>| {
                                let lc = lc.clone();
                                let kvc = kvc.clone();
                                let s403 = s403.clone();
                                let s403_tok = s403_tok.clone();
                                let lds = lds.clone();
                                let lrt = lrt.clone();
                                let lrj = lrj.clone();
                                let lrr = lrr.clone();
                                let fl = fl.clone();

                                async move {
                                    let path = req.uri().path().to_string();
                                    let method = req.method().clone();

                                    // 1. K8s Login endpoint: POST /v1/auth/kubernetes/login
                                    if method == Method::POST && path == "/v1/auth/kubernetes/login" {
                                        if *fl.lock().unwrap() {
                                            return Ok::<_, hyper::Error>(Response::builder()
                                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                                .body(Full::new(Bytes::from(r#"{"errors":["internal backend error"]}"#)))
                                                .unwrap());
                                        }

                                        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                                        let json_body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                                        let jwt = json_body.get("jwt").and_then(|v| v.as_str()).map(|s| s.to_string());
                                        let role = json_body.get("role").and_then(|v| v.as_str()).map(|s| s.to_string());

                                        *lrj.lock().unwrap() = jwt;
                                        *lrr.lock().unwrap() = role;

                                        let count = lc.fetch_add(1, Ordering::SeqCst) + 1;
                                        let token = format!("k8s-client-token-{}", count);
                                        let duration = lds.load(Ordering::SeqCst);

                                        let resp_body = json!({
                                            "auth": {
                                                "client_token": token,
                                                "lease_duration": duration,
                                                "renewable": true,
                                                "policies": ["default", "broker"]
                                            }
                                        });

                                        return Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .header("Content-Type", "application/json")
                                            .body(Full::new(Bytes::from(resp_body.to_string())))
                                            .unwrap());
                                    }

                                    // 2. KV read: GET /v1/secret/data/test
                                    if method == Method::GET && path == "/v1/secret/data/test" {
                                        let token = req.headers().get("X-Vault-Token").and_then(|v| v.to_str().ok()).map(|s| s.to_string());
                                        *lrt.lock().unwrap() = token.clone();

                                        let mut s403_guard = s403.lock().unwrap();
                                        if *s403_guard {
                                            *s403_guard = false;
                                            return Ok(Response::builder()
                                                .status(StatusCode::FORBIDDEN)
                                                .header("Content-Type", "application/json")
                                                .body(Full::new(Bytes::from(r#"{"errors":["permission denied"]}"#)))
                                                .unwrap());
                                        }

                                        let s403_token_guard = s403_tok.lock().unwrap();
                                        if let Some(target_token) = s403_token_guard.as_ref() {
                                            if token.as_deref() == Some(target_token.as_str()) {
                                                return Ok(Response::builder()
                                                    .status(StatusCode::FORBIDDEN)
                                                    .header("Content-Type", "application/json")
                                                    .body(Full::new(Bytes::from(r#"{"errors":["permission denied for token"]}"#)))
                                                    .unwrap());
                                            }
                                        }

                                        kvc.fetch_add(1, Ordering::SeqCst);
                                        let resp_body = json!({
                                            "data": {
                                                "data": {
                                                    "secret_value": "hello-world"
                                                }
                                            }
                                        });

                                        return Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .header("Content-Type", "application/json")
                                            .body(Full::new(Bytes::from(resp_body.to_string())))
                                            .unwrap());
                                    }

                                    Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from("not found")))
                                        .unwrap())
                                }
                            });

                            let _ = http1::Builder::new().serve_connection(io, service).await;
                        });
                    }
                    _ = &mut shutdown_rx => {
                        break;
                    }
                }
            }
        });

        Self {
            addr,
            login_count,
            kv_read_count,
            simulate_403_once,
            simulate_403_for_token,
            lease_duration_secs,
            last_received_token,
            last_received_jwt,
            last_received_role,
            fail_login,
            _shutdown_tx: shutdown_tx,
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test]
async fn test_k8s_auth_login_and_proactive_refresh() {
    let server = FakeOpenBaoAuthServer::start().await;
    server.lease_duration_secs.store(2, Ordering::SeqCst); // 2 second lease duration

    let temp = TempDir::new().unwrap();
    let jwt_path = temp.path().join("token");
    std::fs::write(&jwt_path, "projected-service-account-token").unwrap();

    let client = OpenBaoClientBuilder::new(format!("http://{}", server.addr))
        .with_auth(OpenBaoAuth::Kubernetes {
            jwt_file: jwt_path.clone(),
            role: "credential-broker-role".to_string(),
            mount: "kubernetes".to_string(),
        })
        .build()
        .await
        .expect("initial login succeeds");

    // 1. Initial login happened at build time
    assert_eq!(server.login_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        server.last_received_jwt.lock().unwrap().as_deref(),
        Some("projected-service-account-token")
    );
    assert_eq!(
        server.last_received_role.lock().unwrap().as_deref(),
        Some("credential-broker-role")
    );

    // 2. Perform a request before 60% lease duration (0s < 1.2s)
    let data = client.kv_read("secret", "test").await.unwrap().unwrap();
    assert_eq!(data["secret_value"], "hello-world");
    assert_eq!(server.login_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        server.last_received_token.lock().unwrap().as_deref(),
        Some("k8s-client-token-1")
    );

    // 3. Sleep past 60% of lease duration (1.3s > 1.2s)
    tokio::time::sleep(Duration::from_millis(1300)).await;

    // 4. Next request proactively refreshes token
    let data2 = client.kv_read("secret", "test").await.unwrap().unwrap();
    assert_eq!(data2["secret_value"], "hello-world");
    assert_eq!(
        server.login_count.load(Ordering::SeqCst),
        2,
        "must proactively re-login at 60% lease duration"
    );
    assert_eq!(
        server.last_received_token.lock().unwrap().as_deref(),
        Some("k8s-client-token-2")
    );
}

#[tokio::test]
async fn test_k8s_auth_403_relogin_retry() {
    let server = FakeOpenBaoAuthServer::start().await;
    server.lease_duration_secs.store(3600, Ordering::SeqCst);

    let temp = TempDir::new().unwrap();
    let jwt_path = temp.path().join("token");
    std::fs::write(&jwt_path, "k8s-jwt-data").unwrap();

    let client = OpenBaoClientBuilder::new(format!("http://{}", server.addr))
        .with_auth(OpenBaoAuth::Kubernetes {
            jwt_file: jwt_path.clone(),
            role: "broker-role".to_string(),
            mount: "kubernetes".to_string(),
        })
        .build()
        .await
        .expect("build succeeds");

    assert_eq!(server.login_count.load(Ordering::SeqCst), 1);

    // Tell server to return 403 on next KV read
    *server.simulate_403_once.lock().unwrap() = true;

    // Client should catch 403, re-login to get new token, and retry successfully
    let data = client.kv_read("secret", "test").await.unwrap().unwrap();
    assert_eq!(data["secret_value"], "hello-world");
    assert_eq!(
        server.login_count.load(Ordering::SeqCst),
        2,
        "must re-login after 403"
    );
    assert_eq!(
        server.last_received_token.lock().unwrap().as_deref(),
        Some("k8s-client-token-2")
    );
}

#[tokio::test]
async fn test_token_file_403_reload_retry() {
    let server = FakeOpenBaoAuthServer::start().await;

    let temp = TempDir::new().unwrap();
    let token_path = temp.path().join("token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&token_path)
            .unwrap();
        f.write_all(b"initial-token").unwrap();
    }

    let client = OpenBaoClientBuilder::new(format!("http://{}", server.addr))
        .with_auth(OpenBaoAuth::TokenFile(token_path.clone()))
        .build()
        .await
        .expect("build succeeds");

    // First request works
    let data = client.kv_read("secret", "test").await.unwrap().unwrap();
    assert_eq!(data["secret_value"], "hello-world");
    assert_eq!(
        server.last_received_token.lock().unwrap().as_deref(),
        Some("initial-token")
    );

    // Update token file on disk
    std::fs::write(&token_path, "rotated-token").unwrap();

    // Trigger 403 once
    *server.simulate_403_once.lock().unwrap() = true;

    // Next request catches 403, reloads token file from disk, and retries successfully
    let data2 = client.kv_read("secret", "test").await.unwrap().unwrap();
    assert_eq!(data2["secret_value"], "hello-world");
    assert_eq!(
        server.last_received_token.lock().unwrap().as_deref(),
        Some("rotated-token")
    );
}

#[tokio::test]
async fn test_k8s_auth_failure_scrubs_jwt_and_token() {
    let server = FakeOpenBaoAuthServer::start().await;
    *server.fail_login.lock().unwrap() = true;

    let temp = TempDir::new().unwrap();
    let jwt_path = temp.path().join("token");
    let secret_jwt = "SUPER_SECRET_K8S_JWT_987654321";
    std::fs::write(&jwt_path, secret_jwt).unwrap();

    let err = OpenBaoClientBuilder::new(format!("http://{}", server.addr))
        .with_auth(OpenBaoAuth::Kubernetes {
            jwt_file: jwt_path.clone(),
            role: "broker-role".to_string(),
            mount: "kubernetes".to_string(),
        })
        .build()
        .await
        .unwrap_err();

    let err_str = format!("{}", err);
    let debug_str = format!("{:?}", err);
    assert!(
        !err_str.contains(secret_jwt),
        "error display must not leak JWT: {}",
        err_str
    );
    assert!(
        !debug_str.contains(secret_jwt),
        "error debug must not leak JWT: {}",
        debug_str
    );
}

#[tokio::test]
async fn test_read_k8s_jwt_file_symlink_allowed_and_size_capped() {
    let temp = TempDir::new().unwrap();
    let real_jwt = temp.path().join("real_jwt");
    std::fs::write(&real_jwt, "valid-k8s-jwt-content").unwrap();

    // Symlink (matching Kubernetes projected volume behaviour)
    let sym_jwt = temp.path().join("sym_jwt");
    symlink(&real_jwt, &sym_jwt).unwrap();

    let read_jwt = read_k8s_jwt_file(&sym_jwt).expect("symlinks must be accepted for k8s jwt");
    assert_eq!(read_jwt.as_str(), "valid-k8s-jwt-content");

    // Empty file rejected
    let empty_file = temp.path().join("empty");
    std::fs::write(&empty_file, "").unwrap();
    assert!(read_k8s_jwt_file(&empty_file).is_err());

    // File > 64 KiB rejected
    let oversized_file = temp.path().join("oversized");
    let oversized_data = vec![b'a'; 65537];
    std::fs::write(&oversized_file, &oversized_data).unwrap();
    let err = read_k8s_jwt_file(&oversized_file).unwrap_err();
    assert!(
        format!("{}", err).contains("exceeds 64 KiB"),
        "expected size cap error: {}",
        err
    );
}

#[tokio::test]
async fn test_resolve_host_override_with_logical_hostname() {
    let server = FakeOpenBaoAuthServer::start().await;
    let port = server.addr.port();

    // Logical hostname that does not resolve in public DNS
    let logical_base = format!("http://openbao.apps.int.kauki.xyz:{}", port);

    let client = OpenBaoClientBuilder::new(logical_base)
        .with_auth(OpenBaoAuth::Token(Zeroizing::new("test-token".to_string())))
        .with_resolve_host("127.0.0.1".to_string())
        .build()
        .await
        .expect("client build");

    let data = client.kv_read("secret", "test").await.unwrap().unwrap();
    assert_eq!(data["secret_value"], "hello-world");
}

#[test]
fn test_cli_mutually_exclusive_token_file_and_k8s_jwt() {
    use clap::Parser;
    use credential_broker::cli::Args;

    let res = Args::try_parse_from([
        "credential-broker",
        "--policy",
        "policy.json",
        "--tls-cert",
        "cert.pem",
        "--tls-key",
        "key.pem",
        "--client-ca",
        "ca.pem",
        "--audit-log",
        "audit.jsonl",
        "--openbao-addr",
        "http://127.0.0.1:8200",
        "--openbao-token-file",
        "/path/to/token",
        "--openbao-k8s-jwt-file",
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
        "--openbao-k8s-role",
        "broker",
    ]);

    if let Ok(args) = res {
        assert!(
            args.validate().is_err(),
            "both token-file and k8s-jwt-file must be rejected by validation"
        );
    }
}

#[tokio::test]
async fn test_concurrent_403_k8s_auth_deduplication() {
    let server = FakeOpenBaoAuthServer::start().await;
    server.lease_duration_secs.store(3600, Ordering::SeqCst);

    let temp = TempDir::new().unwrap();
    let jwt_path = temp.path().join("token");
    std::fs::write(&jwt_path, "k8s-jwt-data").unwrap();

    let client = Arc::new(
        OpenBaoClientBuilder::new(format!("http://{}", server.addr))
            .with_auth(OpenBaoAuth::Kubernetes {
                jwt_file: jwt_path.clone(),
                role: "broker-role".to_string(),
                mount: "kubernetes".to_string(),
            })
            .build()
            .await
            .expect("build succeeds"),
    );

    // Initial startup login
    assert_eq!(server.login_count.load(Ordering::SeqCst), 1);

    // Invalidate the initial token ("k8s-client-token-1") on the server side so any requests
    // presenting it will receive a 403.
    *server.simulate_403_for_token.lock().unwrap() = Some("k8s-client-token-1".to_string());

    // Launch 10 concurrent requests simultaneously.
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            client.kv_read("secret", "test").await
        }));
    }

    for task in tasks {
        let res = task.await.expect("task join");
        assert!(
            res.is_ok(),
            "concurrent request should succeed after 403 refresh: {:?}",
            res
        );
        let data = res.unwrap().unwrap();
        assert_eq!(data["secret_value"], "hello-world");
    }

    // Exactly 2 logins total: 1 at startup + 1 for the deduplicated concurrent 403 recovery.
    assert_eq!(
        server.login_count.load(Ordering::SeqCst),
        2,
        "concurrent 403s must be deduplicated to a single login, avoiding a login storm"
    );
}
