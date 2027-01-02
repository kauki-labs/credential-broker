//! Acceptance tests for issue #43:
//! 1. Propagation lag recovery through the broker server (`revoked_total`, `lockouts_total`, lease state).
//! 2. Persistent 200 exhaustion through the broker server (lockout, `lockouts_total`, WARN log with
//!    attempt count and zero token bytes).
//! 3. Bounded total wall time around the probe loop verified under a paused Tokio clock.
//! 4. Fail-closed 503 + ERROR log when `is_runner_locked` fails on `POST /v1/leases`.
//! 5. Default backoff schedule in the 5-10s production propagation window.
#![allow(clippy::await_holding_lock)]

use std::{
    collections::VecDeque,
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, OnceLock,
    },
    time::Duration,
};

use credential_broker::{
    audit::MemoryAuditSink,
    openbao::OpenBaoClient,
    policy::{Denied, Policy, PolicyError},
    server::{serve, TlsMaterial},
    source::{
        BoxFuture, CredentialSource, InMemoryLeaseStore, LeaseRecord, LeaseStore, MintedLease,
        SourceError, SourceRegistry, StoreError, SupersedeClaim,
    },
    sources::{OpenBaoTransitGithub, RevokeProbeBackoff},
};
use http_body_util::Full;
use hyper::{
    body::Bytes, server::conn::http1, service::service_fn, Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    ClientConfig, RootCertStore,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsConnector;

const PILOT: &str = "spiffe://kauki.xyz/runner/pilot";

fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

static CAPTURED: OnceLock<Arc<Mutex<Vec<String>>>> = OnceLock::new();

struct LogCapture(Arc<Mutex<Vec<String>>>);
struct TextVisitor(String);

impl tracing::field::Visit for TextVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={:?}", field.name(), value));
    }
}

impl tracing::Subscriber for LogCapture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = TextVisitor(format!(
            "[{}] {}",
            event.metadata().level(),
            event.metadata().name()
        ));
        event.record(&mut visitor);
        self.0.lock().expect("log lock").push(visitor.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn capture_logs() -> Arc<Mutex<Vec<String>>> {
    let logs = CAPTURED.get_or_init(|| {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let _ = tracing::subscriber::set_global_default(LogCapture(Arc::clone(&logs)));
        logs
    });
    logs.lock().expect("log lock").clear();
    Arc::clone(logs)
}

struct Ca {
    cert: Certificate,
    key: KeyPair,
}

impl Ca {
    fn new(name: &str) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("self sign");
        Self { cert, key }
    }

    fn leaf(&self, san_uri: Option<&str>, san_dns: Option<&str>, server: bool) -> (String, String) {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name = DistinguishedName::new();
        params.extended_key_usages = vec![if server {
            ExtendedKeyUsagePurpose::ServerAuth
        } else {
            ExtendedKeyUsagePurpose::ClientAuth
        }];
        if let Some(uri) = san_uri {
            params
                .subject_alt_names
                .push(SanType::URI(uri.to_string().try_into().expect("uri")));
        }
        if let Some(dns) = san_dns {
            params
                .subject_alt_names
                .push(SanType::DnsName(dns.to_string().try_into().expect("dns")));
        }
        let key = KeyPair::generate().expect("key");
        let cert = params.signed_by(&key, &self.cert, &self.key).expect("sign");
        (cert.pem(), key.serialize_pem())
    }
}

struct ProbeStep {
    status: StatusCode,
    body: &'static str,
    response_delay: Duration,
}

impl ProbeStep {
    fn immediate(status: StatusCode, body: &'static str) -> Self {
        Self {
            status,
            body,
            response_delay: Duration::ZERO,
        }
    }

    fn delayed(status: StatusCode, body: &'static str, response_delay: Duration) -> Self {
        Self {
            status,
            body,
            response_delay,
        }
    }
}

struct StubGithubServer {
    addr: SocketAddr,
    delete_count: Arc<AtomicUsize>,
    probe_count: Arc<AtomicUsize>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl StubGithubServer {
    async fn start(steps: Vec<ProbeStep>, default_step: ProbeStep) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub github");
        let addr = listener.local_addr().expect("local_addr");
        let delete_count = Arc::new(AtomicUsize::new(0));
        let probe_count = Arc::new(AtomicUsize::new(0));
        let queue = Arc::new(Mutex::new(VecDeque::from(steps)));
        let fallback = Arc::new(default_step);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let delete_c = delete_count.clone();
        let probe_c = probe_count.clone();
        let queue_c = queue.clone();
        let fallback_c = fallback.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Ok((stream, _)) = listener.accept() => {
                        let io = TokioIo::new(stream);
                        let delete_c = delete_c.clone();
                        let probe_c = probe_c.clone();
                        let queue_c = queue_c.clone();
                        let fallback_c = fallback_c.clone();
                        tokio::spawn(async move {
                            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let delete_c = delete_c.clone();
                                let probe_c = probe_c.clone();
                                let queue_c = queue_c.clone();
                                let fallback_c = fallback_c.clone();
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
                                        let (status, body, delay) = match queue_c
                                            .lock()
                                            .expect("queue lock")
                                            .pop_front()
                                        {
                                            Some(step) => {
                                                (step.status, step.body, step.response_delay)
                                            }
                                            None => (
                                                fallback_c.status,
                                                fallback_c.body,
                                                fallback_c.response_delay,
                                            ),
                                        };
                                        if !delay.is_zero() {
                                            tokio::time::sleep(delay).await;
                                        }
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
            shutdown_tx: Some(shutdown_tx),
        }
    }
}

impl Drop for StubGithubServer {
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

struct BrokerClient {
    addr: SocketAddr,
    server_ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

impl BrokerClient {
    async fn raw_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> io::Result<(u16, String)> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(self.server_ca_pem.as_bytes()) {
            roots.add(cert.expect("ca cert")).expect("add ca");
        }
        let client_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(self.cert_pem.as_bytes())
                .map(|c| c.expect("client cert"))
                .collect();
        let client_key =
            PrivateKeyDer::from_pem_slice(self.key_pem.as_bytes()).expect("client key");
        let cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .expect("client cfg");
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(self.addr).await?;
        let name = ServerName::try_from("localhost").expect("server name");
        let mut tls = connector.connect(name, tcp).await?;

        let body_bytes = body.map(|v| v.to_string()).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_bytes}",
            body_bytes.len()
        );
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await?;
        let resp_str = String::from_utf8_lossy(&resp);
        let (head, body_part) = resp_str.split_once("\r\n\r\n").unwrap_or((&resp_str, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        Ok((status, body_part.to_string()))
    }

    async fn json_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> io::Result<(u16, Value)> {
        let (status, raw) = self.raw_request(method, path, body).await?;
        let val = if raw.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&raw).unwrap_or(Value::String(raw))
        };
        Ok((status, val))
    }

    async fn metric(&self, name: &str) -> u64 {
        let (status, body) = self
            .raw_request("GET", "/metrics", None)
            .await
            .expect("GET /metrics");
        assert_eq!(status, 200);
        body.lines()
            .find_map(|line| {
                line.strip_prefix(name)
                    .and_then(|rest| rest.trim().parse::<u64>().ok())
            })
            .unwrap_or_else(|| panic!("metric {name} not found in:\n{body}"))
    }
}

async fn start_broker(
    policy_json: &str,
    registry: SourceRegistry,
    store: Arc<dyn LeaseStore>,
) -> BrokerClient {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server_ca = Ca::new("test-server-ca");
    let runners_ca = Ca::new("test-runners-ca");
    let (server_cert, server_key) = server_ca.leaf(None, Some("localhost"), true);
    let (runner_cert, runner_key) = runners_ca.leaf(Some(PILOT), None, false);
    let tls = TlsMaterial {
        server_cert_pem: server_cert,
        server_key_pem: server_key,
        client_ca_pem: runners_ca.cert.pem(),
    };
    let policy = Policy::parse(policy_json).expect("parse policy");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let audit = Arc::new(MemoryAuditSink::new());
    tokio::spawn(async move {
        let _ = serve(listener, &tls, policy, registry, store, audit).await;
    });
    BrokerClient {
        addr,
        server_ca_pem: server_ca.cert.pem(),
        cert_pem: runner_cert,
        key_pem: runner_key,
    }
}

fn github_policy() -> &'static str {
    r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "api.github.com",
          "source": "github",
          "scope": { "repos": ["sandy"], "write": false },
          "max_ttl_secs": 3600
        }
      ]
    }"#
}

fn active_github_lease(lease_id: &str, token: &str) -> LeaseRecord {
    LeaseRecord {
        lease_id: lease_id.to_string(),
        spiffe_id: PILOT.to_string(),
        target: "api.github.com".to_string(),
        source: "github".to_string(),
        upstream_handle: Some(token.to_string()),
        revocable: true,
        expires_at: Some(4_102_444_800),
        revoked: false,
        run_id: Some("run-test-43".to_string()),
        profile: Some("claude".to_string()),
        superseding: false,
        superseding_since: None,
    }
}

/// Counting upstream used to verify that a lock-read store error never reaches `mint()`.
struct CountingSource {
    mint_count: Arc<AtomicUsize>,
}

impl CredentialSource for CountingSource {
    fn name(&self) -> &str {
        "counting"
    }
    fn validate_scope(&self, _: &Value) -> Result<(), PolicyError> {
        Ok(())
    }
    fn validate_narrowing(&self, rule_scope: &Value, _: Option<&Value>) -> Result<Value, Denied> {
        Ok(rule_scope.clone())
    }
    fn mint<'a>(&'a self, _: &'a Value, _: u64) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        Box::pin(async move {
            self.mint_count.fetch_add(1, Ordering::SeqCst);
            Ok(MintedLease {
                token: Some(zeroize::Zeroizing::new("tok".to_string())),
                expires_at: Some(4_102_444_800),
                upstream_handle: Some("tok".to_string()),
                revocable: false,
            })
        })
    }
    fn revoke<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async { Ok(()) })
    }
}

/// Store wrapper whose `is_runner_locked` always returns a backend error.
struct FailingLockReadStore {
    inner: InMemoryLeaseStore,
}

impl LeaseStore for FailingLockReadStore {
    fn put<'a>(&'a self, lease: LeaseRecord) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.put(lease)
    }
    fn get<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LeaseRecord>, StoreError>> {
        self.inner.get(lease_id)
    }
    fn mark_revoked<'a>(&'a self, lease_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.mark_revoked(lease_id)
    }
    fn claim_supersede<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<SupersedeClaim, StoreError>> {
        self.inner.claim_supersede(lease_id)
    }
    fn abort_supersede<'a>(
        &'a self,
        lease_id: &'a str,
        claim: u64,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.abort_supersede(lease_id, claim)
    }
    fn mark_runner_locked<'a>(
        &'a self,
        spiffe_id: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.mark_runner_locked(spiffe_id)
    }
    fn is_runner_locked<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async { Err(StoreError::Storage("openbao lockout read boom".into())) })
    }
}

#[test]
fn default_github_revoke_probe_schedule_should_cover_5_to_10_seconds() {
    let total = RevokeProbeBackoff::default().total_sleep();
    assert!(
        total >= Duration::from_secs(5) && total <= Duration::from_secs(10),
        "expected default total backoff in 5..=10s per #43, got {:?}",
        total
    );
}

#[tokio::test]
async fn server_release_should_increment_revoked_total_and_not_lock_when_probe_recovers() {
    let stub = StubGithubServer::start(
        vec![
            ProbeStep::immediate(StatusCode::OK, r#"{"total_count":1}"#),
            ProbeStep::immediate(StatusCode::OK, r#"{"total_count":1}"#),
            ProbeStep::immediate(StatusCode::UNAUTHORIZED, r#"{"message":"Bad credentials"}"#),
        ],
        ProbeStep::immediate(StatusCode::UNAUTHORIZED, r#"{"message":"Bad credentials"}"#),
    )
    .await;
    let (_dir, bao) = stub_openbao_client();
    let gh = Arc::new(
        OpenBaoTransitGithub::new(
            "123456",
            "7890",
            "transit",
            "github-app-key",
            format!("http://{}", stub.addr),
            bao,
        )
        .with_revoke_probe_backoff(RevokeProbeBackoff {
            max_attempts: std::num::NonZeroUsize::new(5).expect("non-zero"),
            initial_delay: Duration::from_millis(10),
            max_duration: Duration::from_secs(5),
        }),
    );

    let mut registry = SourceRegistry::new();
    registry.register(gh);
    let store = Arc::new(InMemoryLeaseStore::new());
    let lease_id = "lease-00000000000000000000000000000001";
    store
        .put(active_github_lease(lease_id, "ghs_recover_token"))
        .await
        .expect("put lease");

    let client = start_broker(github_policy(), registry, store.clone()).await;
    let (status, _) = client
        .json_request("DELETE", &format!("/v1/leases/{lease_id}"), None)
        .await
        .expect("DELETE lease");
    assert_eq!(status, 204);

    assert_eq!(stub.delete_count.load(Ordering::SeqCst), 1);
    assert_eq!(stub.probe_count.load(Ordering::SeqCst), 3);
    assert!(!store.is_runner_locked(PILOT).await.expect("lock check"));
    let rec = store
        .get(lease_id)
        .await
        .expect("get lease")
        .expect("lease exists");
    assert!(rec.revoked, "lease must be marked revoked");
    assert_eq!(client.metric("credbroker_leases_revoked_total").await, 1);
    assert_eq!(client.metric("credbroker_lockouts_total").await, 0);

    let (get_status, _) = client
        .json_request("GET", &format!("/v1/leases/{lease_id}"), None)
        .await
        .expect("GET lease");
    assert_eq!(get_status, 410);
}

#[tokio::test]
async fn server_release_should_lock_runner_increment_lockouts_and_warn_with_attempt_count_and_no_token(
) {
    let _serial = serial();
    let logs = capture_logs();
    let secret_token = "ghs_sentinel_warn_log_secret_99";

    let stub = StubGithubServer::start(
        vec![],
        ProbeStep::immediate(StatusCode::OK, r#"{"total_count":1}"#),
    )
    .await;
    let (_dir, bao) = stub_openbao_client();
    let gh = Arc::new(
        OpenBaoTransitGithub::new(
            "123456",
            "7890",
            "transit",
            "github-app-key",
            format!("http://{}", stub.addr),
            bao,
        )
        .with_revoke_probe_backoff(RevokeProbeBackoff {
            max_attempts: std::num::NonZeroUsize::new(4).expect("non-zero"),
            initial_delay: Duration::from_millis(5),
            max_duration: Duration::from_secs(5),
        }),
    );

    let mut registry = SourceRegistry::new();
    registry.register(gh);
    let store = Arc::new(InMemoryLeaseStore::new());
    let lease_id = "lease-00000000000000000000000000000002";
    store
        .put(active_github_lease(lease_id, secret_token))
        .await
        .expect("put lease");

    let client = start_broker(github_policy(), registry, store.clone()).await;
    let (status, resp) = client
        .json_request("DELETE", &format!("/v1/leases/{lease_id}"), None)
        .await
        .expect("DELETE lease");
    assert_eq!(status, 502);
    assert_eq!(resp["error"], "revoke-failed");

    assert_eq!(stub.probe_count.load(Ordering::SeqCst), 4);
    assert!(store.is_runner_locked(PILOT).await.expect("lock check"));
    let rec = store
        .get(lease_id)
        .await
        .expect("get lease")
        .expect("lease exists");
    assert!(!rec.revoked, "failed revoke must not mark lease revoked");
    assert_eq!(client.metric("credbroker_leases_revoked_total").await, 0);
    assert_eq!(client.metric("credbroker_lockouts_total").await, 1);

    let all_logs = logs.lock().expect("log lock").join("\n");
    let warn_line = all_logs
        .lines()
        .find(|l| l.contains("[WARN]") && l.contains("upstream revoke failed - locking runner"))
        .unwrap_or_else(|| panic!("expected WARN lockout line in logs:\n{all_logs}"));
    assert!(
        warn_line.contains("4 attempts"),
        "expected attempt count in WARN line, got: {warn_line}"
    );
    assert!(
        !all_logs.contains(secret_token),
        "raw token leaked into logs:\n{all_logs}"
    );
}

#[tokio::test]
async fn mint_should_fail_closed_with_503_and_error_log_when_lockout_store_read_errors() {
    let _serial = serial();
    let logs = capture_logs();

    let mint_count = Arc::new(AtomicUsize::new(0));
    let mut registry = SourceRegistry::new();
    registry.register(Arc::new(CountingSource {
        mint_count: mint_count.clone(),
    }));
    let store = Arc::new(FailingLockReadStore {
        inner: InMemoryLeaseStore::new(),
    });
    let policy = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "api.github.com",
          "source": "counting",
          "scope": {},
          "max_ttl_secs": 3600
        }
      ]
    }"#;

    let client = start_broker(policy, registry, store).await;
    let (status, resp) = client
        .json_request(
            "POST",
            "/v1/leases",
            Some(&json!({ "target": "api.github.com" })),
        )
        .await
        .expect("POST /v1/leases");

    assert_eq!(
        status, 503,
        "expected 503 Service Unavailable, got {resp:?}"
    );
    assert_eq!(resp["error"], "store-failed");
    assert_eq!(
        mint_count.load(Ordering::SeqCst),
        0,
        "upstream mint must not run when lockout check fails"
    );

    let all_logs = logs.lock().expect("log lock").join("\n");
    assert!(
        all_logs
            .lines()
            .any(|l| l.contains("[ERROR]") && l.contains("openbao lockout read boom")),
        "expected ERROR log on lockout read failure, got:\n{all_logs}"
    );
}

#[tokio::test]
async fn github_revoke_probe_should_enforce_wall_time_deadline_over_real_http() {
    // Each probe hangs 250ms before answering 200 OK; 6 attempts would take >1.5s without
    // the single overall probe deadline, so a 350ms max_duration must cancel in-flight HTTP.
    let stub = StubGithubServer::start(
        vec![],
        ProbeStep::delayed(
            StatusCode::OK,
            r#"{"total_count":1}"#,
            Duration::from_millis(250),
        ),
    )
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
        max_attempts: std::num::NonZeroUsize::new(6).expect("non-zero"),
        initial_delay: Duration::from_millis(20),
        max_duration: Duration::from_millis(350),
    });

    let started = std::time::Instant::now();
    let result = source.revoke("ghs_slow_http_probe").await;
    let elapsed = started.elapsed();

    match result {
        Err(SourceError::Upstream(msg)) => {
            assert!(
                msg.contains("timed out") && msg.contains("deadline"),
                "expected deadline timeout error, got: {msg}"
            );
        }
        other => panic!("expected deadline timeout error, got {:?}", other),
    }
    assert!(
        elapsed < Duration::from_millis(900),
        "wall-time deadline did not bound slow HTTP probes (elapsed {:?})",
        elapsed
    );
}
