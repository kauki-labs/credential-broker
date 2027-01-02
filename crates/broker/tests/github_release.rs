//! Server-level release tests for the GitHub source (#43): a lease revoked through
//! `DELETE /v1/leases/{id}` against a scripted GitHub stub, plus the fail-closed mint lock check.
//!
//! No OpenBao: revoke never signs, and the leases are seeded straight into the store.

use std::{
    collections::VecDeque,
    io::{self, Write},
    net::SocketAddr,
    num::NonZeroUsize,
    os::unix::fs::OpenOptionsExt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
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
use serde_json::json;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsConnector;

const PILOT: &str = "spiffe://kauki.xyz/runner/pilot";

/// The mint policy points at `CountingSource`, so a mint that slips past the lock check shows.
const POLICY: &str = r#"{
  "rules": [
    {
      "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
      "target": "counting.internal",
      "source": "counting",
      "scope": {},
      "max_ttl_secs": 600
    }
  ]
}"#;

/// A short schedule (3 attempts, 5 ms then 10 ms) keeps the exhaustion tests fast.
fn fast_backoff() -> RevokeProbeBackoff {
    RevokeProbeBackoff {
        max_attempts: NonZeroUsize::new(3).expect("non-zero"),
        initial_delay: Duration::from_millis(5),
    }
}

// ----------------------------------------------------------------------------
// Certificates
// ----------------------------------------------------------------------------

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

    fn leaf(
        &self,
        san_uri: Option<&str>,
        san_dns: Option<&str>,
        usage: ExtendedKeyUsagePurpose,
    ) -> (String, String) {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name = DistinguishedName::new();
        params.extended_key_usages = vec![usage];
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

// ----------------------------------------------------------------------------
// Log capture (one global subscriber per test binary; filter lines by lease id)
// ----------------------------------------------------------------------------

static CAPTURED_LOGS: OnceLock<Arc<Mutex<Vec<String>>>> = OnceLock::new();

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
        let mut visitor = TextVisitor(event.metadata().level().to_string());
        event.record(&mut visitor);
        self.0.lock().unwrap().push(visitor.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn capture_logs() -> Arc<Mutex<Vec<String>>> {
    let logs = CAPTURED_LOGS.get_or_init(|| {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let _ = tracing::subscriber::set_global_default(LogCapture(Arc::clone(&logs)));
        logs
    });
    Arc::clone(logs)
}

// ----------------------------------------------------------------------------
// Scripted GitHub stub
// ----------------------------------------------------------------------------

/// Answers `DELETE /installation/token` with 204 and each probe with the next scripted status
/// (200 once the script runs out). Either endpoint can be made to stall.
struct GithubStub {
    addr: SocketAddr,
    delete_count: Arc<AtomicUsize>,
    probe_count: Arc<AtomicUsize>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl GithubStub {
    async fn start(probes: Vec<StatusCode>, delete_delay: Duration, probe_delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
        let addr = listener.local_addr().expect("addr");
        let delete_count = Arc::new(AtomicUsize::new(0));
        let probe_count = Arc::new(AtomicUsize::new(0));
        let script = Arc::new(Mutex::new(VecDeque::from(probes)));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let (deletes, probes_seen) = (delete_count.clone(), probe_count.clone());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Ok((stream, _)) = listener.accept() => {
                        let (deletes, probes_seen, script) =
                            (deletes.clone(), probes_seen.clone(), script.clone());
                        tokio::spawn(async move {
                            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let (deletes, probes_seen, script) =
                                    (deletes.clone(), probes_seen.clone(), script.clone());
                                async move {
                                    let path = req.uri().path();
                                    let status = if req.method() == Method::DELETE
                                        && path == "/installation/token"
                                    {
                                        deletes.fetch_add(1, Ordering::SeqCst);
                                        tokio::time::sleep(delete_delay).await;
                                        StatusCode::NO_CONTENT
                                    } else if req.method() == Method::GET
                                        && path == "/installation/repositories"
                                    {
                                        probes_seen.fetch_add(1, Ordering::SeqCst);
                                        tokio::time::sleep(probe_delay).await;
                                        script.lock().unwrap().pop_front().unwrap_or(StatusCode::OK)
                                    } else {
                                        StatusCode::NOT_FOUND
                                    };
                                    Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(status)
                                            .body(Full::new(Bytes::default()))
                                            .expect("response"),
                                    )
                                }
                            });
                            let _ = http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), service)
                                .await;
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

    fn source(&self, bao: Arc<OpenBaoClient>) -> OpenBaoTransitGithub {
        OpenBaoTransitGithub::new(
            "123456",
            "7890",
            "transit",
            "github-app-key",
            format!("http://{}", self.addr),
            bao,
        )
    }
}

impl Drop for GithubStub {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// An OpenBao client that is never reached: revoke does not sign.
fn unused_openbao() -> (TempDir, Arc<OpenBaoClient>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().expect("tempdir");
    let token_path = dir.path().join("bao.token");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&token_path)
        .expect("token file");
    f.write_all(b"unused\n").expect("write token");
    let client = OpenBaoClient::from_token_file("http://127.0.0.1:1", &token_path).expect("client");
    (dir, Arc::new(client))
}

// ----------------------------------------------------------------------------
// Counting mint source and a store whose lockout read fails
// ----------------------------------------------------------------------------

#[derive(Clone, Default)]
struct CountingSource {
    mints: Arc<AtomicUsize>,
}

impl CredentialSource for CountingSource {
    fn name(&self) -> &str {
        "counting"
    }
    fn validate_scope(&self, _scope: &serde_json::Value) -> Result<(), PolicyError> {
        Ok(())
    }
    fn validate_narrowing(
        &self,
        rule_scope: &serde_json::Value,
        _req: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Denied> {
        Ok(rule_scope.clone())
    }
    fn mint<'a>(
        &'a self,
        _scope: &'a serde_json::Value,
        _ttl: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        Box::pin(async move {
            self.mints.fetch_add(1, Ordering::SeqCst);
            Ok(MintedLease {
                token: Some(zeroize::Zeroizing::new("counting-credential".to_string())),
                expires_at: Some(2_000_000_000),
                upstream_handle: None,
                revocable: false,
            })
        })
    }
    fn revoke<'a>(&'a self, _handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move { Ok(()) })
    }
}

/// Delegates to an in-memory store, except that `is_runner_locked` always errors.
struct LockReadFails(InMemoryLeaseStore);

impl LeaseStore for LockReadFails {
    fn put<'a>(&'a self, lease: LeaseRecord) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.put(lease)
    }
    fn get<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LeaseRecord>, StoreError>> {
        self.0.get(lease_id)
    }
    fn mark_revoked<'a>(&'a self, lease_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.mark_revoked(lease_id)
    }
    fn claim_supersede<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<SupersedeClaim, StoreError>> {
        self.0.claim_supersede(lease_id)
    }
    fn abort_supersede<'a>(
        &'a self,
        lease_id: &'a str,
        claim: u64,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.abort_supersede(lease_id, claim)
    }
    fn mark_runner_locked<'a>(
        &'a self,
        spiffe_id: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.mark_runner_locked(spiffe_id)
    }
    fn is_runner_locked<'a>(
        &'a self,
        _spiffe_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async { Err(StoreError::Storage("injected lockout read failure".into())) })
    }
}

// ----------------------------------------------------------------------------
// Broker harness
// ----------------------------------------------------------------------------

struct Broker {
    addr: SocketAddr,
    server_ca_pem: String,
    client: (String, String),
    store: InMemoryLeaseStore,
    counting: CountingSource,
}

impl Broker {
    /// Serves over mTLS with `github` and the counting source; `store` backs the server and
    /// `memory` is the in-memory store behind it, for seeding and inspection.
    async fn start(
        github: OpenBaoTransitGithub,
        memory: InMemoryLeaseStore,
        store: Arc<dyn LeaseStore>,
    ) -> Self {
        let server_ca = Ca::new("server-ca");
        let runners_ca = Ca::new("runners-ca");
        let (server_cert_pem, server_key_pem) =
            server_ca.leaf(None, Some("localhost"), ExtendedKeyUsagePurpose::ServerAuth);
        let tls = TlsMaterial {
            server_cert_pem,
            server_key_pem,
            client_ca_pem: runners_ca.cert.pem(),
        };
        let counting = CountingSource::default();
        let mut registry = SourceRegistry::new();
        registry.register(Arc::new(github));
        registry.register(Arc::new(counting.clone()));
        let policy = Policy::parse(POLICY).expect("policy");
        registry.validate_policy(&policy).expect("validate policy");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let audit = Arc::new(MemoryAuditSink::new());
        tokio::spawn(async move {
            let _ = serve(listener, &tls, policy, registry, store, audit).await;
        });

        Self {
            addr,
            server_ca_pem: server_ca.cert.pem(),
            client: runners_ca.leaf(Some(PILOT), None, ExtendedKeyUsagePurpose::ClientAuth),
            store: memory,
            counting,
        }
    }

    async fn with_memory_store(github: OpenBaoTransitGithub) -> Self {
        let memory = InMemoryLeaseStore::new();
        Self::start(github, memory.clone(), Arc::new(memory)).await
    }

    /// Seeds a live GitHub lease owned by the pilot runner; its upstream handle is `token`.
    async fn seed_github_lease(&self, lease_id: &str, token: &str) {
        self.store
            .put(LeaseRecord {
                lease_id: lease_id.to_string(),
                spiffe_id: PILOT.to_string(),
                target: "api.github.com".to_string(),
                source: "github".to_string(),
                upstream_handle: Some(token.to_string()),
                expires_at: Some(2_000_000_000),
                revocable: true,
                revoked: false,
                profile: None,
                run_id: None,
                superseding: false,
                superseding_since: None,
            })
            .await
            .expect("seed lease");
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> io::Result<(u16, String)> {
        let mut roots = RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(self.server_ca_pem.as_bytes()) {
            roots.add(ca.expect("ca pem")).expect("root");
        }
        let (cert_pem, key_pem) = &self.client;
        let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|e| io::Error::other(e.to_string()))?;
        let config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| io::Error::other(e.to_string()))?
                .with_root_certificates(roots)
                .with_client_auth_cert(chain, key)
                .map_err(|e| io::Error::other(e.to_string()))?;

        let tcp = TcpStream::connect(self.addr).await?;
        let domain = ServerName::try_from("localhost".to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect(domain, tcp)
            .await?;

        let body_bytes = body.map(|v| v.to_string().into_bytes()).unwrap_or_default();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body_bytes.len()
        );
        tls.write_all(head.as_bytes()).await?;
        tls.write_all(&body_bytes).await?;
        tls.flush().await?;

        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).await?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (header, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = header
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(500);
        Ok((status, body.to_string()))
    }

    async fn metric(&self, name: &str) -> u64 {
        let (status, body) = self
            .request("GET", "/metrics", None)
            .await
            .expect("metrics");
        assert_eq!(status, 200);
        body.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.trim().parse().ok())
            .unwrap_or_else(|| panic!("metric {name} missing"))
    }

    async fn lease_revoked(&self, lease_id: &str) -> bool {
        self.store
            .get(lease_id)
            .await
            .expect("get")
            .expect("lease present")
            .revoked
    }

    async fn pilot_locked(&self) -> bool {
        self.store.is_runner_locked(PILOT).await.expect("lock read")
    }
}

fn lines_with(logs: &Arc<Mutex<Vec<String>>>, needle: &str) -> Vec<String> {
    logs.lock()
        .unwrap()
        .iter()
        .filter(|l| l.contains(needle))
        .cloned()
        .collect()
}

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

/// Issue #43 test 1: the probe is still accepted twice after the DELETE, then refused.
#[tokio::test]
async fn release_should_mark_revoked_without_lockout_when_probe_turns_401_on_third_attempt() {
    let stub = GithubStub::start(
        vec![StatusCode::OK, StatusCode::OK, StatusCode::UNAUTHORIZED],
        Duration::ZERO,
        Duration::ZERO,
    )
    .await;
    let (_dir, bao) = unused_openbao();
    let broker = Broker::with_memory_store(stub.source(bao)).await;
    broker
        .seed_github_lease("lease-t1", "ghs_release_t1_token")
        .await;

    let (status, body) = broker
        .request("DELETE", "/v1/leases/lease-t1", None)
        .await
        .expect("delete");

    assert_eq!(status, 204, "{body}");
    assert_eq!(stub.delete_count.load(Ordering::SeqCst), 1);
    assert_eq!(stub.probe_count.load(Ordering::SeqCst), 3);
    assert!(broker.lease_revoked("lease-t1").await);
    assert!(!broker.pilot_locked().await);
    assert_eq!(broker.metric("credbroker_leases_revoked_total").await, 1);
    assert_eq!(broker.metric("credbroker_lockouts_total").await, 0);
}

/// Issue #43 tests 2 and 4: a token still accepted after the bound locks the runner, and the
/// WARN line carries the attempt count but never the token.
#[tokio::test]
async fn release_should_lock_runner_and_log_attempts_when_probe_stays_200_past_bound() {
    let logs = capture_logs();
    let token = "ghs_release_t2_token_must_not_be_logged";
    let stub = GithubStub::start(vec![], Duration::ZERO, Duration::ZERO).await;
    let (_dir, bao) = unused_openbao();
    let broker =
        Broker::with_memory_store(stub.source(bao).with_revoke_probe_backoff(fast_backoff())).await;
    broker.seed_github_lease("lease-t2", token).await;

    let (status, body) = broker
        .request("DELETE", "/v1/leases/lease-t2", None)
        .await
        .expect("delete");

    assert_eq!(status, 502, "{body}");
    assert_eq!(stub.probe_count.load(Ordering::SeqCst), 3);
    assert!(!broker.lease_revoked("lease-t2").await);
    assert!(broker.pilot_locked().await);
    assert_eq!(broker.metric("credbroker_lockouts_total").await, 1);
    assert_eq!(broker.metric("credbroker_leases_revoked_total").await, 0);

    let warns = lines_with(&logs, "lease-t2");
    let warn = warns
        .iter()
        .find(|l| l.starts_with("WARN") && l.contains("locking runner"))
        .unwrap_or_else(|| panic!("no lockout WARN for lease-t2 in {warns:?}"));
    assert!(
        warn.contains("after 3 attempts"),
        "attempt count missing: {warn}"
    );
    for line in logs.lock().unwrap().iter() {
        assert!(!line.contains(token), "log line carries the token: {line}");
    }
}

/// A probe that errors mid-retry locks the runner, and the WARN names the attempt it failed on.
#[tokio::test]
async fn release_should_lock_runner_and_log_attempt_when_probe_errors_after_a_retry() {
    let logs = capture_logs();
    let stub = GithubStub::start(
        vec![StatusCode::OK, StatusCode::INTERNAL_SERVER_ERROR],
        Duration::ZERO,
        Duration::ZERO,
    )
    .await;
    let (_dir, bao) = unused_openbao();
    let broker =
        Broker::with_memory_store(stub.source(bao).with_revoke_probe_backoff(fast_backoff())).await;
    broker
        .seed_github_lease("lease-probe-error", "ghs_release_t2e_token")
        .await;

    let (status, body) = broker
        .request("DELETE", "/v1/leases/lease-probe-error", None)
        .await
        .expect("delete");

    assert_eq!(status, 502, "{body}");
    assert_eq!(stub.probe_count.load(Ordering::SeqCst), 2);
    assert!(broker.pilot_locked().await);
    let warns = lines_with(&logs, "lease-probe-error");
    let warn = warns
        .iter()
        .find(|l| l.starts_with("WARN") && l.contains("locking runner"))
        .unwrap_or_else(|| panic!("no lockout WARN for lease-probe-error in {warns:?}"));
    assert!(
        warn.contains("on probe attempt 2"),
        "attempt count missing: {warn}"
    );
}

/// A stalled upstream must not stretch the release past the revoke deadline, and hitting the
/// deadline fails closed. The stall (30 s) outlasts reqwest's own 10 s timeout, so only the
/// deadline can answer inside the 3 s guard.
async fn assert_stalled_upstream_locks_within_deadline(
    lease_id: &str,
    delete_delay: Duration,
    probe_delay: Duration,
) {
    let stub = GithubStub::start(vec![], delete_delay, probe_delay).await;
    let (_dir, bao) = unused_openbao();
    let github = stub
        .source(bao)
        .with_revoke_probe_backoff(fast_backoff())
        .with_revoke_deadline(Duration::from_millis(300));
    let broker = Broker::with_memory_store(github).await;
    broker
        .seed_github_lease(lease_id, "ghs_release_stall_token")
        .await;

    let (status, body) = tokio::time::timeout(
        Duration::from_secs(3),
        broker.request("DELETE", &format!("/v1/leases/{lease_id}"), None),
    )
    .await
    .expect("release must finish within the revoke deadline, not the upstream stall")
    .expect("delete");

    assert_eq!(status, 502, "{body}");
    assert!(!broker.lease_revoked(lease_id).await);
    assert!(broker.pilot_locked().await);
    assert_eq!(broker.metric("credbroker_lockouts_total").await, 1);
}

#[tokio::test]
async fn release_should_lock_runner_at_deadline_when_delete_stalls() {
    assert_stalled_upstream_locks_within_deadline(
        "lease-stall-delete",
        Duration::from_secs(30),
        Duration::ZERO,
    )
    .await;
}

#[tokio::test]
async fn release_should_lock_runner_at_deadline_when_probe_stalls() {
    assert_stalled_upstream_locks_within_deadline(
        "lease-stall-probe",
        Duration::ZERO,
        Duration::from_secs(30),
    )
    .await;
}

/// Issue #43 test 5: an unreadable lockout record refuses the mint (fail closed) and logs it.
#[tokio::test]
async fn mint_should_refuse_with_503_and_log_when_lockout_read_errors() {
    let logs = capture_logs();
    let stub = GithubStub::start(vec![], Duration::ZERO, Duration::ZERO).await;
    let (_dir, bao) = unused_openbao();
    let memory = InMemoryLeaseStore::new();
    let broker = Broker::start(
        stub.source(bao),
        memory.clone(),
        Arc::new(LockReadFails(memory)),
    )
    .await;

    let (status, body) = broker
        .request(
            "POST",
            "/v1/leases",
            Some(&json!({"target": "counting.internal"})),
        )
        .await
        .expect("post");

    assert_eq!(status, 503, "{body}");
    assert!(body.contains("store-failed"), "{body}");
    assert_eq!(broker.counting.mints.load(Ordering::SeqCst), 0);
    assert!(broker.store.all_leases().await.is_empty());
    let errors = lines_with(&logs, "injected lockout read failure");
    assert!(
        errors.iter().any(|l| l.starts_with("ERROR")),
        "no ERROR line for the lockout read failure: {errors:?}"
    );
}

/// A real lock keeps its 403; the fail-closed change only touches read errors.
#[tokio::test]
async fn mint_should_refuse_with_403_when_runner_is_locked() {
    let stub = GithubStub::start(vec![], Duration::ZERO, Duration::ZERO).await;
    let (_dir, bao) = unused_openbao();
    let broker = Broker::with_memory_store(stub.source(bao)).await;
    broker.store.mark_runner_locked(PILOT).await.expect("lock");

    let (status, body) = broker
        .request(
            "POST",
            "/v1/leases",
            Some(&json!({"target": "counting.internal"})),
        )
        .await
        .expect("post");

    assert_eq!(status, 403, "{body}");
    assert!(body.contains("runner-locked"), "{body}");
    assert_eq!(broker.counting.mints.load(Ordering::SeqCst), 0);
    assert_eq!(broker.metric("credbroker_denials_total").await, 1);
}
