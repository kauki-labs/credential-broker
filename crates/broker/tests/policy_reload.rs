//! Acceptance tests for issue #36: the broker reloads its policy file on SIGHUP and when the file
//! changes (including a Kubernetes ConfigMap symlink swap), keeps the old policy when the new one
//! is bad, and counts reloads in `/metrics`.
//!
//! SIGHUP is process-wide, so every test in this file holds `serial()` for its whole run,
//! across awaits. Each test owns its runtime, so the guard cannot deadlock a worker.
#![allow(clippy::await_holding_lock)]
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard, OnceLock,
    },
    time::Duration,
};

use credential_broker::{
    audit::MemoryAuditSink,
    policy::{Denied, Policy, PolicyError},
    reload::{spawn_reloader, PolicyHandle},
    server::{serve_with_handle, TlsMaterial, DEFAULT_SPIFFE_PREFIX},
    source::{
        validate_repo_write_narrowing, BoxFuture, CredentialSource, InMemoryLeaseStore,
        MintedLease, SourceError, SourceRegistry,
    },
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    ClientConfig, RootCertStore,
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsConnector;

const PILOT: &str = "spiffe://kauki.xyz/runner/pilot";
const RUNNER_B: &str = "spiffe://kauki.xyz/runner/runner-b";
const OK_METRIC: &str = "credbroker_policy_reloads_total{result=\"success\"}";
const FAIL_METRIC: &str = "credbroker_policy_reloads_total{result=\"failure\"}";

fn rule(spiffe: &str, source: &str) -> Value {
    json!({
        "spiffe_id": spiffe,
        "target": "api.github.com",
        "source": source,
        "scope": {"repos": ["sandy"], "write": false},
        "max_ttl_secs": 600
    })
}

fn policy_json(rules: &[Value]) -> String {
    json!({ "rules": rules }).to_string()
}

fn with_pilot() -> String {
    policy_json(&[rule(PILOT, "fake"), rule(RUNNER_B, "fake")])
}

fn without_pilot() -> String {
    policy_json(&[rule(RUNNER_B, "fake")])
}

fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn sighup() {
    // SAFETY: kill(2) on our own pid with a signal the reloader has a handler for.
    let rc = unsafe { libc::kill(libc::getpid(), libc::SIGHUP) };
    assert_eq!(rc, 0, "kill(SIGHUP) failed");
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

/// Upstream that mints a fixed token after an optional delay.
#[derive(Clone)]
struct FakeSource {
    delay: Duration,
    /// Set when a mint starts, i.e. after the policy check passed.
    entered: Arc<AtomicBool>,
}

impl CredentialSource for FakeSource {
    fn name(&self) -> &str {
        "fake"
    }

    fn validate_scope(&self, _scope: &Value) -> Result<(), PolicyError> {
        Ok(())
    }

    fn validate_narrowing(
        &self,
        rule_scope: &Value,
        req_narrow: Option<&Value>,
    ) -> Result<Value, Denied> {
        validate_repo_write_narrowing(rule_scope, req_narrow)
    }

    fn mint<'a>(
        &'a self,
        _scope: &'a Value,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        let delay = self.delay;
        Box::pin(async move {
            self.entered.store(true, Ordering::SeqCst);
            tokio::time::sleep(delay).await;
            Ok(MintedLease {
                token: Some(zeroize::Zeroizing::new("ghs_fake".to_string())),
                expires_at: Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .expect("clock")
                        .as_secs()
                        + ttl_secs,
                ),
                upstream_handle: None,
                revocable: false,
            })
        })
    }

    fn revoke<'a>(&'a self, _handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async { Ok(()) })
    }
}

struct Broker {
    addr: std::net::SocketAddr,
    server_ca_pem: String,
    runners: Ca,
    handle: PolicyHandle,
    reloader: tokio::task::JoinHandle<()>,
    entered: Arc<AtomicBool>,
}

impl Broker {
    /// Starts a broker over the policy file at `path`, reloading it as `poll` says.
    async fn start(path: &Path, poll: Option<Duration>, mint_delay: Duration) -> Self {
        let runners = Ca::new("runners-ca");
        let server_ca = Ca::new("server-ca");
        let (server_cert_pem, server_key_pem) = server_ca.leaf(None, Some("localhost"), true);
        let tls = TlsMaterial {
            server_cert_pem,
            server_key_pem,
            client_ca_pem: runners.cert.pem(),
        };
        let mut registry = SourceRegistry::new();
        let entered = Arc::new(AtomicBool::new(false));
        registry.register(Arc::new(FakeSource {
            delay: mint_delay,
            entered: Arc::clone(&entered),
        }));
        let policy = Policy::parse(&fs::read_to_string(path).expect("read")).expect("policy");
        registry.validate_policy(&policy).expect("validate");
        let handle = PolicyHandle::new(policy);
        let reloader = spawn_reloader(path.to_path_buf(), handle.clone(), registry.clone(), poll)
            .expect("spawn reloader");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let served = handle.clone();
        tokio::spawn(async move {
            let _ = serve_with_handle(
                listener,
                &tls,
                served,
                registry,
                Arc::new(InMemoryLeaseStore::new()),
                Arc::new(MemoryAuditSink::new()),
                DEFAULT_SPIFFE_PREFIX,
            )
            .await;
        });
        Self {
            addr,
            server_ca_pem: server_ca.cert.pem(),
            runners,
            handle,
            reloader,
            entered,
        }
    }

    fn runner(&self, spiffe: &str) -> (String, String) {
        self.runners.leaf(Some(spiffe), None, false)
    }

    async fn raw(
        &self,
        client: &(String, String),
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> io::Result<(u16, String)> {
        let mut roots = RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(self.server_ca_pem.as_bytes()) {
            roots.add(ca.expect("ca pem")).expect("root");
        }
        let chain = CertificateDer::pem_slice_iter(client.0.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let key = PrivateKeyDer::from_pem_slice(client.1.as_bytes())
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
        let body_bytes = body
            .map(|v| serde_json::to_vec(v).expect("json"))
            .unwrap_or_default();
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
        Ok((status, body.trim().to_string()))
    }

    /// Status of a mint request for `target` api.github.com as `spiffe`.
    async fn mint_status(&self, spiffe: &str) -> u16 {
        let client = self.runner(spiffe);
        let body = json!({"target": "api.github.com", "profile": "dev", "run_id": "r1"});
        self.raw(&client, "POST", "/v1/leases", Some(&body))
            .await
            .expect("mint request")
            .0
    }

    /// Mints as `spiffe` and returns the lease id.
    async fn mint_lease(&self, spiffe: &str) -> String {
        let client = self.runner(spiffe);
        let body = json!({"target": "api.github.com", "profile": "dev", "run_id": "r1"});
        let (status, text) = self
            .raw(&client, "POST", "/v1/leases", Some(&body))
            .await
            .expect("mint request");
        assert_eq!(status, 201, "{text}");
        let v: Value = serde_json::from_str(&text).expect("json");
        v["lease_id"].as_str().expect("lease_id").to_string()
    }

    async fn revalidate_status(&self, spiffe: &str, lease_id: &str) -> u16 {
        let client = self.runner(spiffe);
        self.raw(&client, "GET", &format!("/v1/leases/{lease_id}"), None)
            .await
            .expect("revalidate request")
            .0
    }

    async fn metric(&self, name: &str) -> u64 {
        let client = self.runner(RUNNER_B);
        let (status, body) = self
            .raw(&client, "GET", "/metrics", None)
            .await
            .expect("metrics");
        assert_eq!(status, 200);
        body.lines()
            .find_map(|l| l.strip_prefix(&format!("{name} ")))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or_else(|| panic!("metric {name} missing from:\n{body}"))
    }

    /// Waits until counter `name` reaches `want`; fails the test after 5 s.
    async fn wait_metric(&self, name: &str, want: u64) {
        for _ in 0..100 {
            if self.metric(name).await >= want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "{name} never reached {want}, is {}",
            self.metric(name).await
        );
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.reloader.abort();
    }
}

/// Atomic replace, so a poll never reads a half-written file.
fn write(path: &Path, content: &str) {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content).expect("write policy");
    fs::rename(&tmp, path).expect("replace policy");
}

// ----------------------------------------------------------------------------
// Done-when 1: SIGHUP swaps the policy in both directions
// ----------------------------------------------------------------------------

#[tokio::test]
async fn sighup_should_apply_new_policy_when_file_changed() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("policy.json");
    write(&path, &with_pilot());
    let broker = Broker::start(&path, None, Duration::ZERO).await;
    assert_eq!(broker.mint_status(PILOT).await, 201);

    write(&path, &without_pilot());
    sighup();
    broker.wait_metric(OK_METRIC, 1).await;
    assert_eq!(broker.mint_status(PILOT).await, 403, "pilot rule removed");
    assert_eq!(broker.mint_status(RUNNER_B).await, 201);

    write(&path, &with_pilot());
    sighup();
    broker.wait_metric(OK_METRIC, 2).await;
    assert_eq!(broker.mint_status(PILOT).await, 201, "pilot rule restored");
}

// ----------------------------------------------------------------------------
// Done-when 2: a bad policy keeps the old one and the process up
// ----------------------------------------------------------------------------

#[tokio::test]
async fn sighup_should_keep_old_policy_when_new_file_is_invalid() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("policy.json");
    write(&path, &with_pilot());
    let broker = Broker::start(&path, None, Duration::ZERO).await;

    let bad = [
        "{not json".to_string(),
        r#"{"rules":[]}"#.to_string(),
        policy_json(&[rule(PILOT, "no-such-source")]),
    ];
    for (i, content) in bad.iter().enumerate() {
        write(&path, content);
        sighup();
        broker.wait_metric(FAIL_METRIC, i as u64 + 1).await;
        assert_eq!(
            broker.mint_status(PILOT).await,
            201,
            "old policy lost on {content}"
        );
    }
    assert_eq!(broker.metric(OK_METRIC).await, 0);
}

/// An unchanged bad file is judged once; it is retried only when its content changes.
#[tokio::test]
async fn poll_should_not_retry_an_unchanged_invalid_file() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("policy.json");
    write(&path, &with_pilot());
    let broker = Broker::start(&path, Some(Duration::from_millis(50)), Duration::ZERO).await;

    write(&path, "{not json");
    broker.wait_metric(FAIL_METRIC, 1).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        broker.metric(FAIL_METRIC).await,
        1,
        "same bad content retried"
    );

    write(&path, &without_pilot());
    broker.wait_metric(OK_METRIC, 1).await;
    assert_eq!(broker.mint_status(PILOT).await, 403);
}

// ----------------------------------------------------------------------------
// Done-when 3: Kubernetes ConfigMap symlink swap applies without a signal
// ----------------------------------------------------------------------------

/// Lays out `policy.json -> ..data/policy.json`, `..data -> v1`, as kubelet does.
#[cfg(unix)]
fn configmap_dir(root: &Path, v1: &str) -> PathBuf {
    use std::os::unix::fs::symlink;
    fs::create_dir(root.join("v1")).expect("v1");
    write(&root.join("v1/policy.json"), v1);
    symlink("v1", root.join("..data")).expect("..data");
    symlink("..data/policy.json", root.join("policy.json")).expect("policy.json");
    root.join("policy.json")
}

#[cfg(unix)]
#[tokio::test]
async fn poll_should_apply_new_policy_when_configmap_symlink_swaps() {
    use std::os::unix::fs::symlink;
    let _serial = serial();
    let dir = tempfile::tempdir().expect("tmp");
    let path = configmap_dir(dir.path(), &with_pilot());
    let broker = Broker::start(&path, Some(Duration::from_millis(50)), Duration::ZERO).await;
    assert_eq!(broker.mint_status(PILOT).await, 201);

    fs::create_dir(dir.path().join("v2")).expect("v2");
    write(&dir.path().join("v2/policy.json"), &without_pilot());
    symlink("v2", dir.path().join("..data_tmp")).expect("tmp link");
    fs::rename(dir.path().join("..data_tmp"), dir.path().join("..data")).expect("swap");

    broker.wait_metric(OK_METRIC, 1).await;
    assert_eq!(broker.mint_status(PILOT).await, 403);
}

// ----------------------------------------------------------------------------
// Atomicity and metrics
// ----------------------------------------------------------------------------

/// A request that already passed the policy check finishes even when a swap lands mid-mint.
#[tokio::test]
async fn request_in_flight_should_finish_on_the_policy_it_started_with() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("policy.json");
    write(&path, &with_pilot());
    let broker = Arc::new(Broker::start(&path, None, Duration::from_millis(600)).await);

    let inflight = {
        let broker = Arc::clone(&broker);
        tokio::spawn(async move { broker.mint_status(PILOT).await })
    };
    while !broker.entered.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    write(&path, &without_pilot());
    sighup();
    broker.wait_metric(OK_METRIC, 1).await;

    assert_eq!(inflight.await.expect("join"), 201);
    assert_eq!(broker.mint_status(PILOT).await, 403);
}

/// The handle hands out snapshots: a holder keeps its policy across a swap.
#[test]
fn handle_snapshot_should_survive_a_swap() {
    let old = Policy::parse(&with_pilot()).expect("old");
    let new = Policy::parse(&without_pilot()).expect("new");
    let handle = PolicyHandle::new(old);
    let snapshot = handle.load();
    handle.store(new);
    assert!(snapshot.decide(PILOT, "api.github.com").is_ok());
    assert!(handle.load().decide(PILOT, "api.github.com").is_err());
}

#[tokio::test]
async fn metrics_should_start_at_zero_reloads() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("policy.json");
    write(&path, &with_pilot());
    let broker = Broker::start(&path, None, Duration::ZERO).await;
    assert_eq!(broker.metric(OK_METRIC).await, 0);
    assert_eq!(broker.metric(FAIL_METRIC).await, 0);
    assert_eq!(broker.handle.load().rules().len(), 2);
}

// ----------------------------------------------------------------------------
// More failure paths, revalidation, logs
// ----------------------------------------------------------------------------

#[tokio::test]
async fn sighup_should_refuse_duplicates_and_a_missing_file_then_recover() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("policy.json");
    write(&path, &with_pilot());
    let broker = Broker::start(&path, None, Duration::ZERO).await;

    write(
        &path,
        &policy_json(&[rule(PILOT, "fake"), rule(PILOT, "fake")]),
    );
    sighup();
    broker.wait_metric(FAIL_METRIC, 1).await;
    fs::remove_file(&path).expect("remove");
    sighup();
    broker.wait_metric(FAIL_METRIC, 2).await;
    assert_eq!(broker.mint_status(PILOT).await, 201, "old policy lost");

    write(&path, &without_pilot());
    sighup();
    broker.wait_metric(OK_METRIC, 1).await;
    assert_eq!(
        broker.mint_status(PILOT).await,
        403,
        "reload stuck after a bad file"
    );
}

/// `GET /v1/leases/{id}` judges the lease against the reloaded policy too.
#[tokio::test]
async fn revalidate_should_follow_the_reloaded_policy() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("policy.json");
    write(&path, &with_pilot());
    let broker = Broker::start(&path, None, Duration::ZERO).await;
    let id = broker.mint_lease(PILOT).await;
    assert_eq!(broker.revalidate_status(PILOT, &id).await, 200);

    write(&path, &without_pilot());
    sighup();
    broker.wait_metric(OK_METRIC, 1).await;
    assert_eq!(broker.revalidate_status(PILOT, &id).await, 403);

    write(&path, &with_pilot());
    sighup();
    broker.wait_metric(OK_METRIC, 2).await;
    assert_eq!(broker.revalidate_status(PILOT, &id).await, 200);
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
        let mut visitor = TextVisitor(event.metadata().name().to_string());
        event.record(&mut visitor);
        self.0.lock().expect("log lock").push(visitor.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Clears and returns the process-wide capture; callers hold `serial()`.
fn capture_logs() -> Arc<Mutex<Vec<String>>> {
    let logs = CAPTURED.get_or_init(|| {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let _ = tracing::subscriber::set_global_default(LogCapture(Arc::clone(&logs)));
        logs
    });
    logs.lock().expect("log lock").clear();
    Arc::clone(logs)
}

#[tokio::test]
async fn reload_should_log_the_rule_count_and_a_refusal_reason() {
    let _serial = serial();
    let logs = capture_logs();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("policy.json");
    write(&path, &with_pilot());
    let broker = Broker::start(&path, None, Duration::ZERO).await;

    write(&path, &without_pilot());
    sighup();
    broker.wait_metric(OK_METRIC, 1).await;
    write(&path, "{not json");
    sighup();
    broker.wait_metric(FAIL_METRIC, 1).await;

    let text = logs.lock().expect("log lock").join("\n");
    assert!(
        text.contains("policy reloaded") && text.contains("rules=1"),
        "{text}"
    );
    assert!(
        text.contains("keeping the active policy") && text.contains("line 1"),
        "{text}"
    );
}

/// A refusal log names the defect, never a value from the file (a pasted token, say).
#[tokio::test]
async fn refusal_log_should_not_quote_rule_contents() {
    let _serial = serial();
    let logs = capture_logs();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("policy.json");
    write(&path, &with_pilot());
    let broker = Broker::start(&path, None, Duration::ZERO).await;

    let secret = "SENTINEL-tok-9f3a";
    let bad = [
        // schema error: serde quotes the offending string
        format!(
            r#"{{"rules":[{{"spiffe_id":"a","target":"b","source":"fake","max_ttl_secs":"{secret}"}}]}}"#
        ),
        // duplicate rule carrying the value in its identity
        policy_json(&[rule(secret, "fake"), rule(secret, "fake")]),
        // unknown source named with the value
        policy_json(&[rule(PILOT, secret)]),
    ];
    for (i, content) in bad.iter().enumerate() {
        write(&path, content);
        sighup();
        broker.wait_metric(FAIL_METRIC, i as u64 + 1).await;
    }
    let text = logs.lock().expect("log lock").join("\n");
    assert!(text.contains("refused"), "no refusal logged: {text}");
    assert!(!text.contains(secret), "rule contents in the log: {text}");
}
