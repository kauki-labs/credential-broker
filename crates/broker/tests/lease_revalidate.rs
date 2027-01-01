//! Acceptance tests for Block 2 (proxy credential injection): `GET /v1/leases/{id}` revalidation
//! without an upstream call, `supersedes` on `POST /v1/leases`, and the per-runner lockout key.
use std::{
    io,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use credential_broker::{
    audit::MemoryAuditSink,
    policy::{Denied, Policy, PolicyError},
    server::{serve, TlsMaterial},
    source::{
        validate_repo_write_narrowing, BoxFuture, CredentialSource, InMemoryLeaseStore, LeaseStore,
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
const PILOT_MAX_TTL: u64 = 3600;

const POLICY: &str = r#"{
  "rules": [
    {
      "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
      "target": "api.github.com",
      "source": "fake-upstream",
      "scope": {"repos": ["sandy"], "write": false},
      "max_ttl_secs": 3600
    },
    {
      "spiffe_id": "spiffe://kauki.xyz/runner/runner-b",
      "target": "api.github.com",
      "source": "fake-upstream",
      "scope": {"repos": ["sandy"], "write": false},
      "max_ttl_secs": 1800
    }
  ]
}"#;

/// The same policy with the pilot rule deleted.
const POLICY_WITHOUT_PILOT: &str = r#"{
  "rules": [
    {
      "spiffe_id": "spiffe://kauki.xyz/runner/runner-b",
      "target": "api.github.com",
      "source": "fake-upstream",
      "scope": {"repos": ["sandy"], "write": false},
      "max_ttl_secs": 1800
    }
  ]
}"#;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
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

/// A fake upstream that counts every call the broker makes to it.
#[derive(Clone)]
struct FakeUpstream {
    fail_revoke: Arc<AtomicBool>,
    fail_mint: Arc<AtomicBool>,
    /// Lifetime of minted tokens; a negative value mints an already-expired token.
    lifetime_secs: Arc<std::sync::atomic::AtomicI64>,
    /// Delay inside `mint`, to widen the window in which concurrent supersedes overlap.
    mint_delay_ms: Arc<AtomicU64>,
    mint_count: Arc<AtomicUsize>,
    revoke_count: Arc<AtomicUsize>,
    revoked_handles: Arc<Mutex<Vec<String>>>,
}

impl FakeUpstream {
    fn new() -> Self {
        Self {
            fail_revoke: Arc::new(AtomicBool::new(false)),
            fail_mint: Arc::new(AtomicBool::new(false)),
            lifetime_secs: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            mint_delay_ms: Arc::new(AtomicU64::new(0)),
            mint_count: Arc::new(AtomicUsize::new(0)),
            revoke_count: Arc::new(AtomicUsize::new(0)),
            revoked_handles: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn calls(&self) -> (usize, usize) {
        (
            self.mint_count.load(Ordering::SeqCst),
            self.revoke_count.load(Ordering::SeqCst),
        )
    }
}

impl CredentialSource for FakeUpstream {
    fn name(&self) -> &str {
        "fake-upstream"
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
        Box::pin(async move {
            let delay = self.mint_delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if self.fail_mint.load(Ordering::SeqCst) {
                return Err(SourceError::Upstream("upstream refused".into()));
            }
            let n = self.mint_count.fetch_add(1, Ordering::SeqCst);
            let lifetime = match self.lifetime_secs.load(Ordering::SeqCst) {
                0 => ttl_secs as i64,
                v => v,
            };
            Ok(MintedLease {
                token: Some(zeroize::Zeroizing::new(format!(
                    "ghs_secret_fake_token_{n}"
                ))),
                expires_at: Some((now_secs() as i64 + lifetime) as u64),
                upstream_handle: Some(format!("handle-{n}")),
                revocable: true,
            })
        })
    }

    fn revoke<'a>(&'a self, handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move {
            self.revoke_count.fetch_add(1, Ordering::SeqCst);
            if self.fail_revoke.load(Ordering::SeqCst) {
                return Err(SourceError::RevokeFailed("upstream refused".into()));
            }
            self.revoked_handles
                .lock()
                .expect("lock")
                .push(handle.to_string());
            Ok(())
        })
    }
}

/// PKI shared by every broker instance in one test, so a restarted broker accepts the same runners.
struct Pki {
    runners_ca: Ca,
    server_ca: Ca,
}

impl Pki {
    fn new() -> Self {
        Self {
            runners_ca: Ca::new("runners-ca"),
            server_ca: Ca::new("server-ca"),
        }
    }

    fn runner(&self, spiffe_id: &str) -> (String, String) {
        self.runners_ca.leaf(Some(spiffe_id), None, false)
    }
}

struct Broker {
    addr: std::net::SocketAddr,
    server_ca_pem: String,
    audit: MemoryAuditSink,
}

impl Broker {
    /// Starts a broker over `store`; two brokers sharing a store model a policy redeploy.
    async fn start(
        pki: &Pki,
        policy_json: &str,
        upstream: &FakeUpstream,
        store: &InMemoryLeaseStore,
    ) -> Self {
        let (server_cert_pem, server_key_pem) = pki.server_ca.leaf(None, Some("localhost"), true);
        let tls = TlsMaterial {
            server_cert_pem,
            server_key_pem,
            client_ca_pem: pki.runners_ca.cert.pem(),
        };
        let mut registry = SourceRegistry::new();
        registry.register(Arc::new(upstream.clone()));
        let policy = Policy::parse(policy_json).expect("policy");
        registry.validate_policy(&policy).expect("validate");
        let audit = MemoryAuditSink::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let store_arc = Arc::new(store.clone());
        let audit_arc = Arc::new(audit.clone());
        tokio::spawn(async move {
            let _ = serve(listener, &tls, policy, registry, store_arc, audit_arc).await;
        });
        Self {
            addr,
            server_ca_pem: pki.server_ca.cert.pem(),
            audit,
        }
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

    async fn call(
        &self,
        client: &(String, String),
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let (status, body) = self.raw(client, method, path, body).await.expect("request");
        let json = if body.is_empty() {
            json!({})
        } else {
            serde_json::from_str(&body).unwrap_or(json!({ "raw": body }))
        };
        (status, json)
    }

    async fn mint(&self, client: &(String, String), body: Value) -> (u16, Value) {
        self.call(client, "POST", "/v1/leases", Some(&body)).await
    }

    async fn revalidate(&self, client: &(String, String), lease_id: &str) -> (u16, Value) {
        self.call(client, "GET", &format!("/v1/leases/{lease_id}"), None)
            .await
    }

    /// Reads one counter from `/metrics` (no client identity needed, but the listener wants mTLS).
    async fn metric(&self, client: &(String, String), name: &str) -> u64 {
        let (status, body) = self
            .raw(client, "GET", "/metrics", None)
            .await
            .expect("metrics");
        assert_eq!(status, 200);
        body.lines()
            .find_map(|l| l.strip_prefix(&format!("{name} ")))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or_else(|| panic!("metric {name} missing from:\n{body}"))
    }
}

fn lease_id(resp: &Value) -> String {
    resp["lease_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no lease_id in {resp}"))
        .to_string()
}

// ----------------------------------------------------------------------------
// Verification (positive)
// ----------------------------------------------------------------------------

/// The hinge: twelve revalidations (one hour at 300 s) make zero upstream calls; one mint per lifetime.
#[tokio::test]
async fn test_positive_revalidate_makes_no_upstream_call() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);

    let (status, minted) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev", "run_id": "r1"}),
        )
        .await;
    assert_eq!(status, 201, "{minted}");
    let id = lease_id(&minted);
    let token = minted["token"].as_str().expect("token").to_string();
    assert_eq!(upstream.calls(), (1, 0));

    for round in 0..12 {
        let (status, resp) = broker.revalidate(&pilot, &id).await;
        assert_eq!(status, 200, "round {round}: {resp}");
        assert_eq!(resp["lease_id"], id.as_str());
        assert_eq!(resp["state"], "active");
        assert_eq!(resp["expires_at"], minted["expires_at"]);
        assert!(
            !resp.to_string().contains(&token),
            "revalidate must not return the credential"
        );
    }
    assert_eq!(upstream.calls(), (1, 0), "revalidation called the upstream");

    for event in broker.audit.events() {
        let line = serde_json::to_string(&event).expect("audit json");
        assert!(!line.contains("ghs_"), "credential in audit: {line}");
    }
}

#[tokio::test]
async fn test_positive_supersede_releases_old_lease_once() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);

    let (_, old) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let old_id = lease_id(&old);

    let (status, new) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev", "supersedes": old_id}),
        )
        .await;
    assert_eq!(status, 201, "{new}");
    let new_id = lease_id(&new);
    assert_ne!(new_id, old_id);

    assert_eq!(upstream.calls(), (2, 1), "one new mint, one old release");
    assert_eq!(
        *upstream.revoked_handles.lock().expect("lock"),
        vec!["handle-0".to_string()],
        "the superseded lease's upstream handle is the one released"
    );
    assert_eq!(broker.revalidate(&pilot, &old_id).await.0, 410);
    assert_eq!(broker.revalidate(&pilot, &new_id).await.0, 200);
}

/// Fires `n` supersedes of `old_id` at once and returns their statuses.
async fn concurrent_supersedes(
    broker: &Arc<Broker>,
    pilot: &(String, String),
    old_id: &str,
    n: usize,
) -> Vec<u16> {
    let mut tasks = Vec::new();
    for _ in 0..n {
        let broker = Arc::clone(broker);
        let pilot = pilot.clone();
        let body = json!({"target": "api.github.com", "profile": "dev", "supersedes": old_id});
        tasks.push(tokio::spawn(
            async move { broker.mint(&pilot, body).await.0 },
        ));
    }
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.expect("task"));
    }
    statuses
}

/// Two supersedes of one lease race: one wins, the other is refused before it mints.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_adversarial_two_concurrent_supersedes_mint_and_release_once() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Arc::new(Broker::start(&pki, POLICY, &upstream, &store).await);
    let pilot = pki.runner(PILOT);
    let (_, old) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let old_id = lease_id(&old);
    upstream.mint_delay_ms.store(200, Ordering::SeqCst);

    let statuses = concurrent_supersedes(&broker, &pilot, &old_id, 2).await;

    assert_eq!(
        statuses.iter().filter(|s| **s == 201).count(),
        1,
        "{statuses:?}"
    );
    assert!(
        statuses.iter().all(|s| matches!(*s, 201 | 409 | 410)),
        "loser gets 409 or 410: {statuses:?}"
    );
    assert_eq!(upstream.calls(), (2, 1), "one new mint, one old release");
    let (status, resp) = broker.revalidate(&pilot, &old_id).await;
    assert_eq!(status, 410, "{resp}");
}

/// 50 supersedes of one lease: one mint beyond the original, one release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_adversarial_fifty_concurrent_supersedes_produce_one_mint() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Arc::new(Broker::start(&pki, POLICY, &upstream, &store).await);
    let pilot = pki.runner(PILOT);
    let (_, old) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let old_id = lease_id(&old);
    upstream.mint_delay_ms.store(200, Ordering::SeqCst);

    let statuses = concurrent_supersedes(&broker, &pilot, &old_id, 50).await;

    assert_eq!(
        statuses.iter().filter(|s| **s == 201).count(),
        1,
        "{statuses:?}"
    );
    assert!(
        statuses.iter().all(|s| matches!(*s, 201 | 409 | 410)),
        "losers get 409 or 410: {statuses:?}"
    );
    assert_eq!(upstream.calls(), (2, 1), "one new mint, one old release");
}

/// A failed mint must not strand the old lease: the supersede can be retried.
#[tokio::test]
async fn test_adversarial_supersede_claim_is_dropped_when_mint_fails() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);
    let (_, old) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let old_id = lease_id(&old);

    upstream.fail_mint.store(true, Ordering::SeqCst);
    let body = json!({"target": "api.github.com", "profile": "dev", "supersedes": old_id});
    let (status, _) = broker.mint(&pilot, body.clone()).await;
    assert_eq!(status, 502, "mint failure after the claim");
    upstream.fail_mint.store(false, Ordering::SeqCst);
    let (status, resp) = broker.mint(&pilot, body).await;
    assert_eq!(status, 201, "retry after a failed mint works: {resp}");
}

/// The profile is caller-asserted, so a lock under one profile stops the runner for every profile.
#[tokio::test]
async fn test_positive_lockout_covers_every_profile_of_the_runner() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);
    let runner_b = pki.runner(RUNNER_B);

    let (_, b_before) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "profile-b"}),
        )
        .await;
    let (_, a) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "profile-a"}),
        )
        .await;
    upstream.fail_revoke.store(true, Ordering::SeqCst);
    let (status, _) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "profile-a", "supersedes": lease_id(&a)}),
        )
        .await;
    assert_eq!(status, 201);
    upstream.fail_revoke.store(false, Ordering::SeqCst);

    for body in [
        json!({"target": "api.github.com", "profile": "profile-a"}),
        json!({"target": "api.github.com", "profile": "profile-b"}),
        json!({"target": "api.github.com", "profile": ""}),
        json!({"target": "api.github.com"}),
    ] {
        let (status, resp) = broker.mint(&pilot, body.clone()).await;
        assert_eq!(status, 403, "{body}: {resp}");
        assert_eq!(resp["error"], "runner-locked", "{body}");
    }

    let (status, resp) = broker.revalidate(&pilot, &lease_id(&b_before)).await;
    assert_eq!(
        status, 403,
        "a profile-b lease from before the lock: {resp}"
    );
    assert_eq!(resp["reason"], "runner-locked");

    let (status, resp) = broker
        .mint(
            &runner_b,
            json!({"target": "api.github.com", "profile": "profile-a"}),
        )
        .await;
    assert_eq!(status, 201, "another runner is unaffected: {resp}");
}

/// A lock written before this deploy (`sha256(spiffe_id)`, no profile) still blocks every profile.
#[tokio::test]
async fn test_positive_legacy_lock_blocks_profiled_requests() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);

    let (_, minted) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    // Seeded on the store directly: no broker flow models a lock from the previous release.
    store.mark_runner_locked(PILOT).await.expect("legacy lock");

    let (status, resp) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    assert_eq!(status, 403, "{resp}");
    assert_eq!(resp["error"], "runner-locked");
    let (status, resp) = broker.revalidate(&pilot, &lease_id(&minted)).await;
    assert_eq!(status, 403, "{resp}");
    assert_eq!(resp["reason"], "runner-locked");
    assert_eq!(upstream.calls(), (1, 0), "no mint after the lock");
}

// ----------------------------------------------------------------------------
// Adversarial (negative)
// ----------------------------------------------------------------------------

#[tokio::test]
async fn test_adversarial_revalidate_after_policy_removal_is_403_policy_denied() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let pilot = pki.runner(PILOT);

    let before = Broker::start(&pki, POLICY, &upstream, &store).await;
    let (_, minted) = before
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let id = lease_id(&minted);
    assert_eq!(before.revalidate(&pilot, &id).await.0, 200);

    // The rule is deleted and the broker redeployed over the same lease store.
    let after = Broker::start(&pki, POLICY_WITHOUT_PILOT, &upstream, &store).await;
    let (status, resp) = after.revalidate(&pilot, &id).await;
    assert_eq!(status, 403, "{resp}");
    assert_eq!(resp["reason"], "policy-denied");
    assert_eq!(upstream.calls(), (1, 0));
}

#[tokio::test]
async fn test_adversarial_foreign_lease_is_404_with_no_state_change() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);
    let intruder = pki.runner(RUNNER_B);

    let (_, minted) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let id = lease_id(&minted);

    let (status, resp) = broker.revalidate(&intruder, &id).await;
    assert_eq!(status, 404, "{resp}");

    let (status, resp) = broker
        .mint(
            &intruder,
            json!({"target": "api.github.com", "profile": "dev", "supersedes": id}),
        )
        .await;
    assert_eq!(status, 404, "superseding a foreign lease: {resp}");
    assert_eq!(
        upstream.calls(),
        (1, 0),
        "no mint and no release for the intruder"
    );
    assert_eq!(
        broker.revalidate(&pilot, &id).await.0,
        200,
        "owner's lease untouched"
    );

    let (status, resp) = broker
        .mint(
            &intruder,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    assert_eq!(status, 201, "the intruder was not locked out: {resp}");
}

#[tokio::test]
async fn test_adversarial_supersede_with_wrong_profile_is_400_and_old_untouched() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);

    let (_, minted) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let id = lease_id(&minted);

    for profile in [json!("ci"), Value::Null] {
        let (status, resp) = broker
            .mint(
                &pilot,
                json!({"target": "api.github.com", "profile": profile, "supersedes": id}),
            )
            .await;
        assert_eq!(status, 400, "profile {profile}: {resp}");
    }
    assert_eq!(
        upstream.calls(),
        (1, 0),
        "refused before any mint or release"
    );
    assert_eq!(broker.revalidate(&pilot, &id).await.0, 200);
}

#[tokio::test]
async fn test_adversarial_failed_old_release_locks_runner_and_still_returns_new_lease() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);

    let (_, old) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev", "run_id": "r1"}),
        )
        .await;
    let old_id = lease_id(&old);
    let alerts_before = broker.metric(&pilot, "credbroker_lockouts_total").await;

    upstream.fail_revoke.store(true, Ordering::SeqCst);
    let (status, new) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev", "run_id": "r1", "supersedes": old_id}),
        )
        .await;
    assert_eq!(status, 201, "new lease still returned: {new}");
    assert!(new["token"].is_string());
    assert_eq!(
        broker.metric(&pilot, "credbroker_lockouts_total").await,
        alerts_before + 1,
        "alert counter"
    );

    let (status, resp) = broker.revalidate(&pilot, &old_id).await;
    assert_eq!(status, 403, "{resp}");
    assert_eq!(resp["reason"], "runner-locked");
    let (status, resp) = broker.revalidate(&pilot, &lease_id(&new)).await;
    assert_eq!(
        status, 403,
        "the lock covers the runner, not one lease: {resp}"
    );
    assert_eq!(resp["reason"], "runner-locked");
    let (status, resp) = broker
        .mint(&pilot, json!({"target": "api.github.com", "profile": "ci"}))
        .await;
    assert_eq!(status, 403, "the lock covers every profile: {resp}");
    assert_eq!(resp["error"], "runner-locked");

    // The lock is per runner; the audit line still names the lease's run and profile.
    let lockout = broker
        .audit
        .events()
        .into_iter()
        .find(|e| e.outcome == "lockout")
        .expect("lockout audit line");
    assert_eq!(lockout.lease_id.as_deref(), Some(old_id.as_str()));
    assert_eq!(lockout.profile.as_deref(), Some("dev"));
    assert_eq!(lockout.run_id.as_deref(), Some("r1"));
}

/// A superseding mint is a full mint: policy TTL applies from scratch, so it cannot extend a lease.
#[tokio::test]
async fn test_adversarial_supersede_cannot_extend_past_policy() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);

    let (_, old) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let start = now_secs();
    let (status, new) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev", "ttl_secs": 999_999,
                   "scope": {"repos": ["sandy"], "write": true}, "supersedes": lease_id(&old)}),
        )
        .await;
    assert_eq!(
        status, 403,
        "scope widening refused on a superseding mint: {new}"
    );
    assert_eq!(
        broker.revalidate(&pilot, &lease_id(&old)).await.0,
        200,
        "old kept"
    );

    let (status, new) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev", "ttl_secs": 999_999,
                   "supersedes": lease_id(&old)}),
        )
        .await;
    assert_eq!(status, 201, "{new}");
    let expires = new["expires_at"].as_u64().expect("expires_at");
    assert!(
        expires <= start + PILOT_MAX_TTL + 5,
        "TTL clamped to the rule"
    );

    // The superseded lease cannot be superseded again (no second live lease from one old one).
    let (status, resp) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev", "supersedes": lease_id(&old)}),
        )
        .await;
    assert_eq!(status, 410, "{resp}");
    assert_eq!(upstream.calls(), (2, 1));
}

#[tokio::test]
async fn test_adversarial_revoked_expired_and_unknown_leases() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);

    let (_, minted) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let id = lease_id(&minted);
    let (status, _) = broker
        .call(&pilot, "DELETE", &format!("/v1/leases/{id}"), None)
        .await;
    assert_eq!(status, 204);
    let (status, resp) = broker.revalidate(&pilot, &id).await;
    assert_eq!(status, 410, "revoked: {resp}");

    upstream.lifetime_secs.store(-10, Ordering::SeqCst);
    let (_, expired) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let (status, resp) = broker.revalidate(&pilot, &lease_id(&expired)).await;
    assert_eq!(status, 410, "expired: {resp}");

    let (status, _) = broker.revalidate(&pilot, "lease-does-not-exist").await;
    assert_eq!(status, 404);
}

/// A failed DELETE locks the owning runner for every profile; the audit keeps the lease's profile.
#[tokio::test]
async fn test_adversarial_failed_delete_locks_the_runner() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);

    let (_, minted) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev", "run_id": "r9"}),
        )
        .await;
    let id = lease_id(&minted);
    upstream.fail_revoke.store(true, Ordering::SeqCst);
    let (status, _) = broker
        .call(&pilot, "DELETE", &format!("/v1/leases/{id}"), None)
        .await;
    assert_eq!(status, 502);
    upstream.fail_revoke.store(false, Ordering::SeqCst);

    let (status, resp) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    assert_eq!(status, 403, "{resp}");
    assert_eq!(resp["error"], "runner-locked");
    let (status, resp) = broker
        .mint(&pilot, json!({"target": "api.github.com", "profile": "ci"}))
        .await;
    assert_eq!(status, 403, "another profile of the same runner: {resp}");
    assert_eq!(resp["error"], "runner-locked");

    let lockout = broker
        .audit
        .events()
        .into_iter()
        .find(|e| e.outcome == "lockout")
        .expect("lockout audit line");
    assert_eq!(lockout.profile.as_deref(), Some("dev"));
    assert_eq!(lockout.run_id.as_deref(), Some("r9"));
}

/// Seeds `lease_id` with a supersede claim taken `age_secs` ago that nobody released, as a broker
/// that died mid-supersede leaves it.
async fn leave_claim(store: &InMemoryLeaseStore, lease_id: &str, age_secs: u64) {
    let mut record = store.get(lease_id).await.expect("get").expect("lease");
    record.superseding = true;
    record.superseding_since = Some(now_secs() - age_secs);
    store.put(record).await.expect("put");
}

/// A claim abandoned by a dead broker must not lock the lease forever (issue #38).
#[tokio::test]
async fn test_adversarial_abandoned_supersede_claim_expires() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);
    let (_, old) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let old_id = lease_id(&old);
    let body = json!({"target": "api.github.com", "profile": "dev", "supersedes": old_id});

    leave_claim(&store, &old_id, 3_600).await;
    let (status, new) = broker.mint(&pilot, body.clone()).await;
    assert_eq!(status, 201, "abandoned claim still blocks: {new}");
    assert_eq!(
        upstream.calls(),
        (2, 1),
        "one new mint, the old lease released"
    );
    let (status, _) = broker.revalidate(&pilot, &old_id).await;
    assert_eq!(status, 410, "old lease must be revoked after the supersede");
}

/// A claim that is still young may belong to a mint in flight, so it still blocks.
#[tokio::test]
async fn test_adversarial_fresh_supersede_claim_still_blocks() {
    let pki = Pki::new();
    let upstream = FakeUpstream::new();
    let store = InMemoryLeaseStore::new();
    let broker = Broker::start(&pki, POLICY, &upstream, &store).await;
    let pilot = pki.runner(PILOT);
    let (_, old) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev"}),
        )
        .await;
    let old_id = lease_id(&old);

    leave_claim(&store, &old_id, 5).await;
    let (status, resp) = broker
        .mint(
            &pilot,
            json!({"target": "api.github.com", "profile": "dev", "supersedes": old_id}),
        )
        .await;
    assert_eq!(status, 409, "{resp}");
    assert_eq!(
        upstream.calls(),
        (1, 0),
        "a blocked supersede must not mint"
    );
}
