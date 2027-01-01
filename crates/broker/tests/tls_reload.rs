//! Acceptance tests for zero-downtime operation (issue #36 follow-up): the listener picks up a
//! rotated server cert, key and client CA without a restart, refuses unusable replacements
//! without ever weakening client authentication, and shuts down gracefully.
use std::{
    fs, io,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use credential_broker::{
    audit::MemoryAuditSink,
    policy::{Denied, Policy, PolicyError},
    reload::{spawn_tls_reloader, AcceptorHandle, PolicyHandle, TlsPaths},
    server::{serve_until, ServeLimits},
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
    sync::oneshot,
};
use tokio_rustls::{client::TlsStream, TlsConnector};

const PILOT: &str = "spiffe://kauki.xyz/runner/pilot";
const POLICY: &str = r#"{"rules":[{"spiffe_id":"spiffe://kauki.xyz/runner/pilot","target":"api.github.com","source":"fake","scope":{"repos":["sandy"],"write":false},"max_ttl_secs":600}]}"#;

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

    fn server(&self) -> (String, String) {
        self.leaf(None, Some("localhost"), true)
    }

    fn runner(&self) -> (String, String) {
        self.leaf(Some(PILOT), None, false)
    }
}

#[derive(Clone)]
struct FakeSource {
    delay: Duration,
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
        Box::pin(async move {
            self.entered.store(true, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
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

/// Atomic file replace, as a Secret update does it (no reader sees a half-written file).
fn put(path: &Path, content: &str) {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content).expect("write");
    fs::rename(&tmp, path).expect("rename");
}

struct Env {
    _dir: tempfile::TempDir,
    paths: TlsPaths,
    server_ca: Ca,
    runners: Ca,
}

impl Env {
    /// Cert, key and client CA files for one server CA and one runner CA.
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tmp");
        let server_ca = Ca::new("server-ca");
        let runners = Ca::new("runners-ca");
        let paths = TlsPaths {
            cert: dir.path().join("tls.crt"),
            key: dir.path().join("tls.key"),
            client_ca: dir.path().join("client-ca.crt"),
        };
        let env = Self {
            _dir: dir,
            paths,
            server_ca,
            runners,
        };
        let (cert, key) = env.server_ca.server();
        put(&env.paths.cert, &cert);
        put(&env.paths.key, &key);
        put(&env.paths.client_ca, &env.runners.cert.pem());
        env
    }
}

struct Broker {
    addr: std::net::SocketAddr,
    handle: AcceptorHandle,
    entered: Arc<AtomicBool>,
    stop: Option<oneshot::Sender<()>>,
    done: Option<tokio::task::JoinHandle<()>>,
    reloader: tokio::task::JoinHandle<()>,
}

impl Broker {
    async fn start(paths: &TlsPaths, mint_delay: Duration, limits: ServeLimits) -> Self {
        let tls = paths.read().expect("read tls");
        let handle = AcceptorHandle::from_material(&tls).expect("acceptor");
        let reloader = spawn_tls_reloader(
            paths.clone(),
            handle.clone(),
            Some(Duration::from_millis(50)),
        )
        .expect("reloader");
        let entered = Arc::new(AtomicBool::new(false));
        let mut registry = SourceRegistry::new();
        registry.register(Arc::new(FakeSource {
            delay: mint_delay,
            entered: Arc::clone(&entered),
        }));
        let policy = Policy::parse(POLICY).expect("policy");
        registry.validate_policy(&policy).expect("validate");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (stop, stopped) = oneshot::channel::<()>();
        let served = handle.clone();
        let done = tokio::spawn(async move {
            let _ = serve_until(
                listener,
                served,
                PolicyHandle::new(policy),
                registry,
                Arc::new(InMemoryLeaseStore::new()),
                Arc::new(MemoryAuditSink::new()),
                "spiffe://kauki.xyz/runner/",
                async {
                    let _ = stopped.await;
                },
                limits,
            )
            .await;
        });
        Self {
            addr,
            handle,
            entered,
            stop: Some(stop),
            done: Some(done),
            reloader,
        }
    }

    async fn wait_reloads(&self, ok: u64, failed: u64) {
        for _ in 0..100 {
            let (o, f) = self.handle.reload_counts();
            if o >= ok && f >= failed {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "reload counts never reached ({ok}, {failed}); now {:?}",
            self.handle.reload_counts()
        );
    }

    async fn connect(
        &self,
        server_ca_pem: &str,
        client: Option<&(String, String)>,
    ) -> io::Result<TlsStream<TcpStream>> {
        let mut roots = RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(server_ca_pem.as_bytes()) {
            roots.add(ca.expect("ca pem")).expect("root");
        }
        let builder =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| io::Error::other(e.to_string()))?
                .with_root_certificates(roots);
        let config = match client {
            Some((cert, key)) => {
                let chain = CertificateDer::pem_slice_iter(cert.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let key = PrivateKeyDer::from_pem_slice(key.as_bytes())
                    .map_err(|e| io::Error::other(e.to_string()))?;
                builder
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| io::Error::other(e.to_string()))?
            }
            None => builder.with_no_client_auth(),
        };
        let tcp = TcpStream::connect(self.addr).await?;
        let domain = ServerName::try_from("localhost".to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        TlsConnector::from(Arc::new(config))
            .connect(domain, tcp)
            .await
    }

    /// Sends one keep-alive request on `stream` and reads the whole response. Status 0 means the
    /// connection failed or closed (TLS 1.3 reports a rejected client certificate here).
    async fn send(
        stream: &mut TlsStream<TcpStream>,
        method: &str,
        path: &str,
        body: &Value,
    ) -> u16 {
        let body = serde_json::to_vec(body).expect("json");
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        if stream.write_all(head.as_bytes()).await.is_err()
            || stream.write_all(&body).await.is_err()
            || stream.flush().await.is_err()
        {
            return 0;
        }
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                let len = header
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    return header
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                }
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return 0,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    }

    /// One mint as `client`, trusting `server_ca_pem`. 0 when the handshake or request fails.
    async fn mint(&self, server_ca_pem: &str, client: &(String, String)) -> u16 {
        let Ok(mut stream) = self.connect(server_ca_pem, Some(client)).await else {
            return 0;
        };
        Self::send(
            &mut stream,
            "POST",
            "/v1/leases",
            &json!({"target": "api.github.com", "profile": "dev", "run_id": "r1"}),
        )
        .await
    }

    fn signal_stop(&mut self) {
        let _ = self.stop.take().expect("stop once").send(());
    }

    /// Waits for `serve_until` to return after `signal_stop`.
    async fn finish(&mut self) {
        self.done.take().expect("done").await.expect("serve task");
    }

    async fn shutdown(&mut self) -> Duration {
        let start = Instant::now();
        self.signal_stop();
        self.finish().await;
        start.elapsed()
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.reloader.abort();
        if let Some(done) = &self.done {
            done.abort();
        }
    }
}

fn limits() -> ServeLimits {
    ServeLimits {
        drain: Duration::from_secs(1),
        critical_wait: Duration::from_secs(1),
        ..ServeLimits::default()
    }
}

// ----------------------------------------------------------------------------
// Rotation
// ----------------------------------------------------------------------------

#[tokio::test]
async fn server_cert_rotation_should_reach_new_connections_without_restart() {
    let env = Env::new();
    let broker = Broker::start(&env.paths, Duration::ZERO, limits()).await;
    let runner = env.runners.runner();
    let old_ca = env.server_ca.cert.pem();
    assert_eq!(broker.mint(&old_ca, &runner).await, 201);

    let new_server_ca = Ca::new("server-ca-2");
    let (cert, key) = new_server_ca.server();
    put(&env.paths.key, &key);
    put(&env.paths.cert, &cert);
    broker.wait_reloads(1, 0).await;

    let new_ca = new_server_ca.cert.pem();
    assert_eq!(broker.mint(&new_ca, &runner).await, 201, "new cert served");
    assert_eq!(broker.mint(&old_ca, &runner).await, 0, "old cert gone");
}

#[tokio::test]
async fn client_ca_rotation_should_trust_the_new_ca_and_drop_the_old() {
    let env = Env::new();
    let broker = Broker::start(&env.paths, Duration::ZERO, limits()).await;
    let server_ca = env.server_ca.cert.pem();
    let old_runner = env.runners.runner();
    assert_eq!(broker.mint(&server_ca, &old_runner).await, 201);

    let new_runners = Ca::new("runners-ca-2");
    let new_runner = new_runners.runner();
    put(&env.paths.client_ca, &new_runners.cert.pem());
    broker.wait_reloads(1, 0).await;

    assert_eq!(broker.mint(&server_ca, &new_runner).await, 201);
    assert_eq!(
        broker.mint(&server_ca, &old_runner).await,
        0,
        "old CA still trusted"
    );
}

/// A connection already authenticated keeps working across a CA rotation (documented behaviour).
#[tokio::test]
async fn open_connection_should_survive_a_ca_rotation() {
    let env = Env::new();
    let broker = Broker::start(&env.paths, Duration::ZERO, limits()).await;
    let runner = env.runners.runner();
    let mut stream = broker
        .connect(&env.server_ca.cert.pem(), Some(&runner))
        .await
        .expect("connect");
    let body = json!({"target": "api.github.com", "profile": "dev", "run_id": "r1"});
    assert_eq!(
        Broker::send(&mut stream, "POST", "/v1/leases", &body).await,
        201
    );

    put(&env.paths.client_ca, &Ca::new("runners-ca-2").cert.pem());
    broker.wait_reloads(1, 0).await;

    assert_eq!(
        Broker::send(&mut stream, "POST", "/v1/leases", &body).await,
        201
    );
}

#[tokio::test]
async fn unusable_replacement_should_keep_the_old_material_and_client_auth() {
    let env = Env::new();
    let broker = Broker::start(&env.paths, Duration::ZERO, limits()).await;
    let server_ca = env.server_ca.cert.pem();
    let runner = env.runners.runner();
    let good_cert = fs::read_to_string(&env.paths.cert).expect("cert");
    let good_key = fs::read_to_string(&env.paths.key).expect("key");
    let (_, other_key) = env.server_ca.server();

    // Each step: corrupt one file, expect a refusal, then check the old material still serves
    // and that a client with no certificate is still refused.
    let steps: Vec<(&Path, String, &str)> = vec![
        (&env.paths.client_ca, String::new(), "empty client CA"),
        (
            &env.paths.client_ca,
            "not a pem".into(),
            "garbage client CA",
        ),
        (&env.paths.cert, "not a pem".into(), "garbage cert"),
        (
            &env.paths.key,
            other_key,
            "key that does not match the cert",
        ),
    ];
    let restore = [
        (&env.paths.client_ca, env.runners.cert.pem()),
        (&env.paths.client_ca, env.runners.cert.pem()),
        (&env.paths.cert, good_cert),
        (&env.paths.key, good_key),
    ];
    for (i, ((path, bad, what), (rpath, good))) in steps.into_iter().zip(restore).enumerate() {
        put(path, &bad);
        broker.wait_reloads(0, i as u64 + 1).await;
        assert_eq!(
            broker.mint(&server_ca, &runner).await,
            201,
            "{what}: old material lost"
        );
        let anonymous = match broker.connect(&server_ca, None).await {
            Err(_) => true,
            Ok(mut s) => {
                let body = json!({"target": "api.github.com"});
                Broker::send(&mut s, "POST", "/v1/leases", &body).await == 0
            }
        };
        assert!(
            anonymous,
            "{what}: a client without a certificate got through"
        );
        // Put the good file back without counting on a success metric: the digest returns to the
        // last judged content only when the whole set matches, so give the poller time.
        put(rpath, &good);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert_eq!(broker.mint(&server_ca, &runner).await, 201);
}

/// Kubelet updates a Secret mount by swapping the `..data` symlink.
#[cfg(unix)]
#[tokio::test]
async fn secret_symlink_swap_should_apply_without_a_signal() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().expect("tmp");
    let server_ca = Ca::new("server-ca");
    let runners = Ca::new("runners-ca");
    fs::create_dir(dir.path().join("v1")).expect("v1");
    let (cert, key) = server_ca.server();
    for (name, content) in [
        ("tls.crt", cert),
        ("tls.key", key),
        ("client-ca.crt", runners.cert.pem()),
    ] {
        fs::write(dir.path().join("v1").join(name), content).expect("write");
        symlink(format!("..data/{name}"), dir.path().join(name)).expect("link");
    }
    symlink("v1", dir.path().join("..data")).expect("..data");
    let paths = TlsPaths {
        cert: dir.path().join("tls.crt"),
        key: dir.path().join("tls.key"),
        client_ca: dir.path().join("client-ca.crt"),
    };
    let broker = Broker::start(&paths, Duration::ZERO, limits()).await;
    let old_runner = runners.runner();
    assert_eq!(broker.mint(&server_ca.cert.pem(), &old_runner).await, 201);

    let new_runners = Ca::new("runners-ca-2");
    fs::create_dir(dir.path().join("v2")).expect("v2");
    let (cert, key) = server_ca.server();
    fs::write(dir.path().join("v2/tls.crt"), cert).expect("w");
    fs::write(dir.path().join("v2/tls.key"), key).expect("w");
    fs::write(dir.path().join("v2/client-ca.crt"), new_runners.cert.pem()).expect("w");
    symlink("v2", dir.path().join("..data_tmp")).expect("tmp link");
    fs::rename(dir.path().join("..data_tmp"), dir.path().join("..data")).expect("swap");
    broker.wait_reloads(1, 0).await;

    assert_eq!(
        broker
            .mint(&server_ca.cert.pem(), &new_runners.runner())
            .await,
        201
    );
    assert_eq!(broker.mint(&server_ca.cert.pem(), &old_runner).await, 0);
}

// ----------------------------------------------------------------------------
// Graceful shutdown and connection limits
// ----------------------------------------------------------------------------

fn mint_body() -> Value {
    json!({"target": "api.github.com", "profile": "dev", "run_id": "r1"})
}

async fn wait_entered(broker: &Broker) {
    while !broker.entered.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn shutdown_should_let_an_in_flight_request_finish_and_refuse_new_clients() {
    let env = Env::new();
    let mut broker = Broker::start(
        &env.paths,
        Duration::from_millis(800),
        ServeLimits {
            drain: Duration::from_secs(5),
            ..limits()
        },
    )
    .await;
    let runner = env.runners.runner();
    let mut stream = broker
        .connect(&env.server_ca.cert.pem(), Some(&runner))
        .await
        .expect("connect");
    let addr = broker.addr;
    let in_flight =
        tokio::spawn(
            async move { Broker::send(&mut stream, "POST", "/v1/leases", &mint_body()).await },
        );
    wait_entered(&broker).await;
    broker.signal_stop();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "listener still open during the drain"
    );
    let start = Instant::now();
    broker.finish().await;

    assert_eq!(
        in_flight.await.expect("join"),
        201,
        "in-flight request was cut"
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "drain waited for its deadline"
    );
}

/// An idle keep-alive connection must not hold shutdown until the drain deadline.
#[tokio::test]
async fn shutdown_should_close_idle_keep_alive_connections() {
    let env = Env::new();
    let mut broker = Broker::start(
        &env.paths,
        Duration::ZERO,
        ServeLimits {
            drain: Duration::from_secs(10),
            ..limits()
        },
    )
    .await;
    let runner = env.runners.runner();
    let mut stream = broker
        .connect(&env.server_ca.cert.pem(), Some(&runner))
        .await
        .expect("connect");
    assert_eq!(
        Broker::send(&mut stream, "POST", "/v1/leases", &mint_body()).await,
        201
    );

    let took = broker.shutdown().await;
    assert!(
        took < Duration::from_secs(2),
        "idle connection held shutdown: {took:?}"
    );
}

/// A mint past the policy check finishes even when it outlives the drain deadline, so no
/// upstream credential is left without a lease record.
#[tokio::test]
async fn shutdown_should_finish_a_mint_that_outlasts_the_drain() {
    let env = Env::new();
    let mut broker = Broker::start(
        &env.paths,
        Duration::from_millis(1200),
        ServeLimits {
            drain: Duration::from_millis(300),
            critical_wait: Duration::from_secs(4),
            ..limits()
        },
    )
    .await;
    let runner = env.runners.runner();
    let mut stream = broker
        .connect(&env.server_ca.cert.pem(), Some(&runner))
        .await
        .expect("connect");
    let slow =
        tokio::spawn(
            async move { Broker::send(&mut stream, "POST", "/v1/leases", &mint_body()).await },
        );
    wait_entered(&broker).await;
    let took = broker.shutdown().await;
    assert!(
        took >= Duration::from_millis(800),
        "did not wait for the mint: {took:?}"
    );
    assert!(
        took < Duration::from_secs(4),
        "waited past the mint: {took:?}"
    );
    // The connection itself was cut at the drain deadline, but the lease was written:
    // `serve_until` returned only after the mint task finished.
    let _ = slow.await;
}

/// A peer that never finishes its handshake must not hold shutdown past the drain deadline.
#[tokio::test]
async fn shutdown_should_stop_at_the_drain_deadline_for_a_stalled_handshake() {
    let env = Env::new();
    let mut broker = Broker::start(
        &env.paths,
        Duration::ZERO,
        ServeLimits {
            drain: Duration::from_millis(300),
            ..limits()
        },
    )
    .await;
    let _stalled = TcpStream::connect(broker.addr).await.expect("tcp");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let took = broker.shutdown().await;
    assert!(took >= Duration::from_millis(250), "did not wait: {took:?}");
    assert!(took < Duration::from_secs(2), "deadline ignored: {took:?}");
}

#[tokio::test]
async fn idle_connection_should_be_closed_after_the_idle_timeout() {
    let env = Env::new();
    let broker = Broker::start(
        &env.paths,
        Duration::ZERO,
        ServeLimits {
            idle_timeout: Duration::from_millis(300),
            ..limits()
        },
    )
    .await;
    let runner = env.runners.runner();
    let mut stream = broker
        .connect(&env.server_ca.cert.pem(), Some(&runner))
        .await
        .expect("connect");
    assert_eq!(
        Broker::send(&mut stream, "POST", "/v1/leases", &mint_body()).await,
        201
    );
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(
        Broker::send(&mut stream, "POST", "/v1/leases", &mint_body()).await,
        0,
        "idle connection still open"
    );
}

/// After a client-CA rotation, a busy old connection is still closed once it is old enough.
#[tokio::test]
async fn connection_should_be_closed_after_the_max_age() {
    let env = Env::new();
    let broker = Broker::start(
        &env.paths,
        Duration::ZERO,
        ServeLimits {
            max_conn_age: Duration::from_millis(400),
            ..limits()
        },
    )
    .await;
    let runner = env.runners.runner();
    let mut stream = broker
        .connect(&env.server_ca.cert.pem(), Some(&runner))
        .await
        .expect("connect");
    assert_eq!(
        Broker::send(&mut stream, "POST", "/v1/leases", &mint_body()).await,
        201
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        Broker::send(&mut stream, "POST", "/v1/leases", &mint_body()).await,
        0,
        "connection outlived its max age"
    );
}

#[tokio::test]
async fn stalled_handshake_should_be_dropped_after_the_handshake_timeout() {
    let env = Env::new();
    let broker = Broker::start(
        &env.paths,
        Duration::ZERO,
        ServeLimits {
            handshake_timeout: Duration::from_millis(300),
            ..limits()
        },
    )
    .await;
    let mut raw = TcpStream::connect(broker.addr).await.expect("tcp");
    let mut buf = [0u8; 8];
    let read = tokio::time::timeout(Duration::from_secs(2), raw.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "server kept a stalled handshake: {read:?}"
    );
}
