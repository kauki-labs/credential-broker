#![cfg(feature = "kaneo")]
//! Kaneo credential source: service-user sign-in, api-key create/delete/list against a fake
//! better-auth server, with OpenBao KV holding the service-user credentials.

mod common;

use std::{
    collections::{HashMap, HashSet},
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use common::openbao_server::OpenBaoServer;
use credential_broker::{
    audit::MemoryAuditSink,
    openbao::{OpenBaoClient, OpenBaoKvLeaseStore},
    policy::Policy,
    server::{serve, TlsMaterial},
    source::{CredentialSource, LeaseStore, SourceError, SourceRegistry},
    sources::KaneoLeaseSource,
};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

// ============================================================================
// CA & Certificate Generation Helpers
// ============================================================================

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
        cn: Option<&str>,
        san_uris: Vec<&str>,
        san_dns: Vec<&str>,
        usage: ExtendedKeyUsagePurpose,
    ) -> (String, String) {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name = DistinguishedName::new();
        if let Some(common_name) = cn {
            params
                .distinguished_name
                .push(DnType::CommonName, common_name);
        }
        params.extended_key_usages = vec![usage];
        for uri in san_uris {
            params
                .subject_alt_names
                .push(SanType::URI(uri.to_string().try_into().expect("valid uri")));
        }
        for dns in san_dns {
            params.subject_alt_names.push(SanType::DnsName(
                dns.to_string().try_into().expect("valid dns"),
            ));
        }
        let key = KeyPair::generate().expect("key");
        let cert = params.signed_by(&key, &self.cert, &self.key).expect("sign");
        (cert.pem(), key.serialize_pem())
    }
}

// ============================================================================
// OpenBao Dev Server Harness
// ============================================================================

#[allow(dead_code)]
struct OpenBaoTestHarness {
    server: OpenBaoServer,
    client: reqwest::Client,
    pub token_file_dir: TempDir,
    pub token_file_path: std::path::PathBuf,
}

impl OpenBaoTestHarness {
    async fn setup() -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server = OpenBaoServer::start().await;
        let client = reqwest::Client::new();

        // 1. Mount transit
        let res = client
            .post(format!("{}/v1/sys/mounts/transit", server.address))
            .header("X-Vault-Token", &server.root_token)
            .json(&json!({ "type": "transit" }))
            .send()
            .await
            .expect("mount transit");
        assert!(
            res.status().is_success() || res.status() == reqwest::StatusCode::BAD_REQUEST,
            "failed to mount transit"
        );

        // 2. Mount secret (kv-v2)
        let res = client
            .post(format!("{}/v1/sys/mounts/secret", server.address))
            .header("X-Vault-Token", &server.root_token)
            .json(&json!({ "type": "kv", "options": { "version": "2" } }))
            .send()
            .await
            .expect("mount secret kv-v2");
        assert!(
            res.status().is_success() || res.status() == reqwest::StatusCode::BAD_REQUEST,
            "failed to mount secret kv-v2"
        );

        // 3. Write 0600 token file
        let token_file_dir = TempDir::new().expect("tempdir");
        let token_file_path = token_file_dir.path().join("bao_token");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&token_file_path)
            .expect("create token file");
        file.write_all(server.root_token.as_bytes())
            .expect("write token");
        drop(file);

        Self {
            server,
            client,
            token_file_dir,
            token_file_path,
        }
    }

    async fn write_kv(&self, path: &str, data: serde_json::Value) {
        let url = format!(
            "{}/v1/secret/data/{}",
            self.server.address,
            path.trim_start_matches('/')
        );
        let res = self
            .client
            .post(&url)
            .header("X-Vault-Token", &self.server.root_token)
            .json(&json!({ "data": data }))
            .send()
            .await
            .expect("write kv");
        assert!(res.status().is_success(), "failed to write kv");
    }
}

// ============================================================================
// Broker Test Harness
// ============================================================================

#[allow(dead_code)]
struct BrokerHarness {
    addr: SocketAddr,
    server_ca_pem: String,
    runners_ca: Ca,
    audit_sink: MemoryAuditSink,
    lease_store: Arc<OpenBaoKvLeaseStore>,
}

impl BrokerHarness {
    async fn request(
        &self,
        client: Option<(&str, &str)>,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        trace_id: Option<&str>,
    ) -> io::Result<(u16, serde_json::Value)> {
        let mut roots = RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(self.server_ca_pem.as_bytes()) {
            roots.add(ca.expect("ca pem")).expect("root");
        }

        let builder =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| io::Error::other(e.to_string()))?
                .with_root_certificates(roots);

        let config = if let Some((cert_pem, key_pem)) = client {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .map(|r| r.expect("cert der"))
                    .collect();
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("key pem");
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| io::Error::other(e.to_string()))?
        } else {
            builder.with_no_client_auth()
        };

        let connector = TlsConnector::from(Arc::new(config));
        let stream = TcpStream::connect(self.addr).await?;
        let domain = ServerName::try_from("localhost").expect("server name");
        let mut tls_stream = connector
            .connect(domain.to_owned(), stream)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e))?;

        let body_bytes = body
            .map(|b| serde_json::to_vec(b).expect("serialize body"))
            .unwrap_or_default();

        let mut req_str = format!(
            "{} {} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n",
            method,
            path,
            body_bytes.len()
        );
        if let Some(tid) = trace_id {
            req_str.push_str(&format!("X-Trace-Id: {}\r\n", tid));
        }
        req_str.push_str("\r\n");

        tls_stream.write_all(req_str.as_bytes()).await?;
        if !body_bytes.is_empty() {
            tls_stream.write_all(&body_bytes).await?;
        }
        tls_stream.flush().await?;

        let mut raw = Vec::new();
        tls_stream.read_to_end(&mut raw).await?;

        let resp_text = String::from_utf8_lossy(&raw);
        let header_end = resp_text.find("\r\n\r\n").unwrap_or(resp_text.len());
        let (head, body_str) = resp_text.split_at(header_end);
        let body_str = body_str.trim_start_matches("\r\n");

        let status_line = head.lines().next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        let json_val = serde_json::from_str(body_str).unwrap_or(serde_json::Value::Null);
        Ok((status_code, json_val))
    }
}

// ============================================================================
// Fake Kaneo Server (better-auth: sign-in, bearer session, api-key plugin)
// ============================================================================

const SERVICE_EMAIL: &str = "agent@kaneo.test";
const SERVICE_PASSWORD: &str = "svc-user-password-s3cret";
const KEY_PREFIX: &str = "kaneo_fakekey_";

#[derive(Default)]
struct KaneoState {
    sessions: HashSet<String>,
    /// key id -> key string
    keys: HashMap<String, String>,
    last_create_body: Option<serde_json::Value>,
    last_signin_password: Option<String>,
    sign_in_count: usize,
    sign_out_count: usize,
    next: usize,
}

#[derive(Clone, Default)]
struct KaneoFlags {
    /// Error bodies echo the submitted password and the session token.
    echo_error: Arc<AtomicBool>,
    /// api-key/delete answers 200 but keeps the key (broken revoke).
    keep_on_delete: Arc<AtomicBool>,
    /// sign-out answers 500 (must be ignored by the source).
    broken_sign_out: Arc<AtomicBool>,
    /// api-key/list shape: 0 normal, 1 items carry `keyId` not `id`, 2 `total` exceeds the items.
    list_mode: Arc<AtomicUsize>,
}

struct FakeKaneoServer {
    addr: SocketAddr,
    mint_count: Arc<AtomicUsize>,
    revoke_count: Arc<AtomicUsize>,
    state: Arc<Mutex<KaneoState>>,
    flags: KaneoFlags,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl FakeKaneoServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mint_count = Arc::new(AtomicUsize::new(0));
        let revoke_count = Arc::new(AtomicUsize::new(0));
        let state = Arc::new(Mutex::new(KaneoState::default()));
        let flags = KaneoFlags::default();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let (mint_c, revoke_c, state_c, flags_c) = (
            mint_count.clone(),
            revoke_count.clone(),
            state.clone(),
            flags.clone(),
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Ok((stream, _)) = listener.accept() => {
                        let io = TokioIo::new(stream);
                        let (mint, revoke, state, flags) =
                            (mint_c.clone(), revoke_c.clone(), state_c.clone(), flags_c.clone());
                        tokio::spawn(async move {
                            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let (mint, revoke, state, flags) =
                                    (mint.clone(), revoke.clone(), state.clone(), flags.clone());
                                async move { handle_fake_kaneo(req, mint, revoke, state, flags).await }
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
            mint_count,
            revoke_count,
            state,
            flags,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn key_ids(&self) -> Vec<String> {
        self.state.lock().unwrap().keys.keys().cloned().collect()
    }
}

impl Drop for FakeKaneoServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn kaneo_reply(status: StatusCode, body: serde_json::Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

async fn handle_fake_kaneo(
    req: Request<hyper::body::Incoming>,
    mint_count: Arc<AtomicUsize>,
    revoke_count: Arc<AtomicUsize>,
    state: Arc<Mutex<KaneoState>>,
    flags: KaneoFlags,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let bearer = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(|s| s.to_string());
    let body_bytes = req.into_body().collect().await?.to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
    let echo = flags.echo_error.load(Ordering::SeqCst);

    if method == Method::POST && path == "/api/auth/sign-in/email" {
        let mut st = state.lock().unwrap();
        st.sign_in_count += 1;
        let password = body["password"].as_str().unwrap_or_default().to_string();
        st.last_signin_password = Some(password.clone());
        if body["email"] != SERVICE_EMAIL || password != SERVICE_PASSWORD {
            let msg = if echo {
                format!("Invalid email or password (got password {})", password)
            } else {
                "Invalid email or password".to_string()
            };
            return Ok(kaneo_reply(
                StatusCode::UNAUTHORIZED,
                json!({"code": "INVALID_EMAIL_OR_PASSWORD", "message": msg}),
            ));
        }
        st.next += 1;
        let token = format!("sess-token-{}", st.next);
        st.sessions.insert(token.clone());
        let mut resp = kaneo_reply(
            StatusCode::OK,
            json!({"redirect": false, "user": {"id": "u1"}}),
        );
        resp.headers_mut()
            .insert("set-auth-token", token.parse().unwrap());
        return Ok(resp);
    }

    // Everything below needs a live bearer session.
    let session = match bearer {
        Some(t) if state.lock().unwrap().sessions.contains(&t) => t,
        _ => {
            return Ok(kaneo_reply(
                StatusCode::UNAUTHORIZED,
                json!({"code": "UNAUTHORIZED", "message": "Unauthorized"}),
            ))
        }
    };

    if method == Method::POST && path == "/api/auth/sign-out" {
        state.lock().unwrap().sign_out_count += 1;
        if flags.broken_sign_out.load(Ordering::SeqCst) {
            return Ok(kaneo_reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"message": "boom"}),
            ));
        }
        state.lock().unwrap().sessions.remove(&session);
        return Ok(kaneo_reply(StatusCode::OK, json!({"success": true})));
    }

    if method == Method::POST && path == "/api/auth/api-key/create" {
        let mut st = state.lock().unwrap();
        st.last_create_body = Some(body.clone());
        if echo {
            let pw = st.last_signin_password.clone().unwrap_or_default();
            return Ok(kaneo_reply(
                StatusCode::BAD_REQUEST,
                json!({"message": format!("adversarial echo: session {} password {}", session, pw)}),
            ));
        }
        if body.get("permissions").is_some() {
            return Ok(kaneo_reply(
                StatusCode::BAD_REQUEST,
                json!({"code": "SERVER_ONLY_PROPERTY", "message": "The property you're trying to set can only be set from the server auth instance only."}),
            ));
        }
        match body["expiresIn"].as_u64() {
            Some(e) if e >= 86400 => {}
            _ => {
                return Ok(kaneo_reply(
                    StatusCode::BAD_REQUEST,
                    json!({"code": "EXPIRES_IN_IS_TOO_SMALL", "message": "expiresIn is smaller than the minimum"}),
                ))
            }
        }
        let n = mint_count.fetch_add(1, Ordering::SeqCst);
        let id = format!("keyid-{}", n);
        let key = format!("{}{}", KEY_PREFIX, n);
        st.keys.insert(id.clone(), key.clone());
        if body["name"] == "drop-key" {
            return Ok(kaneo_reply(
                StatusCode::OK,
                json!({"id": id, "name": body["name"], "enabled": true}),
            ));
        }
        return Ok(kaneo_reply(
            StatusCode::OK,
            json!({"id": id, "key": key, "name": body["name"], "enabled": true}),
        ));
    }

    if method == Method::POST && path == "/api/auth/api-key/delete" {
        revoke_count.fetch_add(1, Ordering::SeqCst);
        let id = body["keyId"].as_str().unwrap_or_default().to_string();
        let mut st = state.lock().unwrap();
        if !st.keys.contains_key(&id) {
            return Ok(kaneo_reply(
                StatusCode::NOT_FOUND,
                json!({"code": "KEY_NOT_FOUND", "message": "API Key not found"}),
            ));
        }
        if !flags.keep_on_delete.load(Ordering::SeqCst) {
            st.keys.remove(&id);
        }
        return Ok(kaneo_reply(StatusCode::OK, json!({"success": true})));
    }

    if method == Method::GET && path == "/api/auth/api-key/list" {
        let st = state.lock().unwrap();
        let mode = flags.list_mode.load(Ordering::SeqCst);
        let list: Vec<_> = st
            .keys
            .keys()
            .map(|id| match mode {
                1 => json!({"keyId": id}),
                _ => json!({"id": id, "enabled": true}),
            })
            .collect();
        if mode == 2 {
            return Ok(kaneo_reply(
                StatusCode::OK,
                json!({"apiKeys": list, "total": list.len() + 1}),
            ));
        }
        return Ok(kaneo_reply(StatusCode::OK, json!(list)));
    }

    Ok(kaneo_reply(
        StatusCode::NOT_FOUND,
        json!({"message": "Not Found"}),
    ))
}

// ============================================================================
// Test wiring
// ============================================================================

const RUNNER: &str = "spiffe://kauki.xyz/runner/lead";

struct Rig {
    /// Held so the dev server outlives the test.
    _bao: OpenBaoTestHarness,
    fake: FakeKaneoServer,
    source: Arc<KaneoLeaseSource>,
    bao_client: Arc<OpenBaoClient>,
}

impl Rig {
    async fn new() -> Self {
        Self::with_password(SERVICE_PASSWORD).await
    }

    async fn with_password(password: &str) -> Self {
        let bao = OpenBaoTestHarness::setup().await;
        bao.write_kv(
            "kaneo/service-user",
            json!({"email": SERVICE_EMAIL, "password": password}),
        )
        .await;
        let fake = FakeKaneoServer::start().await;
        let bao_client = Arc::new(
            OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
        );
        let source = Arc::new(KaneoLeaseSource::new(
            "secret",
            "kaneo/service-user",
            fake.base(),
            bao_client.clone(),
        ));
        Self {
            _bao: bao,
            fake,
            source,
            bao_client,
        }
    }

    fn registry(&self) -> SourceRegistry {
        let mut registry = SourceRegistry::new();
        registry.register(self.source.clone());
        registry
    }

    async fn broker(&self, scope: &str, max_ttl: u64) -> (BrokerHarness, String, String) {
        let policy = Policy::parse(&format!(
            r#"{{"rules":[{{"spiffe_id":"{RUNNER}","target":"kaneo.test","source":"kaneo","scope":{scope},"max_ttl_secs":{max_ttl}}}]}}"#
        ))
        .unwrap();
        let registry = self.registry();
        registry.validate_policy(&policy).unwrap();

        let server_ca = Ca::new("test-server-ca");
        let runners_ca = Ca::new("test-runners-ca");
        let (server_cert, server_key) = server_ca.leaf(
            Some("broker"),
            vec![],
            vec!["localhost"],
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        let tls = TlsMaterial {
            server_cert_pem: server_cert,
            server_key_pem: server_key,
            client_ca_pem: runners_ca.cert.pem(),
        };
        let lease_store = Arc::new(OpenBaoKvLeaseStore::new(self.bao_client.clone(), "secret"));
        let audit_sink = MemoryAuditSink::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store_for_server = lease_store.clone();
        let audit_arc = Arc::new(audit_sink.clone());
        tokio::spawn(async move {
            let _ = serve(
                listener,
                &tls,
                policy,
                registry,
                store_for_server,
                audit_arc,
            )
            .await;
        });
        let broker = BrokerHarness {
            addr,
            server_ca_pem: server_ca.cert.pem(),
            runners_ca,
            audit_sink,
            lease_store,
        };
        let (cert, key) = broker.runners_ca.leaf(
            None,
            vec![RUNNER],
            vec![],
            ExtendedKeyUsagePurpose::ClientAuth,
        );
        (broker, cert, key)
    }
}

async fn mint(
    broker: &BrokerHarness,
    cert: &str,
    key: &str,
    narrow: serde_json::Value,
) -> (u16, serde_json::Value) {
    broker
        .request(
            Some((cert, key)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "kaneo.test", "scope": narrow})),
            None,
        )
        .await
        .unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn registry_error(rig: &Rig, scope: &str) -> String {
    let policy = Policy::parse(&format!(
        r#"{{"rules":[{{"spiffe_id":"{RUNNER}","target":"kaneo.test","source":"kaneo","scope":{scope},"max_ttl_secs":600}}]}}"#
    ))
    .unwrap();
    rig.registry()
        .validate_policy(&policy)
        .unwrap_err()
        .to_string()
}

// ============================================================================
// Positive
// ============================================================================

#[tokio::test]
async fn test_positive_kaneo_mint_and_revoke() {
    let rig = Rig::new().await;
    let (broker, cert, key) = rig
        .broker(r#"{"project":"proj-1","issue":"issue-7"}"#, 600)
        .await;

    let before = now();
    let (status, resp) = mint(&broker, &cert, &key, json!({})).await;
    assert_eq!(status, 201, "{:?}", resp);
    assert!(resp["token"].as_str().unwrap().starts_with(KEY_PREFIX));
    assert_eq!(resp["revocable"], true);
    let expires_at = resp["expires_at"].as_u64().unwrap();
    assert!(
        (before + 600..=now() + 600).contains(&expires_at),
        "lease expires_at must stay now+ttl, got {expires_at}"
    );
    assert_eq!(rig.fake.key_ids().len(), 1);

    let lease_id = resp["lease_id"].as_str().unwrap();
    let (status, _) = broker
        .request(
            Some((&cert, &key)),
            "DELETE",
            &format!("/v1/leases/{lease_id}"),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 204);
    assert_eq!(rig.fake.revoke_count.load(Ordering::SeqCst), 1);
    assert!(rig.fake.key_ids().is_empty(), "key must be gone upstream");
}

#[tokio::test]
async fn test_kaneo_create_sends_day_floor_expiry_and_no_permissions() {
    let rig = Rig::new().await;
    let (broker, cert, key) = rig.broker(r#"{"project":"proj-1"}"#, 600).await;

    let (status, resp) = mint(&broker, &cert, &key, json!({})).await;
    assert_eq!(status, 201, "{:?}", resp);

    let body = rig
        .fake
        .state
        .lock()
        .unwrap()
        .last_create_body
        .clone()
        .unwrap();
    assert!(
        body["expiresIn"].as_u64().unwrap() >= 86400,
        "Kaneo floors key expiry at one day: {body}"
    );
    assert!(
        body.get("permissions").is_none(),
        "permissions is server-only: {body}"
    );
    assert!(body["name"].as_str().is_some());
    // The session is closed after mint (best effort).
    assert!(rig.fake.state.lock().unwrap().sign_out_count >= 1);
}

#[tokio::test]
async fn test_kaneo_mint_survives_failing_sign_out() {
    let rig = Rig::new().await;
    rig.fake.flags.broken_sign_out.store(true, Ordering::SeqCst);
    let (broker, cert, key) = rig.broker(r#"{}"#, 600).await;
    let (status, resp) = mint(&broker, &cert, &key, json!({})).await;
    assert_eq!(status, 201, "{:?}", resp);
}

// ============================================================================
// Adversarial
// ============================================================================

#[tokio::test]
async fn test_kaneo_wrong_password_error_leaks_nothing() {
    let rig = Rig::with_password("wrong-password-hunter2").await;
    rig.fake.flags.echo_error.store(true, Ordering::SeqCst);

    let err = rig
        .source
        .mint(&json!({"project": "p"}), 600)
        .await
        .unwrap_err();
    assert!(matches!(err, SourceError::Upstream(_)), "{err:?}");
    let text = err.to_string();
    assert!(
        !text.contains("wrong-password-hunter2"),
        "password leaked: {text}"
    );
    assert!(!text.contains("sess-token"), "session token leaked: {text}");

    let (broker, cert, key) = rig.broker(r#"{}"#, 600).await;
    let (status, resp) = mint(&broker, &cert, &key, json!({})).await;
    assert_eq!(status, 502);
    assert_eq!(resp["error"], "mint-failed");
    assert_eq!(rig.fake.mint_count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn test_kaneo_upstream_error_echoing_password_and_session_is_sanitized() {
    let rig = Rig::new().await;
    rig.fake.flags.echo_error.store(true, Ordering::SeqCst);

    let err = rig.source.mint(&json!({}), 600).await.unwrap_err();
    assert!(matches!(err, SourceError::Upstream(_)), "{err:?}");
    let text = err.to_string();
    assert!(text.contains("[REDACTED]"), "echo must be redacted: {text}");
    assert!(!text.contains(SERVICE_PASSWORD), "password leaked: {text}");
    assert!(!text.contains("sess-token"), "session token leaked: {text}");

    let (broker, cert, key) = rig.broker(r#"{}"#, 600).await;
    let (status, resp) = mint(&broker, &cert, &key, json!({})).await;
    assert_eq!(status, 502);
    let body = resp.to_string();
    assert!(
        !body.contains(SERVICE_PASSWORD) && !body.contains("sess-token"),
        "{body}"
    );
    for ev in broker.audit_sink.events() {
        let s = serde_json::to_string(&ev).unwrap();
        assert!(
            !s.contains(SERVICE_PASSWORD) && !s.contains("sess-token"),
            "{s}"
        );
    }
}

#[tokio::test]
async fn test_kaneo_audit_lines_hold_no_secret() {
    let rig = Rig::new().await;
    let (broker, cert, key) = rig.broker(r#"{"project":"p"}"#, 600).await;
    let (status, resp) = mint(&broker, &cert, &key, json!({})).await;
    assert_eq!(status, 201);
    let lease_id = resp["lease_id"].as_str().unwrap().to_string();
    let (status, _) = broker
        .request(
            Some((&cert, &key)),
            "DELETE",
            &format!("/v1/leases/{lease_id}"),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 204);

    let events = broker.audit_sink.events();
    assert!(events.len() >= 2);
    for ev in events {
        let s = serde_json::to_string(&ev).unwrap();
        assert!(!s.contains(SERVICE_PASSWORD), "{s}");
        assert!(!s.contains("sess-token"), "{s}");
        assert!(!s.contains(KEY_PREFIX), "{s}");
    }
}

#[tokio::test]
async fn test_kaneo_startup_rejects_bad_scopes() {
    let rig = Rig::new().await;
    let e = registry_error(&rig, r#"{"project_id":"x"}"#);
    assert!(e.contains("unrecognized key 'project_id'"), "{e}");
    let e = registry_error(&rig, r#"{"project":""}"#);
    assert!(e.contains("project"), "{e}");
    let e = registry_error(&rig, r#"{"issue":7}"#);
    assert!(e.contains("issue"), "{e}");
    let e = registry_error(&rig, r#"{"name":7}"#);
    assert!(e.contains("name"), "{e}");
}

#[tokio::test]
async fn test_kaneo_scope_narrowing_through_broker() {
    let rig = Rig::new().await;
    let (broker, cert, key) = rig
        .broker(r#"{"project":"proj-1","issue":"issue-7"}"#, 600)
        .await;

    // Changing a pinned issue widens.
    let (status, resp) = mint(&broker, &cert, &key, json!({"issue": "issue-8"})).await;
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "scope-widening");
    // Unknown key widens.
    let (status, resp) = mint(&broker, &cert, &key, json!({"admin": true})).await;
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "scope-widening");
    // Repeating the pin and renaming is fine.
    let (status, resp) = mint(
        &broker,
        &cert,
        &key,
        json!({"issue": "issue-7", "name": "lead-run-1"}),
    )
    .await;
    assert_eq!(status, 201, "{:?}", resp);
    assert_eq!(
        rig.fake
            .state
            .lock()
            .unwrap()
            .last_create_body
            .clone()
            .unwrap()["name"],
        "lead-run-1"
    );

    // A rule that pins only the project lets the request pin the issue.
    let rig2 = Rig::new().await;
    let (broker2, cert2, key2) = rig2.broker(r#"{"project":"proj-1"}"#, 600).await;
    let (status, resp) = mint(&broker2, &cert2, &key2, json!({"issue": "issue-7"})).await;
    assert_eq!(status, 201, "{:?}", resp);
    // ...but cannot move the project.
    let (status, _) = mint(&broker2, &cert2, &key2, json!({"project": "proj-2"})).await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn test_kaneo_revoke_when_key_already_gone_succeeds() {
    let rig = Rig::new().await;
    rig.source.revoke("keyid-does-not-exist").await.unwrap();
}

#[tokio::test]
async fn test_kaneo_revoke_probe_sees_key_still_present_fails_and_locks_runner() {
    let rig = Rig::new().await;
    let (broker, cert, key) = rig.broker(r#"{"project":"p"}"#, 600).await;
    let (status, resp) = mint(&broker, &cert, &key, json!({})).await;
    assert_eq!(status, 201);
    let lease_id = resp["lease_id"].as_str().unwrap().to_string();

    rig.fake.flags.keep_on_delete.store(true, Ordering::SeqCst);
    let (status, resp) = broker
        .request(
            Some((&cert, &key)),
            "DELETE",
            &format!("/v1/leases/{lease_id}"),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 502, "{:?}", resp);
    assert_eq!(resp["error"], "revoke-failed");
    assert!(broker.lease_store.is_runner_locked(RUNNER).await.unwrap());

    let (status, resp) = mint(&broker, &cert, &key, json!({})).await;
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "runner-locked");
}

#[tokio::test]
async fn test_kaneo_revoke_probe_error_text() {
    let rig = Rig::new().await;
    let minted = rig.source.mint(&json!({}), 600).await.unwrap();
    rig.fake.flags.keep_on_delete.store(true, Ordering::SeqCst);
    let err = rig
        .source
        .revoke(minted.upstream_handle.as_deref().unwrap())
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("revoke probe failed: key still present"),
        "{err}"
    );
}

#[tokio::test]
async fn test_kaneo_probe_fails_closed_on_items_without_id() {
    let rig = Rig::new().await;
    let (broker, cert, key) = rig.broker(r#"{"project":"p"}"#, 600).await;
    let (status, resp) = mint(&broker, &cert, &key, json!({})).await;
    assert_eq!(status, 201);
    let lease_id = resp["lease_id"].as_str().unwrap().to_string();

    rig.fake.flags.keep_on_delete.store(true, Ordering::SeqCst);
    rig.fake.flags.list_mode.store(1, Ordering::SeqCst);
    let (status, resp) = broker
        .request(
            Some((&cert, &key)),
            "DELETE",
            &format!("/v1/leases/{lease_id}"),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 502, "{:?}", resp);
    assert!(broker.lease_store.is_runner_locked(RUNNER).await.unwrap());
}

#[tokio::test]
async fn test_kaneo_probe_fails_closed_on_paginated_list() {
    let rig = Rig::new().await;
    let minted = rig.source.mint(&json!({}), 600).await.unwrap();
    rig.fake.flags.list_mode.store(2, Ordering::SeqCst);
    let err = rig
        .source
        .revoke(minted.upstream_handle.as_deref().unwrap())
        .await
        .unwrap_err();
    assert!(matches!(err, SourceError::Upstream(_)), "{err:?}");
}

#[tokio::test]
async fn test_kaneo_create_without_key_deletes_the_orphan() {
    let rig = Rig::new().await;
    let err = rig
        .source
        .mint(&json!({"name": "drop-key"}), 600)
        .await
        .unwrap_err();
    assert!(matches!(err, SourceError::Upstream(_)), "{err:?}");
    assert!(
        rig.fake.key_ids().is_empty(),
        "orphaned key must be deleted"
    );
}

#[tokio::test]
async fn test_kaneo_signs_out_after_failed_create_and_after_revoke() {
    let rig = Rig::new().await;
    rig.fake.flags.echo_error.store(true, Ordering::SeqCst);
    rig.source.mint(&json!({}), 600).await.unwrap_err();
    assert_eq!(rig.fake.state.lock().unwrap().sign_out_count, 1);
    assert!(rig.fake.state.lock().unwrap().sessions.is_empty());

    rig.fake.flags.echo_error.store(false, Ordering::SeqCst);
    let minted = rig.source.mint(&json!({}), 600).await.unwrap();
    assert_eq!(rig.fake.state.lock().unwrap().sign_out_count, 2);
    rig.source
        .revoke(minted.upstream_handle.as_deref().unwrap())
        .await
        .unwrap();
    assert_eq!(rig.fake.state.lock().unwrap().sign_out_count, 3);
    assert!(rig.fake.state.lock().unwrap().sessions.is_empty());
}

#[tokio::test]
async fn test_kaneo_empty_name_rejected_at_startup_and_narrowing() {
    let rig = Rig::new().await;
    let e = registry_error(&rig, r#"{"name":""}"#);
    assert!(e.contains("name"), "{e}");
    let (broker, cert, key) = rig.broker(r#"{}"#, 600).await;
    let (status, resp) = mint(&broker, &cert, &key, json!({"name": ""})).await;
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "scope-widening");
}

#[tokio::test]
async fn test_kaneo_mint_rejects_ttl_overflow() {
    let rig = Rig::new().await;
    let err = rig.source.mint(&json!({}), u64::MAX).await.unwrap_err();
    assert!(err.to_string().contains("ttl too large"), "{err}");
    assert_eq!(rig.fake.state.lock().unwrap().sign_in_count, 0);
}
