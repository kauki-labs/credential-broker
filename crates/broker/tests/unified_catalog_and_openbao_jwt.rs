//! Positive and adversarial integration tests for Block 2:
//! Policy target catalog, round-robin KV pool source, pass-through source, and OpenBao EdDSA JWT memory source.

mod common;

use std::{
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    sync::Arc,
};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::openbao_server::OpenBaoServer;
use credential_broker::{
    audit::MemoryAuditSink,
    openbao::OpenBaoClient,
    policy::{Policy, PolicyError},
    server::{serve, TlsMaterial},
    source::{InMemoryLeaseStore, LeaseStore, SourceRegistry},
    sources::{OpenBaoJwtSource, OpenBaoKvPoolSource, PassThroughSource},
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use ring::signature::{UnparsedPublicKey, ED25519};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    ClientConfig, RootCertStore,
};
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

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

struct TestOpenBaoHarness {
    server: OpenBaoServer,
    client: reqwest::Client,
    pub _token_file_dir: TempDir,
    pub token_file_path: std::path::PathBuf,
}

impl TestOpenBaoHarness {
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

        // 2. Mount broker kv-v2
        let res = client
            .post(format!("{}/v1/sys/mounts/broker", server.address))
            .header("X-Vault-Token", &server.root_token)
            .json(&json!({ "type": "kv", "options": { "version": "2" } }))
            .send()
            .await
            .expect("mount broker kv-v2");
        assert!(
            res.status().is_success() || res.status() == reqwest::StatusCode::BAD_REQUEST,
            "failed to mount broker kv-v2"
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
            _token_file_dir: token_file_dir,
            token_file_path,
        }
    }

    async fn create_ed25519_transit_key(&self, name: &str) {
        let res = self
            .client
            .post(format!("{}/v1/transit/keys/{}", self.server.address, name))
            .header("X-Vault-Token", &self.server.root_token)
            .json(&json!({
                "type": "ed25519",
                "exportable": false
            }))
            .send()
            .await
            .expect("create ed25519 key");
        assert!(res.status().is_success(), "failed to create ed25519 key");
    }

    async fn get_transit_public_key(&self, key_name: &str, version: u64) -> Vec<u8> {
        let res = self
            .client
            .get(format!(
                "{}/v1/transit/keys/{}",
                self.server.address, key_name
            ))
            .header("X-Vault-Token", &self.server.root_token)
            .send()
            .await
            .expect("read transit key");
        assert!(res.status().is_success());
        let body: serde_json::Value = res.json().await.unwrap();
        let pub_key_b64 = body["data"]["keys"][version.to_string()]["public_key"]
            .as_str()
            .expect("public_key b64");
        base64::engine::general_purpose::STANDARD
            .decode(pub_key_b64)
            .expect("decode b64 ed25519 pubkey")
    }

    async fn write_broker_kv(&self, path: &str, data: serde_json::Value) {
        let url = format!(
            "{}/v1/broker/data/{}",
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
        assert!(res.status().is_success(), "failed to write broker kv");
    }
}

struct TestBrokerHarness {
    addr: SocketAddr,
    server_ca_pem: String,
    runners_ca: Ca,
    pub audit_sink: MemoryAuditSink,
}

impl TestBrokerHarness {
    async fn request(
        &self,
        client: Option<(&str, &str)>,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        trace_id: Option<&str>,
    ) -> io::Result<(u16, serde_json::Value, String)> {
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
        Ok((status_code, json_val, resp_text.to_string()))
    }
}

async fn spawn_test_broker(
    policy_json: &str,
    sources: SourceRegistry,
    store: Arc<dyn LeaseStore>,
) -> TestBrokerHarness {
    let server_ca = Ca::new("Test Server CA");
    let runners_ca = Ca::new("Test Runners CA");

    let (server_cert, server_key) = server_ca.leaf(
        Some("localhost"),
        vec![],
        vec!["localhost"],
        ExtendedKeyUsagePurpose::ServerAuth,
    );

    let tls = TlsMaterial {
        server_cert_pem: server_cert,
        server_key_pem: server_key,
        client_ca_pem: runners_ca.cert.pem(),
    };

    let policy = Policy::parse(policy_json).expect("valid policy");
    sources.validate_policy(&policy).expect("sources validate");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let audit_sink = MemoryAuditSink::new();
    let audit_c = Arc::new(audit_sink.clone());

    tokio::spawn(async move {
        let _ = serve(listener, &tls, policy, sources, store, audit_c).await;
    });

    TestBrokerHarness {
        addr,
        server_ca_pem: server_ca.cert.pem(),
        runners_ca,
        audit_sink,
    }
}

#[tokio::test]
async fn test_deterministic_round_robin_pool() {
    let bao = TestOpenBaoHarness::setup().await;

    // Seed mock OpenBao with pools/claude-oauth/{bp,hopr}
    bao.write_broker_kv("pools/claude-oauth/bp", json!({"token": "secret-bp-token"}))
        .await;
    bao.write_broker_kv(
        "pools/claude-oauth/hopr",
        json!({"api_key": "secret-hopr-token"}),
    )
    .await;

    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let pool_source = Arc::new(OpenBaoKvPoolSource::new("broker", bao_client));

    let mut reg = SourceRegistry::new();
    reg.register(pool_source);

    let policy_json = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "api.anthropic.com",
          "source": "kv-pool",
          "scope": {"pool": "claude-oauth"},
          "max_ttl_secs": 3600,
          "upstream_url": "https://api.anthropic.com",
          "delivery_mode": "round_robin",
          "injection": {
            "header_name": "x-api-key",
            "extra_headers": {"anthropic-beta": "oauth-2025-04-20"}
          }
        }
      ]
    }"#;

    let store = Arc::new(InMemoryLeaseStore::new());
    let harness = spawn_test_broker(policy_json, reg, store).await;

    let (runner_cert, runner_key) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let client = (&runner_cert[..], &runner_key[..]);

    // Send 4 requests and check deterministic rotation: bp -> hopr -> bp -> hopr
    let mut tokens = Vec::new();
    for _ in 0..4 {
        let (status, body, _raw) = harness
            .request(
                Some(client),
                "POST",
                "/v1/leases",
                Some(&json!({"target": "api.anthropic.com"})),
                None,
            )
            .await
            .expect("request");
        assert_eq!(status, 201, "expected 201 Created: {:?}", body);
        assert_eq!(body["route"]["delivery_mode"], "round_robin");
        assert_eq!(body["route"]["upstream_url"], "https://api.anthropic.com");
        assert_eq!(body["route"]["injection"]["header_name"], "x-api-key");
        assert_eq!(
            body["route"]["injection"]["extra_headers"]["anthropic-beta"],
            "oauth-2025-04-20"
        );
        tokens.push(body["token"].as_str().unwrap().to_string());
    }

    assert_eq!(
        tokens,
        vec![
            "secret-bp-token",
            "secret-hopr-token",
            "secret-bp-token",
            "secret-hopr-token"
        ]
    );

    // Verify /metrics contains counter for pool selections
    let (m_status, _, m_text) = harness
        .request(Some(client), "GET", "/metrics", None, None)
        .await
        .expect("metrics");
    assert_eq!(m_status, 200);
    assert!(
        m_text.contains(r#"broker_pool_selections_total{account="bp",pool="claude-oauth"} 2"#)
            || m_text
                .contains(r#"broker_pool_selections_total{pool="claude-oauth",account="bp"} 2"#)
    );
    assert!(
        m_text.contains(r#"broker_pool_selections_total{account="hopr",pool="claude-oauth"} 2"#)
            || m_text
                .contains(r#"broker_pool_selections_total{pool="claude-oauth",account="hopr"} 2"#)
    );

    // INV-6: Verify zero secret bytes in audit sink
    let events = harness.audit_sink.events();
    for ev in events {
        let ev_str = serde_json::to_string(&ev).unwrap();
        assert!(!ev_str.contains("secret-bp-token"));
        assert!(!ev_str.contains("secret-hopr-token"));
    }
}

#[tokio::test]
async fn test_openbao_jwt_mint_revoke_and_gc() {
    let bao = TestOpenBaoHarness::setup().await;
    bao.create_ed25519_transit_key("memory-token").await;
    let pub_key_bytes = bao.get_transit_public_key("memory-token", 1).await;

    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let jwt_source = Arc::new(OpenBaoJwtSource::new(
        "transit",
        "memory-token",
        "broker",
        "revocations/memory",
        bao_client.clone(),
    ));

    let mut reg = SourceRegistry::new();
    reg.register(jwt_source.clone());

    let policy_json = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "memory-sandbox.apps.int.kauki.xyz",
          "source": "openbao-jwt",
          "scope": {"allowed_banks": ["org/curated:ro", "sandbox/*:rw"]},
          "max_ttl_secs": 1800,
          "upstream_url": "https://memory-sandbox.apps.int.kauki.xyz",
          "delivery_mode": "mint",
          "injection": {
            "header_name": "authorization",
            "scheme": "Bearer"
          }
        }
      ]
    }"#;

    let store = Arc::new(InMemoryLeaseStore::new());
    let harness = spawn_test_broker(policy_json, reg, store).await;

    let (runner_cert, runner_key) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let client = (&runner_cert[..], &runner_key[..]);

    // 1. Mint lease
    let (status, body, _) = harness
        .request(
            Some(client),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "memory-sandbox.apps.int.kauki.xyz",
                "scope_narrow": {
                    "mounts": [{"bank": "org/curated", "mode": "ro"}]
                }
            })),
            None,
        )
        .await
        .expect("mint request");

    assert_eq!(status, 201, "expected 201: {:?}", body);
    assert_eq!(body["revocable"], true);
    assert_eq!(body["route"]["delivery_mode"], "mint");

    let lease_id = body["lease_id"].as_str().expect("lease_id").to_string();
    let jwt_str = body["token"].as_str().expect("token string");

    // Split and verify JWT compact format
    let parts: Vec<&str> = jwt_str.split('.').collect();
    assert_eq!(parts.len(), 3, "expected 3-part compact JWT");

    // Verify header
    let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).expect("decode header");
    let header: serde_json::Value = serde_json::from_slice(&header_bytes).unwrap();
    assert_eq!(header["alg"], "EdDSA");
    assert_eq!(header["typ"], "JWT");
    assert_eq!(header["kid"], "v1");

    // Verify claims
    let claims_bytes = URL_SAFE_NO_PAD.decode(parts[1]).expect("decode payload");
    let claims: serde_json::Value = serde_json::from_slice(&claims_bytes).unwrap();
    assert_eq!(claims["iss"], "openbao:memory-token");
    assert_eq!(claims["aud"], "memory-sandbox");
    assert_eq!(claims["jti"], lease_id);
    assert_eq!(claims["sub"], "spiffe://kauki.xyz/runner/pilot");
    assert_eq!(claims["trust_stamp"], "untrusted");
    assert_eq!(
        claims["mounts"],
        json!([{"bank": "org/curated", "mode": "ro"}])
    );

    // Verify EdDSA signature against public key
    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("decode signature");
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let verifier = UnparsedPublicKey::new(&ED25519, &pub_key_bytes);
    verifier
        .verify(signing_input.as_bytes(), &sig_bytes)
        .expect("signature must verify against OpenBao public key");

    // 2. Revoke lease
    let (del_status, _, _) = harness
        .request(
            Some(client),
            "DELETE",
            &format!("/v1/leases/{}", lease_id),
            None,
            None,
        )
        .await
        .expect("delete lease");
    assert!(
        del_status == 200 || del_status == 204,
        "expected 200 or 204, got {}",
        del_status
    );

    // Verify OpenBao has revocation tombstone under broker/data/revocations/memory/<jti>
    let tombstone = bao_client
        .kv_read("broker", &format!("revocations/memory/{}", lease_id))
        .await
        .expect("kv read")
        .expect("tombstone exists");
    assert!(tombstone["revoked_at"].is_number());
    assert!(tombstone["exp"].is_number());

    // 3. Trigger GC purge: entries with now > exp + 60 get deleted
    let exp = tombstone["exp"].as_u64().unwrap();
    let purged_count = jwt_source
        .purge_expired_revocations(exp + 61)
        .await
        .expect("purge gc");
    assert_eq!(purged_count, 1);

    // Check tombstone is gone
    let after_purge = bao_client
        .kv_read("broker", &format!("revocations/memory/{}", lease_id))
        .await
        .expect("kv read after purge");
    assert!(after_purge.is_none());

    // Check /metrics contains broker_revocation_gc_purged_total
    let (m_status, _, m_text) = harness
        .request(Some(client), "GET", "/metrics", None, None)
        .await
        .expect("metrics");
    assert_eq!(m_status, 200);
    assert!(m_text.contains("broker_revocation_gc_purged_total 1"));
}

#[tokio::test]
async fn test_pass_through_returns_null_token_and_zero_openbao_calls() {
    let pt_source = Arc::new(PassThroughSource::new());
    let mut reg = SourceRegistry::new();
    reg.register(pt_source);

    let policy_json = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "example.com",
          "source": "pass-through",
          "max_ttl_secs": 3600,
          "upstream_url": "https://example.com",
          "delivery_mode": "pass_through"
        }
      ]
    }"#;

    let store = Arc::new(InMemoryLeaseStore::new());
    let harness = spawn_test_broker(policy_json, reg, store).await;

    let (runner_cert, runner_key) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let client = (&runner_cert[..], &runner_key[..]);

    let (status, body, _) = harness
        .request(
            Some(client),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "example.com"})),
            None,
        )
        .await
        .expect("request");

    assert_eq!(status, 201);
    assert!(
        body["token"].is_null(),
        "expected token: null for pass_through"
    );
    assert_eq!(body["route"]["delivery_mode"], "pass_through");
    assert_eq!(body["route"]["upstream_url"], "https://example.com");
    assert!(body["route"]["injection"].is_null());
    assert_eq!(body["revocable"], false);
}

#[tokio::test]
async fn test_adversarial_bank_ceiling_widening_refused() {
    let bao = TestOpenBaoHarness::setup().await;
    bao.create_ed25519_transit_key("memory-token").await;

    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let jwt_source = Arc::new(OpenBaoJwtSource::new(
        "transit",
        "memory-token",
        "broker",
        "revocations/memory",
        bao_client.clone(),
    ));

    let mut reg = SourceRegistry::new();
    reg.register(jwt_source);

    let policy_json = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "memory-sandbox.apps.int.kauki.xyz",
          "source": "openbao-jwt",
          "scope": {"allowed_banks": ["org/curated:ro", "sandbox/*:rw"]},
          "max_ttl_secs": 1800,
          "upstream_url": "https://memory-sandbox.apps.int.kauki.xyz",
          "delivery_mode": "mint",
          "injection": {
            "header_name": "authorization",
            "scheme": "Bearer"
          }
        }
      ]
    }"#;

    let store = Arc::new(InMemoryLeaseStore::new());
    let harness = spawn_test_broker(policy_json, reg, store).await;

    let (runner_cert, runner_key) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let client = (&runner_cert[..], &runner_key[..]);

    // 1. Try to escalate mode from ro to rw on org/curated
    let (status1, body1, _) = harness
        .request(
            Some(client),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "memory-sandbox.apps.int.kauki.xyz",
                "scope_narrow": {
                    "mounts": [{"bank": "org/curated", "mode": "rw"}]
                }
            })),
            None,
        )
        .await
        .expect("request 1");
    assert_eq!(status1, 403);
    assert_eq!(body1["error"], "scope-widening");

    // 2. Try to request bank outside allowed ceiling (prod/secrets)
    let (status2, body2, _) = harness
        .request(
            Some(client),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "memory-sandbox.apps.int.kauki.xyz",
                "scope_narrow": {
                    "mounts": [{"bank": "prod/secrets", "mode": "ro"}]
                }
            })),
            None,
        )
        .await
        .expect("request 2");
    assert_eq!(status2, 403);
    assert_eq!(body2["error"], "scope-widening");

    // 3. (a) Try to request "sandbox/" against "sandbox/*:rw"
    let (status3, body3, _) = harness
        .request(
            Some(client),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "memory-sandbox.apps.int.kauki.xyz",
                "scope_narrow": {
                    "mounts": [{"bank": "sandbox/", "mode": "ro"}]
                }
            })),
            None,
        )
        .await
        .expect("request 3");
    assert_eq!(status3, 403);
    assert_eq!(body3["error"], "scope-widening");

    // 4. (b) Try duplicate bank mounts in same request
    let (status4, body4, _) = harness
        .request(
            Some(client),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "memory-sandbox.apps.int.kauki.xyz",
                "scope_narrow": {
                    "mounts": [
                        {"bank": "org/curated", "mode": "ro"},
                        {"bank": "org/curated", "mode": "rw"}
                    ]
                }
            })),
            None,
        )
        .await
        .expect("request 4");
    assert_eq!(status4, 403);
    assert_eq!(body4["error"], "scope-widening");

    // 5. Check /metrics increments denials_total
    let (m_status, _, m_text) = harness
        .request(Some(client), "GET", "/metrics", None, None)
        .await
        .expect("metrics");
    assert_eq!(m_status, 200);
    assert!(m_text.contains("denials_total 4"));
}

#[tokio::test]
async fn test_adversarial_revoke_openbao_failure_locks_runner() {
    let bao = TestOpenBaoHarness::setup().await;
    bao.create_ed25519_transit_key("memory-token").await;

    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let jwt_source = Arc::new(OpenBaoJwtSource::new(
        "transit",
        "memory-token",
        "broker",
        "revocations/memory",
        bao_client.clone(),
    ));

    let mut reg = SourceRegistry::new();
    reg.register(jwt_source);

    let policy_json = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "memory-sandbox.apps.int.kauki.xyz",
          "source": "openbao-jwt",
          "scope": {"allowed_banks": ["sandbox/*:rw"]},
          "max_ttl_secs": 1800,
          "upstream_url": "https://memory-sandbox.apps.int.kauki.xyz",
          "delivery_mode": "mint",
          "injection": {
            "header_name": "authorization",
            "scheme": "Bearer"
          }
        }
      ]
    }"#;

    let store = Arc::new(InMemoryLeaseStore::new());
    let harness = spawn_test_broker(policy_json, reg, store.clone()).await;

    let (runner_cert, runner_key) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let client = (&runner_cert[..], &runner_key[..]);

    // 1. Mint lease
    let (status, body, _) = harness
        .request(
            Some(client),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "memory-sandbox.apps.int.kauki.xyz",
                "scope_narrow": {
                    "mounts": [{"bank": "sandbox/run-1", "mode": "rw"}]
                }
            })),
            None,
        )
        .await
        .expect("mint request");
    assert_eq!(status, 201);
    let lease_id = body["lease_id"].as_str().unwrap();

    // 2. Kill OpenBao server to simulate downstream failure on revocation write
    let mut server = bao.server;
    server.stop();

    // 3. DELETE lease: must fail because OpenBao write failed, locking runner
    let (del_status, _, _) = harness
        .request(
            Some(client),
            "DELETE",
            &format!("/v1/leases/{}", lease_id),
            None,
            None,
        )
        .await
        .expect("delete lease");
    assert_ne!(
        del_status, 200,
        "DELETE must not return 200 on revoke failure"
    );

    // INV-5: Runner is now locked out
    assert!(store
        .is_runner_locked("spiffe://kauki.xyz/runner/pilot")
        .await
        .unwrap());

    // Subsequent POST /v1/leases must return 403 runner-locked
    let (status_post, body_post, _) = harness
        .request(
            Some(client),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "memory-sandbox.apps.int.kauki.xyz",
                "scope_narrow": {
                    "mounts": [{"bank": "sandbox/run-1", "mode": "rw"}]
                }
            })),
            None,
        )
        .await
        .expect("second mint request");
    assert_eq!(status_post, 403);
    assert_eq!(body_post["error"], "runner-locked");
}

#[test]
fn test_adversarial_invalid_policy_json_fails_startup() {
    // 1. http:// upstream_url
    let p1 = r#"{
      "rules": [{
        "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
        "target": "api.test.com",
        "source": "pass-through",
        "max_ttl_secs": 60,
        "upstream_url": "http://api.test.com",
        "delivery_mode": "pass_through"
      }]
    }"#;
    assert!(matches!(Policy::parse(p1), Err(PolicyError::Invalid(_))));

    // 2. Forbidden header in injection
    let p2 = r#"{
      "rules": [{
        "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
        "target": "api.test.com",
        "source": "kv-pool",
        "scope": {"pool": "test"},
        "max_ttl_secs": 60,
        "upstream_url": "https://api.test.com",
        "delivery_mode": "round_robin",
        "injection": {
          "header_name": "Host"
        }
      }]
    }"#;
    assert!(matches!(Policy::parse(p2), Err(PolicyError::Invalid(_))));

    // 3. Forbidden header in extra_headers
    let p3 = r#"{
      "rules": [{
        "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
        "target": "api.test.com",
        "source": "kv-pool",
        "scope": {"pool": "test"},
        "max_ttl_secs": 60,
        "upstream_url": "https://api.test.com",
        "delivery_mode": "round_robin",
        "injection": {
          "header_name": "x-api-key",
          "extra_headers": {"Connection": "close"}
        }
      }]
    }"#;
    assert!(matches!(Policy::parse(p3), Err(PolicyError::Invalid(_))));

    // 4. pass_through with injection
    let p4 = r#"{
      "rules": [{
        "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
        "target": "api.test.com",
        "source": "pass-through",
        "max_ttl_secs": 60,
        "upstream_url": "https://api.test.com",
        "delivery_mode": "pass_through",
        "injection": {
          "header_name": "x-token"
        }
      }]
    }"#;
    assert!(matches!(Policy::parse(p4), Err(PolicyError::Invalid(_))));

    // 5. Empty pool name
    let p5 = r#"{
      "rules": [{
        "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
        "target": "api.test.com",
        "source": "kv-pool",
        "scope": {"pool": "   "},
        "max_ttl_secs": 60,
        "upstream_url": "https://api.test.com",
        "delivery_mode": "round_robin",
        "injection": {
          "header_name": "x-token"
        }
      }]
    }"#;
    assert!(matches!(Policy::parse(p5), Err(PolicyError::Invalid(_))));
}
