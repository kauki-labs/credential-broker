//! Integration and acceptance test suite for Block 5:
//! Lease API, SPIFFE URI SAN mTLS authentication, CredentialSource trait & fail-closed audit.
use std::{
    io,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use credential_broker::{
    audit::MemoryAuditSink,
    policy::{Denied, Policy, PolicyError},
    server::{serve, TlsMaterial},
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
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsConnector;

const STANDARD_POLICY: &str = r#"{
  "rules": [
    {
      "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
      "target": "api.github.com",
      "source": "mock-github",
      "scope": {"repos": ["sandy", "lib"], "write": false},
      "max_ttl_secs": 3600
    },
    {
      "spiffe_id": "spiffe://kauki.xyz/runner/runner-b",
      "target": "api.github.com",
      "source": "mock-github",
      "scope": {"repos": ["sandy"], "write": true},
      "max_ttl_secs": 1800
    }
  ]
}"#;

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

    /// Generates a leaf cert signed by this CA.
    fn leaf(
        &self,
        cn: Option<&str>,
        san_uris: Vec<&str>,
        san_dns: Vec<&str>,
        usage: ExtendedKeyUsagePurpose,
        expired: bool,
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
        if expired {
            params.not_before = rcgen::date_time_ymd(2019, 1, 1);
            params.not_after = rcgen::date_time_ymd(2020, 1, 1);
        }
        let key = KeyPair::generate().expect("key");
        let cert = params.signed_by(&key, &self.cert, &self.key).expect("sign");
        (cert.pem(), key.serialize_pem())
    }
}

/// A configurable mock credential source for testing.
#[derive(Clone)]
struct MockSource {
    source_name: String,
    revocable: bool,
    fail_revoke: Arc<AtomicBool>,
    mint_count: Arc<AtomicUsize>,
    revoke_count: Arc<AtomicUsize>,
    revoked_handles: Arc<Mutex<Vec<String>>>,
}

impl MockSource {
    fn new(name: &str, revocable: bool) -> Self {
        Self {
            source_name: name.to_string(),
            revocable,
            fail_revoke: Arc::new(AtomicBool::new(false)),
            mint_count: Arc::new(AtomicUsize::new(0)),
            revoke_count: Arc::new(AtomicUsize::new(0)),
            revoked_handles: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl CredentialSource for MockSource {
    fn name(&self) -> &str {
        &self.source_name
    }

    fn validate_scope(&self, _scope: &serde_json::Value) -> Result<(), PolicyError> {
        Ok(())
    }

    fn validate_narrowing(
        &self,
        rule_scope: &serde_json::Value,
        req_narrow: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Denied> {
        validate_repo_write_narrowing(rule_scope, req_narrow)
    }

    fn mint<'a>(
        &'a self,
        _scope: &'a serde_json::Value,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        Box::pin(async move {
            let count = self.mint_count.fetch_add(1, Ordering::SeqCst);
            let handle = format!("handle-{}-{}", self.source_name, count);
            Ok(MintedLease {
                token: format!("ghs_secret_mock_token_{}", count),
                expires_at: Some(1_700_000_000 + ttl_secs),
                upstream_handle: Some(handle),
                revocable: self.revocable,
            })
        })
    }

    fn revoke<'a>(&'a self, handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move {
            self.revoke_count.fetch_add(1, Ordering::SeqCst);
            if self.fail_revoke.load(Ordering::SeqCst) {
                return Err(SourceError::RevokeFailed(format!(
                    "upstream rejected revoke of {}",
                    handle
                )));
            }
            self.revoked_handles
                .lock()
                .unwrap()
                .push(handle.to_string());
            Ok(())
        })
    }
}

struct Harness {
    addr: std::net::SocketAddr,
    runners_ca: Ca,
    server_ca_pem: String,
    mock_source: MockSource,
    audit_sink: MemoryAuditSink,
    #[allow(dead_code)]
    lease_store: InMemoryLeaseStore,
}

impl Harness {
    async fn start(policy_json: &str) -> Self {
        let server_ca = Ca::new("test-server-ca");
        let runners_ca = Ca::new("test-runners-ca");
        let (server_cert_pem, server_key_pem) = server_ca.leaf(
            Some("broker"),
            vec![],
            vec!["localhost"],
            ExtendedKeyUsagePurpose::ServerAuth,
            false,
        );
        let tls = TlsMaterial {
            server_cert_pem,
            server_key_pem,
            client_ca_pem: runners_ca.cert.pem(),
        };

        let mock_source = MockSource::new("mock-github", true);
        let mut registry = SourceRegistry::new();
        registry.register(Arc::new(mock_source.clone()));

        let policy = Policy::parse(policy_json).expect("valid policy");
        registry.validate_policy(&policy).expect("validate policy");

        let audit_sink = MemoryAuditSink::new();
        let lease_store = InMemoryLeaseStore::new();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let store_arc = Arc::new(lease_store.clone());
        let audit_arc = Arc::new(audit_sink.clone());

        tokio::spawn(async move {
            let _ = serve(listener, &tls, policy, registry, store_arc, audit_arc).await;
        });

        Self {
            addr,
            runners_ca,
            server_ca_pem: server_ca.cert.pem(),
            mock_source,
            audit_sink,
            lease_store,
        }
    }

    /// Performs an mTLS HTTP/1.1 request.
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

        let config = match client {
            Some((cert_pem, key_pem)) => {
                let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                    .map_err(|e| io::Error::other(e.to_string()))?;
                builder
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| io::Error::other(e.to_string()))?
            }
            None => builder.with_no_client_auth(),
        };

        let connector = TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect(self.addr).await?;
        let domain = ServerName::try_from("localhost".to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut tls = connector.connect(domain, tcp).await?;

        let body_bytes = body
            .map(|v| serde_json::to_vec(v).unwrap())
            .unwrap_or_default();
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            method,
            path,
            body_bytes.len()
        );
        if let Some(tid) = trace_id {
            req.push_str(&format!("X-Trace-Id: {}\r\n", tid));
        }
        req.push_str("\r\n");

        tls.write_all(req.as_bytes()).await?;
        if !body_bytes.is_empty() {
            tls.write_all(&body_bytes).await?;
        }
        tls.flush().await?;

        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).await?;
        let text = String::from_utf8_lossy(&raw);

        let mut parts = text.splitn(2, "\r\n\r\n");
        let header = parts.next().unwrap_or("");
        let body_str = parts.next().unwrap_or("");

        let status_line = header.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(500);

        let json_val = if body_str.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(body_str.trim()).unwrap_or(json!({ "raw": body_str }))
        };

        Ok((status, json_val))
    }
}

// ----------------------------------------------------------------------------
// Positive Tests
// ----------------------------------------------------------------------------

#[tokio::test]
async fn test_positive_spiffe_mtls_mint_and_revoke_lifecycle() {
    let harness = Harness::start(STANDARD_POLICY).await;

    // Issue client certificate with URI SAN spiffe://kauki.xyz/runner/pilot
    let (cert, key) = harness.runners_ca.leaf(
        Some("pilot-runner"),
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    // 1. POST /v1/leases (requesting valid target & narrowing, clamped TTL)
    let post_body = json!({
        "target": "api.github.com",
        "ttl_secs": 1800,
        "scope_narrow": {"repos": ["sandy"]}
    });

    let (status, resp) = harness
        .request(
            Some((&cert, &key)),
            "POST",
            "/v1/leases",
            Some(&post_body),
            Some("trace-pilot-1"),
        )
        .await
        .expect("request");

    assert_eq!(status, 201, "expected 201 Created: {:?}", resp);
    let lease_id = resp["lease_id"].as_str().expect("lease_id present");
    assert!(lease_id.starts_with("lease-"));
    let token = resp["token"].as_str().expect("token present");
    assert!(token.starts_with("ghs_secret_mock_token_"));
    assert_eq!(resp["revocable"], true);

    // Verify audit log has exactly 1 mint record with ZERO token bytes
    let events = harness.audit_sink.events();
    assert_eq!(events.len(), 1);
    let mint_event = &events[0];
    assert_eq!(mint_event.action, "mint");
    assert_eq!(mint_event.outcome, "ok");
    assert_eq!(mint_event.spiffe_id, "spiffe://kauki.xyz/runner/pilot");
    assert_eq!(mint_event.target, "api.github.com");
    assert_eq!(mint_event.trace_id.as_deref(), Some("trace-pilot-1"));
    assert_eq!(mint_event.lease_id.as_deref(), Some(lease_id));

    // String audit serialization must not contain token
    let audit_json = serde_json::to_string(mint_event).unwrap();
    assert!(!audit_json.contains(token));
    assert!(!audit_json.contains("ghs_secret"));

    // 2. DELETE /v1/leases/{id}
    let delete_path = format!("/v1/leases/{}", lease_id);
    let (status, _) = harness
        .request(
            Some((&cert, &key)),
            "DELETE",
            &delete_path,
            None,
            Some("trace-pilot-2"),
        )
        .await
        .expect("request");
    assert_eq!(status, 204, "expected 204 No Content");

    // Verify audit log has revoke event
    let events = harness.audit_sink.events();
    assert_eq!(events.len(), 2);
    let revoke_event = &events[1];
    assert_eq!(revoke_event.action, "revoke");
    assert_eq!(revoke_event.outcome, "ok");
    assert_eq!(revoke_event.lease_id.as_deref(), Some(lease_id));

    // Verify source revoke was called with upstream handle
    assert_eq!(harness.mock_source.revoke_count.load(Ordering::SeqCst), 1);
    assert_eq!(harness.mock_source.revoked_handles.lock().unwrap().len(), 1);

    // 3. Idempotent DELETE returns 204 again
    let (status, _) = harness
        .request(Some((&cert, &key)), "DELETE", &delete_path, None, None)
        .await
        .expect("request");
    assert_eq!(status, 204);
}

#[tokio::test]
async fn test_positive_pluggable_source_extensibility_without_modifying_server() {
    // Defines a completely custom source not hardcoded anywhere in server or policy
    struct DynamicCustomSource {
        called: Arc<AtomicBool>,
    }
    impl CredentialSource for DynamicCustomSource {
        fn name(&self) -> &str {
            "custom-vault-source"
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
                self.called.store(true, Ordering::SeqCst);
                Ok(MintedLease {
                    token: "custom-credential-1234".to_string(),
                    expires_at: Some(2_000_000_000),
                    upstream_handle: Some("custom-handle-1".to_string()),
                    revocable: true,
                })
            })
        }
        fn revoke<'a>(&'a self, _handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
            Box::pin(async move { Ok(()) })
        }
    }

    let policy_json = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/custom",
          "target": "custom.internal.vault",
          "source": "custom-vault-source",
          "scope": {},
          "max_ttl_secs": 600
        }
      ]
    }"#;

    let server_ca = Ca::new("ca1");
    let runners_ca = Ca::new("ca2");
    let (server_cert_pem, server_key_pem) = server_ca.leaf(
        Some("broker"),
        vec![],
        vec!["localhost"],
        ExtendedKeyUsagePurpose::ServerAuth,
        false,
    );
    let tls = TlsMaterial {
        server_cert_pem,
        server_key_pem,
        client_ca_pem: runners_ca.cert.pem(),
    };

    let called_flag = Arc::new(AtomicBool::new(false));
    let custom_src = DynamicCustomSource {
        called: Arc::clone(&called_flag),
    };
    let mut registry = SourceRegistry::new();
    registry.register(Arc::new(custom_src));

    let policy = Policy::parse(policy_json).unwrap();
    registry.validate_policy(&policy).unwrap();

    let store = Arc::new(InMemoryLeaseStore::new());
    let audit = Arc::new(MemoryAuditSink::new());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let _ = serve(listener, &tls, policy, registry, store, audit).await;
    });

    let (cert, key) = runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/custom"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    let harness = Harness {
        addr,
        runners_ca,
        server_ca_pem: server_ca.cert.pem(),
        mock_source: MockSource::new("mock", false),
        audit_sink: MemoryAuditSink::new(),
        lease_store: InMemoryLeaseStore::new(),
    };

    let (status, resp) = harness
        .request(
            Some((&cert, &key)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "custom.internal.vault"})),
            None,
        )
        .await
        .unwrap();

    assert_eq!(status, 201);
    assert_eq!(resp["token"], "custom-credential-1234");
    assert!(called_flag.load(Ordering::SeqCst));
}

#[tokio::test]
async fn test_positive_ttl_clamping_to_rule_maximum() {
    let harness = Harness::start(STANDARD_POLICY).await;
    let (cert, key) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    // Rule max_ttl_secs is 3600. Request 7200.
    let (status, resp) = harness
        .request(
            Some((&cert, &key)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com", "ttl_secs": 7200})),
            None,
        )
        .await
        .expect("req");

    assert_eq!(status, 201);
    // Expiry should reflect clamped 3600 secs
    let expires = resp["expires_at"].as_u64().unwrap();
    assert_eq!(expires, 1_700_000_000 + 3600);
}

// ----------------------------------------------------------------------------
// Adversarial Tests
// ----------------------------------------------------------------------------

#[tokio::test]
async fn test_adversarial_cn_only_cert_rejected_with_401() {
    let harness = Harness::start(STANDARD_POLICY).await;

    // CN is "spiffe://kauki.xyz/runner/pilot", but ZERO URI SANs!
    let (cert, key) = harness.runners_ca.leaf(
        Some("spiffe://kauki.xyz/runner/pilot"),
        vec![],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    let (status, resp) = harness
        .request(
            Some((&cert, &key)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com"})),
            None,
        )
        .await
        .expect("request succeeds at TLS level");

    assert_eq!(
        status, 401,
        "expected HTTP 401 for CN-only cert: {:?}",
        resp
    );
}

#[tokio::test]
async fn test_adversarial_multi_san_cert_rejected_with_401() {
    let harness = Harness::start(STANDARD_POLICY).await;

    // Two SPIFFE URI SANs
    let (cert, key) = harness.runners_ca.leaf(
        Some("pilot"),
        vec![
            "spiffe://kauki.xyz/runner/pilot",
            "spiffe://kauki.xyz/runner/backup",
        ],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    let (status, resp) = harness
        .request(
            Some((&cert, &key)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com"})),
            None,
        )
        .await
        .expect("request succeeds at TLS level");

    assert_eq!(
        status, 401,
        "expected HTTP 401 for ambiguous multi-SAN cert: {:?}",
        resp
    );
}

#[tokio::test]
async fn test_adversarial_foreign_ca_fails_tls_handshake() {
    let harness = Harness::start(STANDARD_POLICY).await;
    let foreign_ca = Ca::new("foreign-ca");
    let (cert, key) = foreign_ca.leaf(
        Some("pilot"),
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    let res = harness
        .request(
            Some((&cert, &key)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com"})),
            None,
        )
        .await;

    assert!(res.is_err(), "foreign CA must fail TLS handshake");
}

#[tokio::test]
async fn test_adversarial_no_client_cert_fails_tls_handshake() {
    let harness = Harness::start(STANDARD_POLICY).await;

    let res = harness
        .request(
            None,
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com"})),
            None,
        )
        .await;

    assert!(res.is_err(), "missing client cert must fail TLS handshake");
}

#[tokio::test]
async fn test_adversarial_cross_runner_lease_revocation_returns_404_and_keeps_lease_active() {
    let harness = Harness::start(STANDARD_POLICY).await;

    // Runner A mints a lease
    let (cert_a, key_a) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    let (status, resp) = harness
        .request(
            Some((&cert_a, &key_a)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com"})),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 201);
    let lease_id = resp["lease_id"].as_str().unwrap();

    // Runner B attempts to delete Runner A's lease
    let (cert_b, key_b) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/runner-b"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    let (status, _) = harness
        .request(
            Some((&cert_b, &key_b)),
            "DELETE",
            &format!("/v1/leases/{}", lease_id),
            None,
            None,
        )
        .await
        .unwrap();

    // Must return 404 Not Found to prevent leaking lease existence
    assert_eq!(status, 404);

    // Verify lease was NOT revoked upstream
    assert_eq!(harness.mock_source.revoke_count.load(Ordering::SeqCst), 0);

    // Verify Runner A can still revoke its own lease
    let (status, _) = harness
        .request(
            Some((&cert_a, &key_a)),
            "DELETE",
            &format!("/v1/leases/{}", lease_id),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 204);
}

#[tokio::test]
async fn test_adversarial_scope_widening_is_refused_with_403() {
    let harness = Harness::start(STANDARD_POLICY).await;
    let (cert, key) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    // Rule allows ["sandy", "lib"] and write=false
    // 1. Asking for repository not in rule scope
    let widen_repo = json!({
        "target": "api.github.com",
        "scope_narrow": {"repos": ["sandy", "forbidden-repo"]}
    });
    let (status, resp) = harness
        .request(
            Some((&cert, &key)),
            "POST",
            "/v1/leases",
            Some(&widen_repo),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "scope-widening");

    // 2. Asking for write=true when rule grants write=false
    let widen_write = json!({
        "target": "api.github.com",
        "scope_narrow": {"write": true}
    });
    let (status, resp) = harness
        .request(
            Some((&cert, &key)),
            "POST",
            "/v1/leases",
            Some(&widen_write),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "scope-widening");
}

#[tokio::test]
async fn test_adversarial_failed_upstream_revoke_locks_runner_profile() {
    let harness = Harness::start(STANDARD_POLICY).await;

    let (cert_a, key_a) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );
    let (cert_b, key_b) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/runner-b"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    // Runner A mints a lease
    let (status, resp) = harness
        .request(
            Some((&cert_a, &key_a)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com"})),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 201);
    let lease_id = resp["lease_id"].as_str().unwrap();

    // Inject upstream revoke failure
    harness
        .mock_source
        .fail_revoke
        .store(true, Ordering::SeqCst);

    // Runner A calls DELETE -> returns 502 Bad Gateway
    let (status, resp) = harness
        .request(
            Some((&cert_a, &key_a)),
            "DELETE",
            &format!("/v1/leases/{}", lease_id),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 502);
    assert_eq!(resp["error"], "revoke-failed");

    // Verify lockout audit event was written
    let events = harness.audit_sink.events();
    let lockout_event = events.last().unwrap();
    assert_eq!(lockout_event.action, "revoke");
    assert_eq!(lockout_event.outcome, "lockout");
    assert_eq!(lockout_event.reason.as_deref(), Some("revoke-failed"));

    // Next POST from Runner A must be locked out with 403 runner-locked
    let (status, resp) = harness
        .request(
            Some((&cert_a, &key_a)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com"})),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "runner-locked");

    // Runner B is independent and still succeeds!
    let (status, resp) = harness
        .request(
            Some((&cert_b, &key_b)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com"})),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 201);
    assert!(resp["lease_id"].as_str().is_some());
}

#[tokio::test]
async fn test_adversarial_unwritable_audit_sink_fails_closed_and_revokes_orphan_mint() {
    let harness = Harness::start(STANDARD_POLICY).await;
    let (cert, key) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    // Inject failure into audit sink
    harness.audit_sink.set_fail(true);

    let (status, resp) = harness
        .request(
            Some((&cert, &key)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com"})),
            None,
        )
        .await
        .unwrap();

    // Must fail closed with 503
    assert_eq!(status, 503);
    assert_eq!(resp["error"], "audit-failed");

    // Must have revoked the just-minted orphan upstream handle
    assert_eq!(harness.mock_source.revoke_count.load(Ordering::SeqCst), 1);
    assert_eq!(harness.mock_source.revoked_handles.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_adversarial_empty_and_duplicate_policies_refused_at_startup() {
    // Empty policy
    assert_eq!(Policy::parse(r#"{"rules": []}"#), Err(PolicyError::Empty));

    // Duplicate policy
    let dup = r#"{
      "rules": [
        {"spiffe_id": "spiffe://kauki.xyz/runner/p", "target": "t1", "source": "s", "max_ttl_secs": 10},
        {"spiffe_id": "spiffe://kauki.xyz/runner/p", "target": "t1", "source": "s2", "max_ttl_secs": 20}
      ]
    }"#;
    assert_eq!(
        Policy::parse(dup),
        Err(PolicyError::DuplicateRule {
            spiffe_id: "spiffe://kauki.xyz/runner/p".to_string(),
            target: "t1".to_string(),
        })
    );

    // Unregistered source
    let policy = Policy::parse(r#"{
      "rules": [
        {"spiffe_id": "spiffe://kauki.xyz/runner/p", "target": "t1", "source": "unregistered", "max_ttl_secs": 10}
      ]
    }"#).unwrap();
    let registry = SourceRegistry::new();
    assert!(registry.validate_policy(&policy).is_err());
}

#[tokio::test]
async fn test_adversarial_dropped_token_api_returns_404() {
    let harness = Harness::start(STANDARD_POLICY).await;
    let (cert, key) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    let (status, resp) = harness
        .request(
            Some((&cert, &key)),
            "GET",
            "/v1/token?host=api.github.com",
            None,
            None,
        )
        .await
        .unwrap();

    assert_eq!(status, 404);
    assert_eq!(resp["error"], "not-found");
}

#[tokio::test]
async fn test_metrics_endpoint_exposes_counters() {
    let harness = Harness::start(STANDARD_POLICY).await;
    let (cert, key) = harness.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
        false,
    );

    // Mint one lease
    let _ = harness
        .request(
            Some((&cert, &key)),
            "POST",
            "/v1/leases",
            Some(&json!({"target": "api.github.com"})),
            None,
        )
        .await
        .unwrap();

    // GET /metrics
    let (status, resp) = harness
        .request(Some((&cert, &key)), "GET", "/metrics", None, None)
        .await
        .unwrap();

    assert_eq!(status, 200);
    let raw = resp["raw"].as_str().unwrap();
    assert!(raw.contains("credbroker_leases_minted_total 1"));
    assert!(raw.contains("credbroker_leases_revoked_total 0"));
}
