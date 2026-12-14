//! Comprehensive positive and adversarial integration tests for Block 6:
//! OpenBao Transit GitHub App, OpenBao KV static source, OpenRouter dynamic spend-capped source,
//! OpenBao KV LeaseStore, and fail-closed secret scrubbing & runner lockout.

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

use aes_kw::KekAes256;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::openbao_server::OpenBaoServer;
use credential_broker::{
    audit::MemoryAuditSink,
    openbao::{client::read_secure_token_file, OpenBaoClient, OpenBaoKvLeaseStore},
    policy::Policy,
    server::{serve, TlsMaterial},
    source::{LeaseStore, SourceRegistry},
    sources::{OpenBaoKvSource, OpenBaoTransitGithub, OpenRouterLeaseSource},
};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rand::RngCore;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs8::{DecodePublicKey, EncodePrivateKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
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
// Fake GitHub Server (REST + GraphQL + Revoke + 401 Probe + Adversarial Modes)
// ============================================================================

#[allow(dead_code)]
struct FakeGitHubServer {
    pub addr: SocketAddr,
    pub token_mint_count: Arc<AtomicUsize>,
    pub token_revoke_count: Arc<AtomicUsize>,
    pub graphql_count: Arc<AtomicUsize>,
    pub broken_revoke: Arc<AtomicBool>,
    pub echo_error_with_token: Arc<AtomicBool>,
    active_tokens: Arc<Mutex<HashSet<String>>>,
    pub last_mint_body: Arc<Mutex<Option<serde_json::Value>>>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl FakeGitHubServer {
    async fn start(expected_public_key_spki: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let token_mint_count = Arc::new(AtomicUsize::new(0));
        let token_revoke_count = Arc::new(AtomicUsize::new(0));
        let graphql_count = Arc::new(AtomicUsize::new(0));
        let broken_revoke = Arc::new(AtomicBool::new(false));
        let echo_error_with_token = Arc::new(AtomicBool::new(false));
        let active_tokens = Arc::new(Mutex::new(HashSet::new()));
        let last_mint_body = Arc::new(Mutex::new(None));

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let mint_count_c = token_mint_count.clone();
        let revoke_count_c = token_revoke_count.clone();
        let graphql_count_c = graphql_count.clone();
        let broken_revoke_c = broken_revoke.clone();
        let echo_error_c = echo_error_with_token.clone();
        let active_tokens_c = active_tokens.clone();
        let last_mint_body_c = last_mint_body.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Ok((stream, _)) = listener.accept() => {
                        let io = TokioIo::new(stream);
                        let pub_key = expected_public_key_spki.clone();
                        let mint = mint_count_c.clone();
                        let revoke = revoke_count_c.clone();
                        let gql = graphql_count_c.clone();
                        let broken = broken_revoke_c.clone();
                        let echo = echo_error_c.clone();
                        let tokens = active_tokens_c.clone();
                        let mint_body = last_mint_body_c.clone();

                        tokio::spawn(async move {
                            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let pub_key = pub_key.clone();
                                let mint = mint.clone();
                                let revoke = revoke.clone();
                                let gql = gql.clone();
                                let broken = broken.clone();
                                let echo = echo.clone();
                                let tokens = tokens.clone();
                                let mint_body = mint_body.clone();
                                async move {
                                    handle_fake_github(req, pub_key, mint, revoke, gql, broken, echo, tokens, mint_body).await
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
            token_mint_count,
            token_revoke_count,
            graphql_count,
            broken_revoke,
            echo_error_with_token,
            active_tokens,
            last_mint_body,
            shutdown_tx: Some(shutdown_tx),
        }
    }
}

impl Drop for FakeGitHubServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_fake_github(
    req: Request<hyper::body::Incoming>,
    expected_spki: Vec<u8>,
    mint_count: Arc<AtomicUsize>,
    revoke_count: Arc<AtomicUsize>,
    graphql_count: Arc<AtomicUsize>,
    broken_revoke: Arc<AtomicBool>,
    echo_error: Arc<AtomicBool>,
    active_tokens: Arc<Mutex<HashSet<String>>>,
    last_mint_body: Arc<Mutex<Option<serde_json::Value>>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    // 1. POST /app/installations/{id}/access_tokens
    if method == Method::POST
        && path.starts_with("/app/installations/")
        && path.ends_with("/access_tokens")
    {
        let auth_header = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let jwt = match auth_header
            .as_deref()
            .and_then(|h| h.strip_prefix("Bearer "))
        {
            Some(t) => t.to_string(),
            None => {
                return Ok(Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from(r#"{"message":"Bad credentials"}"#)))
                    .unwrap());
            }
        };

        let body_bytes = req.into_body().collect().await?.to_bytes();
        let body_val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
        *last_mint_body.lock().unwrap() = Some(body_val);

        // Adversarial test: return error echoing JWT token
        if echo_error.load(Ordering::SeqCst) {
            let err_body = format!(
                r#"{{"message":"adversarial error with secret JWT: {}"}}"#,
                jwt
            );
            return Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from(err_body)))
                .unwrap());
        }

        // Split JWT
        let parts: Vec<&str> = jwt.split('.').collect();
        if parts.len() != 3 {
            return Ok(Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Full::new(Bytes::from(
                    r#"{"message":"Invalid JWT format"}"#,
                )))
                .unwrap());
        }

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = match URL_SAFE_NO_PAD.decode(parts[2]) {
            Ok(s) => s,
            Err(_) => {
                return Ok(Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from(
                        r#"{"message":"Invalid signature encoding"}"#,
                    )))
                    .unwrap());
            }
        };

        let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &expected_spki);
        if verifier
            .verify(signing_input.as_bytes(), &sig_bytes)
            .is_err()
        {
            return Ok(Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Full::new(Bytes::from(
                    r#"{"message":"Signature verification failed"}"#,
                )))
                .unwrap());
        }

        let count = mint_count.fetch_add(1, Ordering::SeqCst);
        let token = format!("ghs_fake_installation_token_{}", count);
        active_tokens.lock().unwrap().insert(token.clone());

        let resp_body = json!({
            "token": token,
            "expires_at": "2026-12-10T01:00:00Z",
            "permissions": { "contents": "write" },
            "repository_selection": "selected"
        });

        return Ok(Response::builder()
            .status(StatusCode::CREATED)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(resp_body.to_string())))
            .unwrap());
    }

    // 2. DELETE /installation/token
    if method == Method::DELETE && path == "/installation/token" {
        let auth_header = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        let token = match auth_header.and_then(|h| h.strip_prefix("Bearer ")) {
            Some(t) => t,
            None => {
                return Ok(Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from(r#"{"message":"Bad credentials"}"#)))
                    .unwrap());
            }
        };

        // Adversarial test: return error echoing token
        if echo_error.load(Ordering::SeqCst) {
            let err_body = format!(
                r#"{{"message":"adversarial error echoing token {}"}}"#,
                token
            );
            return Ok(Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::from(err_body)))
                .unwrap());
        }

        revoke_count.fetch_add(1, Ordering::SeqCst);

        if broken_revoke.load(Ordering::SeqCst) {
            // Adversarial mode: return 204 No Content but DO NOT revoke token in active set
            return Ok(Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::default()))
                .unwrap());
        }

        // Normal mode: revoke token
        active_tokens.lock().unwrap().remove(token);
        return Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::default()))
            .unwrap());
    }

    // 3. GET /installation/repositories (Probe endpoint)
    if method == Method::GET && path == "/installation/repositories" {
        let auth_header = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        let token = match auth_header.and_then(|h| h.strip_prefix("Bearer ")) {
            Some(t) => t,
            None => {
                return Ok(Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from(r#"{"message":"Bad credentials"}"#)))
                    .unwrap());
            }
        };

        if active_tokens.lock().unwrap().contains(token) {
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(
                    r#"{"total_count":1,"repositories":[{"name":"sandy"}]}"#,
                )))
                .unwrap());
        } else {
            return Ok(Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(r#"{"message":"Bad credentials"}"#)))
                .unwrap());
        }
    }

    // 4. POST /graphql (gh CLI GraphQL query endpoint)
    if method == Method::POST && path == "/graphql" {
        let auth_header = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        let token = match auth_header.and_then(|h| h.strip_prefix("Bearer ")) {
            Some(t) => t,
            None => {
                return Ok(Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from(r#"{"message":"Bad credentials"}"#)))
                    .unwrap());
            }
        };

        if active_tokens.lock().unwrap().contains(token) {
            graphql_count.fetch_add(1, Ordering::SeqCst);
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(
                    r#"{"data":{"viewer":{"login":"external-app[bot]"}}}"#,
                )))
                .unwrap());
        } else {
            return Ok(Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Full::new(Bytes::from(r#"{"message":"Bad credentials"}"#)))
                .unwrap());
        }
    }

    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::from(r#"{"message":"Not Found"}"#)))
        .unwrap())
}

// ============================================================================
// Fake OpenRouter Server
// ============================================================================

#[allow(dead_code)]
struct FakeOpenRouterServer {
    pub addr: SocketAddr,
    pub key_mint_count: Arc<AtomicUsize>,
    pub key_revoke_count: Arc<AtomicUsize>,
    pub echo_error: Arc<AtomicBool>,
    active_keys: Arc<Mutex<HashMap<String, String>>>, // hash -> key
    expected_mgmt_key: String,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl FakeOpenRouterServer {
    async fn start(expected_mgmt_key: impl Into<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let key_mint_count = Arc::new(AtomicUsize::new(0));
        let key_revoke_count = Arc::new(AtomicUsize::new(0));
        let echo_error = Arc::new(AtomicBool::new(false));
        let active_keys = Arc::new(Mutex::new(HashMap::new()));
        let mgmt_key = expected_mgmt_key.into();

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let mint_count_c = key_mint_count.clone();
        let revoke_count_c = key_revoke_count.clone();
        let echo_error_c = echo_error.clone();
        let active_keys_c = active_keys.clone();
        let mgmt_key_c = mgmt_key.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Ok((stream, _)) = listener.accept() => {
                        let io = TokioIo::new(stream);
                        let mint = mint_count_c.clone();
                        let revoke = revoke_count_c.clone();
                        let echo = echo_error_c.clone();
                        let keys = active_keys_c.clone();
                        let mgmt = mgmt_key_c.clone();

                        tokio::spawn(async move {
                            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let mint = mint.clone();
                                let revoke = revoke.clone();
                                let echo = echo.clone();
                                let keys = keys.clone();
                                let mgmt = mgmt.clone();
                                async move {
                                    handle_fake_openrouter(req, mint, revoke, echo, keys, mgmt).await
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
            key_mint_count,
            key_revoke_count,
            echo_error,
            active_keys,
            expected_mgmt_key: mgmt_key,
            shutdown_tx: Some(shutdown_tx),
        }
    }
}

impl Drop for FakeOpenRouterServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_fake_openrouter(
    req: Request<hyper::body::Incoming>,
    mint_count: Arc<AtomicUsize>,
    revoke_count: Arc<AtomicUsize>,
    echo_error: Arc<AtomicBool>,
    active_keys: Arc<Mutex<HashMap<String, String>>>,
    expected_mgmt: String,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    // Verify Bearer management key
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok());
    let token = match auth.and_then(|h| h.strip_prefix("Bearer ")) {
        Some(t) => t,
        None => {
            return Ok(Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Full::new(Bytes::from(r#"{"error":"missing auth"}"#)))
                .unwrap());
        }
    };

    if token != expected_mgmt {
        return Ok(Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Full::new(Bytes::from(r#"{"error":"invalid mgmt key"}"#)))
            .unwrap());
    }

    if echo_error.load(Ordering::SeqCst) {
        let err_body = format!(
            r#"{{"error":"adversarial error echoing mgmt key: {}"}}"#,
            token
        );
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from(err_body)))
            .unwrap());
    }

    // 1. POST /api/v1/keys
    if method == Method::POST && path == "/api/v1/keys" {
        let count = mint_count.fetch_add(1, Ordering::SeqCst);
        let key = format!("sk-or-v1-fake-key-{}", count);
        let hash = format!("hash-{}", count);

        active_keys
            .lock()
            .unwrap()
            .insert(hash.clone(), key.clone());

        let resp = json!({
            "data": {
                "key": key,
                "hash": hash,
                "name": "lease-key",
            }
        });

        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(resp.to_string())))
            .unwrap());
    }

    // 2. DELETE /api/v1/keys/{hash}
    if method == Method::DELETE && path.starts_with("/api/v1/keys/") {
        let hash = path.strip_prefix("/api/v1/keys/").unwrap();
        revoke_count.fetch_add(1, Ordering::SeqCst);
        active_keys.lock().unwrap().remove(hash);

        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(r#"{"deleted":true}"#)))
            .unwrap());
    }

    // 3. GET /api/v1/keys/{hash} (Probe endpoint)
    if method == Method::GET && path.starts_with("/api/v1/keys/") {
        let hash = path.strip_prefix("/api/v1/keys/").unwrap();
        if active_keys.lock().unwrap().contains_key(hash) {
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(r#"{"data":{"valid":true}}"#)))
                .unwrap());
        } else {
            return Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(r#"{"error":"key not found"}"#)))
                .unwrap());
        }
    }

    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::from(r#"{"error":"Not Found"}"#)))
        .unwrap())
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

    async fn import_rsa_key_byok(
        &self,
        key_name: &str,
        priv_key: &RsaPrivateKey,
    ) -> reqwest::Response {
        let res = self
            .client
            .get(format!("{}/v1/transit/wrapping_key", self.server.address))
            .header("X-Vault-Token", &self.server.root_token)
            .send()
            .await
            .expect("get wrapping key");
        assert!(res.status().is_success());
        let body: serde_json::Value = res.json().await.unwrap();
        let wrapping_pem = body["data"]["public_key"].as_str().unwrap();
        let wrapping_key = RsaPublicKey::from_public_key_pem(wrapping_pem).unwrap();

        let priv_der = priv_key.to_pkcs8_der().unwrap();

        let mut rng = rand::thread_rng();
        let mut aes_key_bytes = [0u8; 32];
        rng.fill_bytes(&mut aes_key_bytes);

        let oaep = Oaep::new::<rsa::sha2::Sha256>();
        let wrapped_aes_key = wrapping_key
            .encrypt(&mut rng, oaep, &aes_key_bytes)
            .expect("rsa oaep encrypt failed");

        let kek = KekAes256::from(aes_key_bytes);
        let wrapped_target_key = kek
            .wrap_with_padding_vec(priv_der.as_bytes())
            .expect("aes-kwp wrap failed");

        let mut combined = Vec::with_capacity(wrapped_aes_key.len() + wrapped_target_key.len());
        combined.extend_from_slice(&wrapped_aes_key);
        combined.extend_from_slice(&wrapped_target_key);

        let ciphertext_b64 = STANDARD.encode(&combined);

        let res = self
            .client
            .post(format!(
                "{}/v1/transit/keys/{}/import",
                self.server.address, key_name
            ))
            .header("X-Vault-Token", &self.server.root_token)
            .json(&json!({
                "type": "rsa-2048",
                "ciphertext": ciphertext_b64,
                "hash_function": "SHA256",
                "exportable": false,
                "allow_rotation": false
            }))
            .send()
            .await
            .expect("import key");

        assert!(
            res.status().is_success(),
            "BYOK import failed: {:?}",
            res.text().await
        );
        res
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
// Positive Tests
// ============================================================================

#[tokio::test]
async fn test_positive_openbao_transit_github_full_lifecycle() {
    let bao = OpenBaoTestHarness::setup().await;

    // 1. Setup RSA Key and BYOK Import to Transit
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa key");
    let pub_key = priv_key.to_public_key();
    let pkcs1_der = pub_key.to_pkcs1_der().expect("pkcs1").as_bytes().to_vec();

    bao.import_rsa_key_byok("github-app-key", &priv_key).await;

    // 2. Start Fake GitHub Server
    let fake_gh = FakeGitHubServer::start(pkcs1_der).await;

    // 3. Setup OpenBao Client & KV LeaseStore
    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let lease_store = Arc::new(OpenBaoKvLeaseStore::new(bao_client.clone(), "secret"));

    // 4. Register OpenBaoTransitGithub Source
    let gh_source = Arc::new(OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-app-key",
        format!("http://{}", fake_gh.addr),
        bao_client.clone(),
    ));

    let mut registry = SourceRegistry::new();
    registry.register(gh_source);

    // 5. Setup Policy
    let policy_str = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "api.github.com",
          "source": "github",
          "scope": { "repos": ["sandy", "lib"], "write": true },
          "max_ttl_secs": 3600
        }
      ]
    }"#;
    let policy = Policy::parse(policy_str).expect("valid policy");
    registry.validate_policy(&policy).expect("validate policy");

    // 6. Start Broker Server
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

    let audit_sink = MemoryAuditSink::new();
    let audit_arc = Arc::new(audit_sink.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = listener.local_addr().unwrap();

    let store_for_server = lease_store.clone();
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
        addr: broker_addr,
        server_ca_pem: server_ca.cert.pem(),
        runners_ca,
        audit_sink: audit_sink.clone(),
        lease_store: lease_store.clone(),
    };

    let (runner_cert, runner_key) = broker.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );

    // 7. Mint Lease via POST /v1/leases (with repo & write narrowing)
    let mint_req = json!({
        "target": "api.github.com",
        "scope": {
            "repos": ["sandy"],
            "write": false
        },
        "ttl_secs": 1800
    });

    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&mint_req),
            Some("trace-github-mint"),
        )
        .await
        .unwrap();

    assert_eq!(status, 201, "expected 201 Created: {:?}", resp);
    let lease_id = resp["lease_id"].as_str().expect("lease_id");
    let token = resp["token"].as_str().expect("token");
    assert_eq!(resp["revocable"], true);
    assert!(token.starts_with("ghs_"));

    // Verify token exists in OpenBao KV lease store
    let stored = lease_store
        .get(lease_id)
        .await
        .unwrap()
        .expect("stored lease");
    assert_eq!(stored.lease_id, lease_id);
    assert!(!stored.revoked);
    assert_eq!(stored.upstream_handle.as_deref(), Some(token));

    // 8. Verify token works against Fake GitHub REST probe
    let reqwest_client = reqwest::Client::new();
    let gh_probe = reqwest_client
        .get(format!("http://{}/installation/repositories", fake_gh.addr))
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .unwrap();
    assert_eq!(gh_probe.status(), reqwest::StatusCode::OK);

    // 9. Verify token works against Fake GitHub GraphQL endpoint (`gh` CLI compatibility)
    let gql_resp = reqwest_client
        .post(format!("http://{}/graphql", fake_gh.addr))
        .header("Authorization", format!("Bearer {}", token))
        .json(&json!({ "query": "query { viewer { login } }" }))
        .send()
        .await
        .unwrap();
    assert_eq!(gql_resp.status(), reqwest::StatusCode::OK);
    let gql_body: serde_json::Value = gql_resp.json().await.unwrap();
    assert_eq!(gql_body["data"]["viewer"]["login"], "external-app[bot]");
    assert_eq!(fake_gh.graphql_count.load(Ordering::SeqCst), 1);

    // 10. Revoke Lease via DELETE /v1/leases/{id}
    let (status, _) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "DELETE",
            &format!("/v1/leases/{}", lease_id),
            None,
            Some("trace-github-revoke"),
        )
        .await
        .unwrap();
    assert_eq!(status, 204, "expected 204 No Content");
    assert_eq!(fake_gh.token_revoke_count.load(Ordering::SeqCst), 1);

    // 11. Verify token is revoked: REST probe and GraphQL must now return 401
    let gh_probe_after = reqwest_client
        .get(format!("http://{}/installation/repositories", fake_gh.addr))
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .unwrap();
    assert_eq!(gh_probe_after.status(), reqwest::StatusCode::UNAUTHORIZED);

    let gql_after = reqwest_client
        .post(format!("http://{}/graphql", fake_gh.addr))
        .header("Authorization", format!("Bearer {}", token))
        .json(&json!({ "query": "query { viewer { login } }" }))
        .send()
        .await
        .unwrap();
    assert_eq!(gql_after.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 12. Verify store marks revoked
    let stored_after = lease_store
        .get(lease_id)
        .await
        .unwrap()
        .expect("stored lease");
    assert!(stored_after.revoked);
}

#[tokio::test]
async fn test_positive_openbao_kv_source() {
    let bao = OpenBaoTestHarness::setup().await;

    // Write secret to dev OpenBao KV
    bao.write_kv(
        "runner/credentials",
        json!({
            "api_key": "static-super-secret-12345",
            "other": "value"
        }),
    )
    .await;

    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let kv_source = Arc::new(OpenBaoKvSource::new("secret", bao_client.clone()));

    let mut registry = SourceRegistry::new();
    registry.register(kv_source);

    let policy_str = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "internal.service",
          "source": "kv",
          "scope": { "kv_path": "runner/credentials", "field": "api_key" },
          "max_ttl_secs": 7200
        }
      ]
    }"#;
    let policy = Policy::parse(policy_str).expect("policy");
    registry.validate_policy(&policy).expect("validate");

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

    let lease_store = Arc::new(OpenBaoKvLeaseStore::new(bao_client.clone(), "secret"));
    let audit_sink = MemoryAuditSink::new();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = listener.local_addr().unwrap();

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
        addr: broker_addr,
        server_ca_pem: server_ca.cert.pem(),
        runners_ca,
        audit_sink,
        lease_store,
    };

    let (runner_cert, runner_key) = broker.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );

    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({ "target": "internal.service" })),
            None,
        )
        .await
        .unwrap();

    assert_eq!(status, 201);
    assert_eq!(resp["token"], "static-super-secret-12345");
    assert_eq!(resp["revocable"], false);
}

#[tokio::test]
async fn test_positive_openrouter_source() {
    let bao = OpenBaoTestHarness::setup().await;

    let mgmt_key = "sk-or-mgmt-real-secret-key";
    bao.write_kv(
        "openrouter/mgmt",
        json!({
            "key": mgmt_key
        }),
    )
    .await;

    let fake_or = FakeOpenRouterServer::start(mgmt_key).await;

    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let or_source = Arc::new(OpenRouterLeaseSource::new(
        "secret",
        "openrouter/mgmt",
        "key",
        format!("http://{}", fake_or.addr),
        bao_client.clone(),
    ));

    let mut registry = SourceRegistry::new();
    registry.register(or_source);

    let policy_str = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "openrouter.ai",
          "source": "openrouter",
          "scope": { "limit": 10.0, "name": "runner-pilot" },
          "max_ttl_secs": 1800
        }
      ]
    }"#;
    let policy = Policy::parse(policy_str).unwrap();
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

    let lease_store = Arc::new(OpenBaoKvLeaseStore::new(bao_client.clone(), "secret"));
    let audit_sink = MemoryAuditSink::new();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = listener.local_addr().unwrap();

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
        addr: broker_addr,
        server_ca_pem: server_ca.cert.pem(),
        runners_ca,
        audit_sink,
        lease_store,
    };

    let (runner_cert, runner_key) = broker.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );

    // Mint OpenRouter key with narrowed limit 5.0
    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "openrouter.ai",
                "scope": { "limit": 5.0 }
            })),
            None,
        )
        .await
        .unwrap();

    assert_eq!(status, 201);
    let lease_id = resp["lease_id"].as_str().unwrap();
    let token = resp["token"].as_str().unwrap();
    assert!(token.starts_with("sk-or-v1-fake-key-"));
    assert_eq!(resp["revocable"], true);

    // Revoke key
    let (status, _) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "DELETE",
            &format!("/v1/leases/{}", lease_id),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 204);
    assert_eq!(fake_or.key_revoke_count.load(Ordering::SeqCst), 1);
}

// ============================================================================
// Adversarial Tests
// ============================================================================

#[tokio::test]
async fn test_adversarial_1_upstream_error_echoing_secret_is_sanitized() {
    let bao = OpenBaoTestHarness::setup().await;

    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = priv_key.to_public_key();
    let pkcs1_der = pub_key.to_pkcs1_der().unwrap().as_bytes().to_vec();

    bao.import_rsa_key_byok("github-app-key-adv1", &priv_key)
        .await;

    let fake_gh = FakeGitHubServer::start(pkcs1_der).await;
    // Enable adversarial mode: upstream echoes JWT token in error body
    fake_gh.echo_error_with_token.store(true, Ordering::SeqCst);

    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let gh_source = Arc::new(OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-app-key-adv1",
        format!("http://{}", fake_gh.addr),
        bao_client.clone(),
    ));

    let mut registry = SourceRegistry::new();
    registry.register(gh_source);

    let policy = Policy::parse(
        r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "api.github.com",
          "source": "github",
          "scope": { "repos": ["sandy"] },
          "max_ttl_secs": 3600
        }
      ]
    }"#,
    )
    .unwrap();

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

    let lease_store = Arc::new(OpenBaoKvLeaseStore::new(bao_client.clone(), "secret"));
    let audit_sink = MemoryAuditSink::new();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = listener.local_addr().unwrap();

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
        addr: broker_addr,
        server_ca_pem: server_ca.cert.pem(),
        runners_ca,
        audit_sink: audit_sink.clone(),
        lease_store,
    };

    let (runner_cert, runner_key) = broker.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/pilot"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );

    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({ "target": "api.github.com" })),
            None,
        )
        .await
        .unwrap();

    // Must return 502 Bad Gateway
    assert_eq!(status, 502);

    let err_str = resp.to_string();
    // Verify no raw JWT (header 'eyJ') leaked in error response
    assert!(
        !err_str.contains("eyJ"),
        "error response leaked JWT secret: {}",
        err_str
    );

    // Verify audit log has no raw JWT secret
    let events = audit_sink.events();
    for ev in events {
        let ev_str = serde_json::to_string(&ev).unwrap();
        assert!(
            !ev_str.contains("eyJ"),
            "audit log leaked JWT secret: {}",
            ev_str
        );
    }
}

#[tokio::test]
async fn test_adversarial_2_broken_revoke_probe_triggers_runner_lockout() {
    let bao = OpenBaoTestHarness::setup().await;

    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = priv_key.to_public_key();
    let pkcs1_der = pub_key.to_pkcs1_der().unwrap().as_bytes().to_vec();

    bao.import_rsa_key_byok("github-app-key-adv2", &priv_key)
        .await;

    let fake_gh = FakeGitHubServer::start(pkcs1_der).await;

    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let gh_source = Arc::new(OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-app-key-adv2",
        format!("http://{}", fake_gh.addr),
        bao_client.clone(),
    ));

    let mut registry = SourceRegistry::new();
    registry.register(gh_source);

    let policy = Policy::parse(
        r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/victim",
          "target": "api.github.com",
          "source": "github",
          "scope": { "repos": ["sandy"] },
          "max_ttl_secs": 3600
        }
      ]
    }"#,
    )
    .unwrap();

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

    let lease_store = Arc::new(OpenBaoKvLeaseStore::new(bao_client.clone(), "secret"));
    let audit_sink = MemoryAuditSink::new();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = listener.local_addr().unwrap();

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
        addr: broker_addr,
        server_ca_pem: server_ca.cert.pem(),
        runners_ca,
        audit_sink: audit_sink.clone(),
        lease_store: lease_store.clone(),
    };

    let (runner_cert, runner_key) = broker.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/victim"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );

    // 1. Mint a valid lease
    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({ "target": "api.github.com" })),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 201);
    let lease_id = resp["lease_id"].as_str().unwrap();

    // 2. Set broken_revoke: DELETE returns 204, but token remains active (probe returns 200!)
    fake_gh.broken_revoke.store(true, Ordering::SeqCst);

    // 3. Revoke should detect probe returned 200, return 502 and lock out runner
    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "DELETE",
            &format!("/v1/leases/{}", lease_id),
            None,
            None,
        )
        .await
        .unwrap();

    assert_eq!(status, 502, "expected 502 Bad Gateway: {:?}", resp);
    assert_eq!(resp["error"], "revoke-failed");

    // 4. Verify runner is locked in OpenBao KV store
    let is_locked = lease_store
        .is_runner_locked("spiffe://kauki.xyz/runner/victim")
        .await
        .unwrap();
    assert!(is_locked, "runner must be marked locked in lease store");

    // 5. Subsequent mint request from the same runner MUST return 403 runner-locked!
    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({ "target": "api.github.com" })),
            None,
        )
        .await
        .unwrap();

    assert_eq!(status, 403, "expected 403 Forbidden for locked runner");
    assert_eq!(resp["error"], "runner-locked");
}

#[tokio::test]
async fn test_adversarial_3_over_ceiling_or_empty_repos_refused_at_startup() {
    let bao = OpenBaoTestHarness::setup().await;
    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let gh_source = Arc::new(OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-key",
        "http://127.0.0.1:9",
        bao_client.clone(),
    ));

    let mut registry = SourceRegistry::new();
    registry.register(gh_source);

    // Case A: empty repos array
    let empty_repos_policy = Policy::parse(
        r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/bad",
          "target": "api.github.com",
          "source": "github",
          "scope": { "repos": [] },
          "max_ttl_secs": 3600
        }
      ]
    }"#,
    )
    .unwrap();

    let err = registry.validate_policy(&empty_repos_policy).unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("spiffe://kauki.xyz/runner/bad"),
        "error must name the bad rule's spiffe_id: {}",
        err_msg
    );
    assert!(
        err_msg.contains("repos"),
        "error must mention empty repos: {}",
        err_msg
    );

    // Case B: over-ceiling permission (e.g. administration: write)
    let over_ceiling_policy = Policy::parse(
        r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/attacker",
          "target": "api.github.com",
          "source": "github",
          "scope": {
            "repos": ["sandy"],
            "permissions": { "administration": "write" }
          },
          "max_ttl_secs": 3600
        }
      ]
    }"#,
    )
    .unwrap();

    let err = registry.validate_policy(&over_ceiling_policy).unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("spiffe://kauki.xyz/runner/attacker"),
        "error must name the bad rule's spiffe_id: {}",
        err_msg
    );
    assert!(
        err_msg.contains("outside external App ceiling"),
        "error must mention ceiling violation: {}",
        err_msg
    );
}

#[tokio::test]
async fn test_adversarial_4_loose_or_symlink_token_file_refused() {
    let temp_dir = TempDir::new().unwrap();

    // 1. Loose permissions 0644
    let loose_file = temp_dir.path().join("loose_token");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o644)
        .open(&loose_file)
        .unwrap();
    file.write_all(b"secret-token").unwrap();
    drop(file);

    let err = read_secure_token_file(&loose_file).unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("too loose") || err_msg.contains("0600"),
        "must reject 0644 loose permissions: {}",
        err_msg
    );

    // 2. Symlink token file
    let real_file = temp_dir.path().join("real_token");
    let mut file2 = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&real_file)
        .unwrap();
    file2.write_all(b"secret-token").unwrap();
    drop(file2);

    let symlink_file = temp_dir.path().join("symlink_token");
    std::os::unix::fs::symlink(&real_file, &symlink_file).unwrap();

    let err2 = read_secure_token_file(&symlink_file).unwrap_err();
    let err2_msg = err2.to_string();
    assert!(
        err2_msg.contains("symlink"),
        "must reject symlink file: {}",
        err2_msg
    );
}

#[tokio::test]
async fn test_adversarial_openrouter_unrecognized_scope_keys_rejected_at_startup() {
    let bao = OpenBaoTestHarness::setup().await;
    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let or_source = Arc::new(OpenRouterLeaseSource::new(
        "secret",
        "openrouter/mgmt",
        "key",
        "https://openrouter.ai",
        bao_client.clone(),
    ));

    let mut registry = SourceRegistry::new();
    registry.register(or_source);

    let policy = Policy::parse(
        r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "openrouter.ai",
          "source": "openrouter",
          "scope": { "limit_usd": 5.0 },
          "max_ttl_secs": 1800
        }
      ]
    }"#,
    )
    .unwrap();

    let err = registry.validate_policy(&policy).unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("unrecognized key 'limit_usd'"),
        "error must flag unrecognized key: {}",
        err_msg
    );
}

#[tokio::test]
async fn test_adversarial_github_scope_narrowing_cases() {
    let bao = OpenBaoTestHarness::setup().await;

    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = priv_key.to_public_key();
    let pkcs1_der = pub_key.to_pkcs1_der().unwrap().as_bytes().to_vec();

    bao.import_rsa_key_byok("github-app-key-adv-narrow", &priv_key)
        .await;

    let fake_gh = FakeGitHubServer::start(pkcs1_der).await;

    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let gh_source = Arc::new(OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-app-key-adv-narrow",
        format!("http://{}", fake_gh.addr),
        bao_client.clone(),
    ));

    let mut registry = SourceRegistry::new();
    registry.register(gh_source);

    let policy_str = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/readonly",
          "target": "api.github.com",
          "source": "github",
          "scope": { "repos": ["sandy", "lib"], "write": false },
          "max_ttl_secs": 3600
        }
      ]
    }"#;
    let policy = Policy::parse(policy_str).expect("valid policy");
    registry.validate_policy(&policy).expect("validate policy");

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

    let lease_store = Arc::new(OpenBaoKvLeaseStore::new(bao_client.clone(), "secret"));
    let audit_sink = MemoryAuditSink::new();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = listener.local_addr().unwrap();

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
        addr: broker_addr,
        server_ca_pem: server_ca.cert.pem(),
        runners_ca,
        audit_sink,
        lease_store,
    };

    let (runner_cert, runner_key) = broker.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/readonly"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );

    // Case 1: write: true on read-only rule -> 403
    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "api.github.com",
                "scope_narrow": { "write": true }
            })),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "scope-widening");

    // Case 2: contents: write on read-only rule -> 403
    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "api.github.com",
                "scope_narrow": {
                    "permissions": { "contents": "write" }
                }
            })),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "scope-widening");

    // Case 3: administration: write (outside external App ceiling) -> 403
    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "api.github.com",
                "scope_narrow": {
                    "permissions": { "administration": "write" }
                }
            })),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "scope-widening");

    // Case 4: repositories: [] -> 403
    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "api.github.com",
                "scope_narrow": {
                    "repositories": []
                }
            })),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "scope-widening");

    // Case 5: unrecognized top-level key in scope_narrow -> 403
    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "api.github.com",
                "scope_narrow": {
                    "unknown_key": "injected"
                }
            })),
            None,
        )
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "scope-widening");
}

#[tokio::test]
async fn test_positive_github_granular_permissions_narrowing() {
    let bao = OpenBaoTestHarness::setup().await;

    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = priv_key.to_public_key();
    let pkcs1_der = pub_key.to_pkcs1_der().unwrap().as_bytes().to_vec();

    bao.import_rsa_key_byok("github-app-key-pos-narrow", &priv_key)
        .await;

    let fake_gh = FakeGitHubServer::start(pkcs1_der).await;

    let bao_client = Arc::new(
        OpenBaoClient::from_token_file(&bao.server.address, &bao.token_file_path).unwrap(),
    );
    let gh_source = Arc::new(OpenBaoTransitGithub::new(
        "123456",
        "7890",
        "transit",
        "github-app-key-pos-narrow",
        format!("http://{}", fake_gh.addr),
        bao_client.clone(),
    ));

    let mut registry = SourceRegistry::new();
    registry.register(gh_source);

    let policy_str = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/writer",
          "target": "api.github.com",
          "source": "github",
          "scope": { "repos": ["sandy", "lib"], "write": true },
          "max_ttl_secs": 3600
        }
      ]
    }"#;
    let policy = Policy::parse(policy_str).expect("valid policy");
    registry.validate_policy(&policy).expect("validate policy");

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

    let lease_store = Arc::new(OpenBaoKvLeaseStore::new(bao_client.clone(), "secret"));
    let audit_sink = MemoryAuditSink::new();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = listener.local_addr().unwrap();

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
        addr: broker_addr,
        server_ca_pem: server_ca.cert.pem(),
        runners_ca,
        audit_sink,
        lease_store,
    };

    let (runner_cert, runner_key) = broker.runners_ca.leaf(
        None,
        vec!["spiffe://kauki.xyz/runner/writer"],
        vec![],
        ExtendedKeyUsagePurpose::ClientAuth,
    );

    // Runner narrows permissions to {"contents": "read", "issues": "read"}, omitting repositories
    let (status, resp) = broker
        .request(
            Some((&runner_cert, &runner_key)),
            "POST",
            "/v1/leases",
            Some(&json!({
                "target": "api.github.com",
                "scope_narrow": {
                    "permissions": {
                        "contents": "read",
                        "issues": "read"
                    }
                }
            })),
            None,
        )
        .await
        .unwrap();

    assert_eq!(status, 201, "expected 201 Created: {:?}", resp);

    // Verify exact permissions map sent to FakeGitHub
    let last_body = fake_gh
        .last_mint_body
        .lock()
        .unwrap()
        .clone()
        .expect("fake_gh must have received mint request body");

    // Inherited rule repos
    assert_eq!(
        last_body["repositories"],
        json!(["sandy", "lib"]),
        "omitted repositories in narrow must inherit rule repos"
    );

    // Exact narrowed permissions map with metadata: read included
    assert_eq!(
        last_body["permissions"],
        json!({
            "metadata": "read",
            "contents": "read",
            "issues": "read"
        }),
        "exact narrowed permissions map must be sent to GitHub"
    );
}
