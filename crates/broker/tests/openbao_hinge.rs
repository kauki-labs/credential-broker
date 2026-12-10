//! OpenBao Transit BYOK and PKI SPIFFE SAN Hinge Test Suite
//!
//! Validates:
//! 1. Throwaway `bao server -dev` lifecycle with process drop-guard.
//! 2. Mounting transit, pki, and kv-v2 engines.
//! 3. BYOK RSA-2048 key wrapping & import into OpenBao Transit as non-exportable.
//! 4. RS256 JWT creation, Transit signing, and cryptographic verification via fake GitHub server.
//! 5. PKI SPIFFE URI SAN client certificate issuance and verification.
//! 6. Adversarial cases: key export refusal, disallowed URI SAN refusal, PSS signature rejection.

mod common;

use aes_kw::KekAes256;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::openbao_server::OpenBaoServer;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rand::RngCore;
use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs8::{DecodePublicKey, EncodePrivateKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use x509_parser::extensions::GeneralName;

struct OpenBaoHarness {
    server: OpenBaoServer,
    client: reqwest::Client,
}

impl OpenBaoHarness {
    async fn setup() -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server = OpenBaoServer::start().await;
        let client = reqwest::Client::new();

        let harness = Self { server, client };

        // Mount transit
        let res = harness
            .bao_post("/v1/sys/mounts/transit", &json!({ "type": "transit" }))
            .await;
        assert!(
            res.status().is_success() || res.status() == reqwest::StatusCode::BAD_REQUEST,
            "failed to mount transit: {:?}",
            res.text().await
        );

        // Mount secret (kv-v2)
        let res = harness
            .bao_post(
                "/v1/sys/mounts/secret",
                &json!({ "type": "kv", "options": { "version": "2" } }),
            )
            .await;
        assert!(
            res.status().is_success() || res.status() == reqwest::StatusCode::BAD_REQUEST,
            "failed to mount secret kv-v2: {:?}",
            res.text().await
        );

        // Mount pki
        let res = harness
            .bao_post("/v1/sys/mounts/pki", &json!({ "type": "pki" }))
            .await;
        assert!(
            res.status().is_success() || res.status() == reqwest::StatusCode::BAD_REQUEST,
            "failed to mount pki: {:?}",
            res.text().await
        );

        // Tune pki max_lease_ttl to 87600h
        let res = harness
            .bao_post(
                "/v1/sys/mounts/pki/tune",
                &json!({ "max_lease_ttl": "87600h" }),
            )
            .await;
        assert!(res.status().is_success(), "failed to tune pki lease ttl");

        // Generate Root CA
        let res = harness
            .bao_post(
                "/v1/pki/root/generate/internal",
                &json!({ "common_name": "OpenBao Test Root CA", "ttl": "87600h" }),
            )
            .await;
        assert!(
            res.status().is_success(),
            "failed to generate internal root CA"
        );

        // Configure PKI role for runners
        let res = harness
            .bao_post(
                "/v1/pki/roles/runner",
                &json!({
                    "allowed_uri_sans": "spiffe://kauki.xyz/runner/*",
                    "allow_any_name": true,
                    "max_ttl": "1h"
                }),
            )
            .await;
        assert!(res.status().is_success(), "failed to create runner role");

        harness
    }

    async fn bao_get(&self, path: &str) -> reqwest::Response {
        self.client
            .get(format!("{}{}", self.server.address, path))
            .header("X-Vault-Token", &self.server.root_token)
            .send()
            .await
            .expect("request failed")
    }

    async fn bao_post(&self, path: &str, body: &serde_json::Value) -> reqwest::Response {
        self.client
            .post(format!("{}{}", self.server.address, path))
            .header("X-Vault-Token", &self.server.root_token)
            .json(body)
            .send()
            .await
            .expect("request failed")
    }

    /// Import an RSA private key using BYOK wrapping protocol
    async fn import_rsa_key_byok(
        &self,
        key_name: &str,
        priv_key: &RsaPrivateKey,
        exportable: bool,
    ) -> reqwest::Response {
        // 1. Fetch transit wrapping key
        let res = self.bao_get("/v1/transit/wrapping_key").await;
        assert!(res.status().is_success(), "failed to get wrapping key");
        let body: serde_json::Value = res.json().await.unwrap();
        let wrapping_pem = body["data"]["public_key"].as_str().unwrap();
        let wrapping_key = RsaPublicKey::from_public_key_pem(wrapping_pem).unwrap();

        // 2. Export source key as PKCS#8 DER
        let priv_der = priv_key.to_pkcs8_der().unwrap();

        // 3. Generate ephemeral 256-bit AES key
        let mut rng = rand::thread_rng();
        let mut aes_key_bytes = [0u8; 32];
        rng.fill_bytes(&mut aes_key_bytes);

        // 4. Wrap AES key with wrapping RSA key using RSA-OAEP SHA-256
        let oaep = Oaep::new::<rsa::sha2::Sha256>();
        let wrapped_aes_key = wrapping_key
            .encrypt(&mut rng, oaep, &aes_key_bytes)
            .expect("rsa oaep encrypt failed");

        // 5. Wrap source key PKCS#8 DER with AES-256-KWP (RFC 5649)
        let kek = KekAes256::from(aes_key_bytes);
        let wrapped_target_key = kek
            .wrap_with_padding_vec(priv_der.as_bytes())
            .expect("aes-kwp wrap failed");

        // 6. Combine: wrapped_aes_key (512 bytes) + wrapped_target_key (multiple of 8 bytes)
        let mut combined = Vec::with_capacity(wrapped_aes_key.len() + wrapped_target_key.len());
        combined.extend_from_slice(&wrapped_aes_key);
        combined.extend_from_slice(&wrapped_target_key);

        let ciphertext_b64 = STANDARD.encode(&combined);

        // 7. Post import
        let res = self
            .bao_post(
                &format!("/v1/transit/keys/{}/import", key_name),
                &json!({
                    "type": "rsa-2048",
                    "ciphertext": ciphertext_b64,
                    "hash_function": "SHA256",
                    "exportable": exportable,
                    "allow_rotation": false
                }),
            )
            .await;
        if !res.status().is_success() {
            let status = res.status();
            let text = res.text().await.unwrap_or_default();
            panic!("BYOK import failed with status {}: {}", status, text);
        }
        res
    }
}

/// Fake GitHub server supporting:
/// - POST /app/installations/:id/access_tokens -> verifies RS256 JWT, returns 201 + access token
/// - DELETE /installation/token -> verifies Bearer token, returns 204
struct FakeGitHubServer {
    pub addr: SocketAddr,
    pub token_mint_count: Arc<AtomicUsize>,
    pub token_revoke_count: Arc<AtomicUsize>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl FakeGitHubServer {
    async fn start(expected_public_key_spki: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let token_mint_count = Arc::new(AtomicUsize::new(0));
        let token_revoke_count = Arc::new(AtomicUsize::new(0));

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let mint_count = token_mint_count.clone();
        let revoke_count = token_revoke_count.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Ok((stream, _)) = listener.accept() => {
                        let io = TokioIo::new(stream);
                        let pub_key = expected_public_key_spki.clone();
                        let mint = mint_count.clone();
                        let revoke = revoke_count.clone();

                        tokio::spawn(async move {
                            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let pub_key = pub_key.clone();
                                let mint = mint.clone();
                                let revoke = revoke.clone();
                                async move {
                                    handle_fake_github(req, pub_key, mint, revoke).await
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

async fn handle_fake_github(
    req: Request<hyper::body::Incoming>,
    expected_spki: Vec<u8>,
    mint_count: Arc<AtomicUsize>,
    revoke_count: Arc<AtomicUsize>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path();
    let method = req.method();

    if method == Method::POST
        && path.starts_with("/app/installations/")
        && path.ends_with("/access_tokens")
    {
        // Verify Authorization: Bearer <JWT>
        let auth_header = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        let jwt = match auth_header.and_then(|h| h.strip_prefix("Bearer ")) {
            Some(t) => t,
            None => {
                return Ok(Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from(r#"{"message":"Bad credentials"}"#)))
                    .unwrap());
            }
        };

        // Split JWT: header.payload.signature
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

        // Cryptographically verify RS256 signature using ring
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

        mint_count.fetch_add(1, Ordering::SeqCst);
        let resp_body = json!({
            "token": "ghs_fakeinstallationtoken12345",
            "expires_at": "2026-12-10T01:00:00Z",
            "permissions": { "contents": "read" },
            "repository_selection": "selected"
        });

        return Ok(Response::builder()
            .status(StatusCode::CREATED)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(resp_body.to_string())))
            .unwrap());
    }

    if method == Method::DELETE && path == "/installation/token" {
        let auth_header = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        if auth_header == Some("Bearer ghs_fakeinstallationtoken12345") {
            revoke_count.fetch_add(1, Ordering::SeqCst);
            return Ok(Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::default()))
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

#[tokio::test]
async fn test_openbao_hinge_full_lifecycle() {
    let harness = OpenBaoHarness::setup().await;
    let client = &harness.client;

    // ------------------------------------------------------------------------
    // Positive Hinge 1: Generate Ephemeral RSA Key & BYOK Import to Transit
    // ------------------------------------------------------------------------
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("failed to generate RSA key");
    let pub_key = priv_key.to_public_key();
    let pkcs1_der = pub_key
        .to_pkcs1_der()
        .expect("to_pkcs1_der")
        .as_bytes()
        .to_vec();

    let key_name = "github-app-key";
    let import_res = harness
        .import_rsa_key_byok(key_name, &priv_key, false)
        .await;
    assert_eq!(
        import_res.status(),
        reqwest::StatusCode::NO_CONTENT,
        "BYOK import must return 204 No Content"
    );

    // Verify key attributes in OpenBao
    let key_info_res = harness
        .bao_get(&format!("/v1/transit/keys/{}", key_name))
        .await;
    assert!(key_info_res.status().is_success());
    let key_info: serde_json::Value = key_info_res.json().await.unwrap();
    assert_eq!(
        key_info["data"]["exportable"], false,
        "key must be non-exportable"
    );
    assert_eq!(key_info["data"]["type"], "rsa-2048");

    // Also verify `bao transit import` CLI works against the same transit mount
    let cli_priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let cli_der = cli_priv_key.to_pkcs8_der().unwrap();
    let cli_der_b64 = STANDARD.encode(cli_der.as_bytes());

    let cli_output = std::process::Command::new("bao")
        .args([
            "transit",
            "import",
            "-address",
            &harness.server.address,
            "transit/keys/github-app-cli-key",
            &cli_der_b64,
            "type=rsa-2048",
            "exportable=false",
            "allow_rotation=false",
        ])
        .env("BAO_TOKEN", &harness.server.root_token)
        .output()
        .expect("failed to run bao transit import CLI");
    assert!(
        cli_output.status.success(),
        "bao transit import CLI failed: {}",
        String::from_utf8_lossy(&cli_output.stderr)
    );

    // ------------------------------------------------------------------------
    // Positive Hinge 2: Build RS256 JWT, Sign via Transit, Verify via Fake GitHub
    // ------------------------------------------------------------------------
    let fake_gh = FakeGitHubServer::start(pkcs1_der).await;

    // JWT header and payload
    let header_json = json!({ "alg": "RS256", "typ": "JWT" });
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload_json = json!({
        "iat": now - 60,
        "exp": now + 540,
        "iss": "123456"
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(header_json.to_string());
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.to_string());
    let signing_input = format!("{}.{}", header_b64, payload_b64);

    // Call OpenBao Transit to sign the input
    let sign_res = harness
        .bao_post(
            &format!("/v1/transit/sign/{}", key_name),
            &json!({
                "input": STANDARD.encode(signing_input.as_bytes()),
                "signature_algorithm": "pkcs1v15",
                "hash_algorithm": "sha2-256"
            }),
        )
        .await;
    assert!(sign_res.status().is_success(), "transit sign failed");
    let sign_data: serde_json::Value = sign_res.json().await.unwrap();
    let vault_sig = sign_data["data"]["signature"].as_str().unwrap();
    let raw_sig_b64 = vault_sig
        .strip_prefix("vault:v1:")
        .expect("prefix vault:v1:");
    let raw_sig = STANDARD.decode(raw_sig_b64).expect("decode signature");
    let jwt_sig_b64 = URL_SAFE_NO_PAD.encode(&raw_sig);

    let jwt = format!("{}.{}", signing_input, jwt_sig_b64);

    // Send token request to fake GitHub server
    let gh_url = format!(
        "http://{}/app/installations/123/access_tokens",
        fake_gh.addr
    );
    let gh_res = client
        .post(&gh_url)
        .header("Authorization", format!("Bearer {}", jwt))
        .send()
        .await
        .expect("fake github post failed");

    let gh_status = gh_res.status();
    let gh_text = gh_res.text().await.unwrap();
    assert_eq!(
        gh_status,
        reqwest::StatusCode::CREATED,
        "fake github returned {}: {}",
        gh_status,
        gh_text
    );
    let gh_token_body: serde_json::Value = serde_json::from_str(&gh_text).unwrap();
    let installation_token = gh_token_body["token"].as_str().unwrap();
    assert_eq!(installation_token, "ghs_fakeinstallationtoken12345");
    assert_eq!(fake_gh.token_mint_count.load(Ordering::SeqCst), 1);

    // Revoke token via DELETE /installation/token
    let revoke_url = format!("http://{}/installation/token", fake_gh.addr);
    let revoke_res = client
        .delete(&revoke_url)
        .header("Authorization", format!("Bearer {}", installation_token))
        .send()
        .await
        .expect("revoke failed");
    assert_eq!(revoke_res.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(fake_gh.token_revoke_count.load(Ordering::SeqCst), 1);

    // ------------------------------------------------------------------------
    // Positive Hinge 3: Issue PKI cert with URI SAN & verify with x509-parser
    // ------------------------------------------------------------------------
    let pki_res = harness
        .bao_post(
            "/v1/pki/issue/runner",
            &json!({
                "common_name": "pilot",
                "uri_sans": "spiffe://kauki.xyz/runner/pilot"
            }),
        )
        .await;
    assert!(pki_res.status().is_success(), "failed to issue pki cert");
    let pki_data: serde_json::Value = pki_res.json().await.unwrap();
    let cert_pem = pki_data["data"]["certificate"].as_str().unwrap();

    // Parse cert using x509-parser
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).expect("failed to parse pem block");
    let parsed_cert = pem.parse_x509().expect("failed to parse x509 cert");

    let mut found_spiffe_san = false;
    for ext in parsed_cert.extensions() {
        if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
            ext.parsed_extension()
        {
            for name in &san.general_names {
                if let GeneralName::URI(uri) = name {
                    if *uri == "spiffe://kauki.xyz/runner/pilot" {
                        found_spiffe_san = true;
                    }
                }
            }
        }
    }
    assert!(
        found_spiffe_san,
        "client cert must contain URI SAN spiffe://kauki.xyz/runner/pilot"
    );

    // ------------------------------------------------------------------------
    // Adversarial Hinge 1: Attempt to export non-exportable signing key
    // ------------------------------------------------------------------------
    let export_res = harness
        .bao_get(&format!("/v1/transit/export/signing-key/{}", key_name))
        .await;
    assert!(
        export_res.status() == reqwest::StatusCode::BAD_REQUEST
            || export_res.status() == reqwest::StatusCode::FORBIDDEN,
        "export must be refused with 400 or 403, got: {}",
        export_res.status()
    );

    // ------------------------------------------------------------------------
    // Adversarial Hinge 2: Request PKI cert with disallowed URI SAN
    // ------------------------------------------------------------------------
    let disallowed_pki_res = harness
        .bao_post(
            "/v1/pki/issue/runner",
            &json!({
                "common_name": "attacker",
                "uri_sans": "spiffe://kauki.xyz/admin/root"
            }),
        )
        .await;
    assert_eq!(
        disallowed_pki_res.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "disallowed URI SAN must be rejected with 400"
    );

    // ------------------------------------------------------------------------
    // Adversarial Hinge 3: Sign JWT with PSS -> Fake GitHub verifier rejects 401
    // ------------------------------------------------------------------------
    let pss_sign_res = harness
        .bao_post(
            &format!("/v1/transit/sign/{}", key_name),
            &json!({
                "input": STANDARD.encode(signing_input.as_bytes()),
                "signature_algorithm": "pss",
                "hash_algorithm": "sha2-256"
            }),
        )
        .await;
    assert!(pss_sign_res.status().is_success());
    let pss_sign_data: serde_json::Value = pss_sign_res.json().await.unwrap();
    let pss_vault_sig = pss_sign_data["data"]["signature"].as_str().unwrap();
    let pss_raw_sig_b64 = pss_vault_sig.strip_prefix("vault:v1:").unwrap();
    let pss_raw_sig = STANDARD.decode(pss_raw_sig_b64).unwrap();
    let pss_jwt_sig_b64 = URL_SAFE_NO_PAD.encode(&pss_raw_sig);
    let pss_jwt = format!("{}.{}", signing_input, pss_jwt_sig_b64);

    let pss_gh_res = client
        .post(&gh_url)
        .header("Authorization", format!("Bearer {}", pss_jwt))
        .send()
        .await
        .unwrap();
    assert_eq!(
        pss_gh_res.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "RS256 verifier must reject PSS signature with 401"
    );
}
