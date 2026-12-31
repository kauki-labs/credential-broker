//! OpenBao client with secure token custody, Kubernetes auth, and Transit/KV operations.
use std::{
    fmt,
    fs::File,
    io::{BufReader, Read},
    os::unix::fs::MetadataExt,
    os::unix::io::FromRawFd,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::json;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum OpenBaoClientError {
    #[error("token file error: {0}")]
    TokenFile(String),
    #[error("http error: {0}")]
    Http(String),
    #[error("openbao api error (status {status}): {message}")]
    Api { status: u16, message: String },
    /// A KV v2 check-and-set write lost: the stored version is not the one the caller read.
    #[error("openbao check-and-set conflict")]
    CasConflict,
    #[error("transit error: {0}")]
    Transit(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Reads an OpenBao authentication token from a secure, non-symlink file.
///
/// Refuses:
/// - Symlinks (both via `O_NOFOLLOW` and explicit symlink metadata check)
/// - Non-regular files
/// - Files not owned by the current process UID
/// - Files with loose permissions (`0644` or any group/world permissions; requires 0600 or 0400)
/// - Empty files
pub fn read_secure_token_file(
    path: impl AsRef<Path>,
) -> Result<Zeroizing<String>, OpenBaoClientError> {
    let path = path.as_ref();

    // 1. Check symlink metadata first
    let sym_meta = std::fs::symlink_metadata(path).map_err(|e| {
        OpenBaoClientError::TokenFile(format!("failed to stat {}: {}", path.display(), e))
    })?;
    if sym_meta.file_type().is_symlink() {
        return Err(OpenBaoClientError::TokenFile(format!(
            "refusing symlink token file at {}",
            path.display()
        )));
    }

    // 2. Open using O_NOFOLLOW to prevent symlink race
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
        OpenBaoClientError::TokenFile(format!("invalid path string: {}", path.display()))
    })?;

    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(OpenBaoClientError::TokenFile(format!(
            "failed to open token file at {}: {}",
            path.display(),
            err
        )));
    }

    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(|e| {
        OpenBaoClientError::TokenFile(format!("failed to inspect open token file: {}", e))
    })?;

    // 3. Regular file check
    if !meta.is_file() {
        return Err(OpenBaoClientError::TokenFile(format!(
            "token file at {} is not a regular file",
            path.display()
        )));
    }

    // 4. Owner check: must match current process uid
    let file_uid = meta.uid();
    let current_uid = unsafe { libc::getuid() };
    if file_uid != current_uid {
        return Err(OpenBaoClientError::TokenFile(format!(
            "token file {} owner uid {} does not match current process uid {}",
            path.display(),
            file_uid,
            current_uid
        )));
    }

    // 5. Strict permissions check: reject any group/other bits (e.g. 0644).
    let mode = meta.mode() & 0o777;
    if (mode & 0o077) != 0 || (mode & 0o400) == 0 {
        return Err(OpenBaoClientError::TokenFile(format!(
            "token file {} permissions {:#o} are too loose; require 0600 or 0400",
            path.display(),
            mode
        )));
    }

    // 6. Read token into zeroized memory
    let mut reader = BufReader::new(file);
    let mut raw = String::new();
    reader
        .read_to_string(&mut raw)
        .map_err(|e| OpenBaoClientError::TokenFile(format!("failed to read token file: {}", e)))?;

    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(OpenBaoClientError::TokenFile(format!(
            "token file at {} is empty",
            path.display()
        )));
    }

    Ok(Zeroizing::new(trimmed))
}

/// Reads a projected Kubernetes ServiceAccount JWT from file.
///
/// Projected SA tokens are mounted as symlinks (`..data/`) by kubelet and with `0444`/`0644`
/// permissions. Symlinks are allowed, but the file must be non-empty and <= 64 KiB.
pub fn read_k8s_jwt_file(path: impl AsRef<Path>) -> Result<Zeroizing<String>, OpenBaoClientError> {
    let path = path.as_ref();
    let meta = std::fs::metadata(path).map_err(|e| {
        OpenBaoClientError::TokenFile(format!("failed to stat {}: {}", path.display(), e))
    })?;

    if meta.len() == 0 {
        return Err(OpenBaoClientError::TokenFile(format!(
            "k8s jwt file at {} is empty",
            path.display()
        )));
    }

    if meta.len() > 65536 {
        return Err(OpenBaoClientError::TokenFile(format!(
            "k8s jwt file at {} exceeds 64 KiB (length: {})",
            path.display(),
            meta.len()
        )));
    }

    let raw = std::fs::read_to_string(path).map_err(|e| {
        OpenBaoClientError::TokenFile(format!("failed to read {}: {}", path.display(), e))
    })?;

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OpenBaoClientError::TokenFile(format!(
            "k8s jwt file at {} is empty",
            path.display()
        )));
    }

    Ok(Zeroizing::new(trimmed.to_string()))
}

/// Custom DNS resolver overriding resolution for target host while preserving TLS SNI/Host.
pub struct HostOverrideResolver {
    target_host: String,
    resolve_host: String,
}

impl HostOverrideResolver {
    pub fn new(target_host: impl Into<String>, resolve_host: impl Into<String>) -> Self {
        Self {
            target_host: target_host.into(),
            resolve_host: resolve_host.into(),
        }
    }
}

impl reqwest::dns::Resolve for HostOverrideResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = if name.as_str() == self.target_host {
            self.resolve_host.clone()
        } else {
            name.as_str().to_string()
        };

        Box::pin(async move {
            let addrs = tokio::net::lookup_host(format!("{}:0", host))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let boxed: reqwest::dns::Addrs = Box::new(addrs);
            Ok(boxed)
        })
    }
}

/// Authentication mechanism for OpenBao.
#[derive(Clone, Debug)]
pub enum OpenBaoAuth {
    Token(Zeroizing<String>),
    TokenFile(PathBuf),
    Kubernetes {
        jwt_file: PathBuf,
        role: String,
        mount: String,
    },
}

#[derive(Clone)]
enum TokenState {
    Static(Zeroizing<String>),
    TokenFile {
        path: PathBuf,
        cached: Arc<tokio::sync::Mutex<Zeroizing<String>>>,
    },
    Kubernetes {
        jwt_file: PathBuf,
        role: String,
        mount: String,
        session: Arc<tokio::sync::Mutex<Option<K8sSession>>>,
    },
}

#[derive(Clone)]
struct K8sSession {
    token: Zeroizing<String>,
    #[allow(dead_code)]
    lease_duration_secs: u64,
    #[allow(dead_code)]
    login_time: tokio::time::Instant,
    refresh_at: tokio::time::Instant,
}

/// Builder for `OpenBaoClient`.
#[derive(Default)]
pub struct OpenBaoClientBuilder {
    base_url: String,
    auth: Option<OpenBaoAuth>,
    ca_cert_pem: Option<Vec<u8>>,
    resolve_host: Option<String>,
}

impl OpenBaoClientBuilder {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            auth: None,
            ca_cert_pem: None,
            resolve_host: None,
        }
    }

    pub fn with_auth(mut self, auth: OpenBaoAuth) -> Self {
        self.auth = Some(auth);
        self
    }

    pub fn with_ca_cert_pem(mut self, pem: Vec<u8>) -> Self {
        self.ca_cert_pem = Some(pem);
        self
    }

    pub fn with_resolve_host(mut self, host: impl Into<String>) -> Self {
        self.resolve_host = Some(host.into());
        self
    }

    pub async fn build(self) -> Result<OpenBaoClient, OpenBaoClientError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let base_url = self.base_url.trim_end_matches('/').to_string();
        let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(10));

        if let Some(ref pem_bytes) = self.ca_cert_pem {
            let cert = reqwest::Certificate::from_pem(pem_bytes)
                .map_err(|e| OpenBaoClientError::Http(format!("invalid CA cert PEM: {}", e)))?;
            builder = builder.add_root_certificate(cert);
        }

        if let Some(ref resolve_to) = self.resolve_host {
            let target_host = if let Some(stripped) = base_url.strip_prefix("https://") {
                stripped
            } else if let Some(stripped) = base_url.strip_prefix("http://") {
                stripped
            } else {
                base_url.as_str()
            };
            let host_only = target_host.split(&['/', ':'][..]).next().unwrap_or("");
            let resolver = HostOverrideResolver::new(host_only.to_string(), resolve_to.clone());
            builder = builder.dns_resolver(Arc::new(resolver));
        }

        let client = builder
            .build()
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

        let auth_config = self
            .auth
            .unwrap_or_else(|| OpenBaoAuth::Token(Zeroizing::new(String::new())));

        let token_state = match auth_config {
            OpenBaoAuth::Token(tok) => TokenState::Static(tok),
            OpenBaoAuth::TokenFile(path) => {
                let tok = read_secure_token_file(&path)?;
                TokenState::TokenFile {
                    path,
                    cached: Arc::new(tokio::sync::Mutex::new(tok)),
                }
            }
            OpenBaoAuth::Kubernetes {
                jwt_file,
                role,
                mount,
            } => {
                let jwt = read_k8s_jwt_file(&jwt_file)?;
                let (token, lease_duration) =
                    perform_k8s_login(&client, &base_url, &mount, &role, &jwt).await?;
                let lease_duration_secs = if lease_duration == 0 {
                    60
                } else {
                    lease_duration
                };
                let now = tokio::time::Instant::now();
                let refresh_at = now + Duration::from_secs_f64(lease_duration_secs as f64 * 0.6);
                let session = K8sSession {
                    token,
                    lease_duration_secs,
                    login_time: now,
                    refresh_at,
                };
                TokenState::Kubernetes {
                    jwt_file,
                    role,
                    mount,
                    session: Arc::new(tokio::sync::Mutex::new(Some(session))),
                }
            }
        };

        Ok(OpenBaoClient {
            base_url,
            auth: token_state,
            client,
        })
    }
}

async fn perform_k8s_login(
    client: &reqwest::Client,
    base_url: &str,
    mount: &str,
    role: &str,
    jwt: &Zeroizing<String>,
) -> Result<(Zeroizing<String>, u64), OpenBaoClientError> {
    let mount = mount.trim_matches('/');
    let url = format!("{}/v1/auth/{}/login", base_url.trim_end_matches('/'), mount);
    let body = json!({
        "jwt": jwt.as_str(),
        "role": role,
    });

    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

    let status = resp.status();
    if !status.is_success() {
        let raw_err = resp.text().await.unwrap_or_default();
        let sanitized = raw_err.replace(jwt.as_str(), "[REDACTED_JWT]");
        return Err(OpenBaoClientError::Api {
            status: status.as_u16(),
            message: sanitized,
        });
    }

    let resp_json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| OpenBaoClientError::Serialization(e.to_string()))?;

    let auth_obj = resp_json
        .get("auth")
        .ok_or_else(|| OpenBaoClientError::Api {
            status: 200,
            message: "missing 'auth' object in login response".into(),
        })?;

    let client_token = auth_obj
        .get("client_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| OpenBaoClientError::Api {
            status: 200,
            message: "missing 'client_token' in login response".into(),
        })?;

    let lease_duration = auth_obj
        .get("lease_duration")
        .and_then(|v| v.as_u64())
        .unwrap_or(60);

    Ok((Zeroizing::new(client_token.to_string()), lease_duration))
}

/// Client for OpenBao HTTP API holding token in `Zeroizing` memory with refresh/custody.
#[derive(Clone)]
pub struct OpenBaoClient {
    base_url: String,
    auth: TokenState,
    client: reqwest::Client,
}

impl fmt::Debug for OpenBaoClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoClient")
            .field("base_url", &self.base_url)
            .field("auth", &"[REDACTED]")
            .finish()
    }
}

impl OpenBaoClient {
    /// Create a client reading the authentication token from a secure 0600 file.
    pub fn from_token_file(
        base_url: impl Into<String>,
        token_path: impl AsRef<Path>,
    ) -> Result<Self, OpenBaoClientError> {
        let path = token_path.as_ref().to_path_buf();
        let token = read_secure_token_file(&path)?;
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client build");
        Ok(Self {
            base_url,
            auth: TokenState::TokenFile {
                path,
                cached: Arc::new(tokio::sync::Mutex::new(token)),
            },
            client,
        })
    }

    /// Create a client with an existing token string.
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self::new_with_token(base_url, Zeroizing::new(token.into()))
    }

    /// Create a client with an existing zeroized token string.
    pub fn new_with_token(base_url: impl Into<String>, token: Zeroizing<String>) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client build");
        Self {
            base_url,
            auth: TokenState::Static(token),
            client,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn get_token(&self) -> Result<Zeroizing<String>, OpenBaoClientError> {
        match &self.auth {
            TokenState::Static(tok) => Ok(tok.clone()),
            TokenState::TokenFile { cached, .. } => {
                let guard = cached.lock().await;
                Ok(guard.clone())
            }
            TokenState::Kubernetes {
                jwt_file,
                role,
                mount,
                session,
            } => {
                let mut guard = session.lock().await;
                let now = tokio::time::Instant::now();
                if let Some(s) = guard.as_ref() {
                    if now < s.refresh_at {
                        return Ok(s.token.clone());
                    }
                }
                let jwt = read_k8s_jwt_file(jwt_file)?;
                let (token, lease_duration) =
                    perform_k8s_login(&self.client, &self.base_url, mount, role, &jwt).await?;
                let lease_duration_secs = if lease_duration == 0 {
                    60
                } else {
                    lease_duration
                };
                let refresh_at = now + Duration::from_secs_f64(lease_duration_secs as f64 * 0.6);
                *guard = Some(K8sSession {
                    token: token.clone(),
                    lease_duration_secs,
                    login_time: now,
                    refresh_at,
                });
                Ok(token)
            }
        }
    }

    async fn refresh_token_after_403(
        &self,
        failed_token: &str,
    ) -> Result<Zeroizing<String>, OpenBaoClientError> {
        match &self.auth {
            TokenState::Static(tok) => Ok(tok.clone()),
            TokenState::TokenFile { path, cached } => {
                let mut guard = cached.lock().await;
                // If another concurrent request already reloaded the token file and changed it, return it.
                if guard.as_str() != failed_token {
                    return Ok(guard.clone());
                }
                let new_tok = read_secure_token_file(path)?;
                *guard = new_tok.clone();
                Ok(new_tok)
            }
            TokenState::Kubernetes {
                jwt_file,
                role,
                mount,
                session,
            } => {
                let mut guard = session.lock().await;
                // If another concurrent request already logged in and acquired a new token, return it.
                if let Some(s) = guard.as_ref() {
                    if s.token.as_str() != failed_token {
                        return Ok(s.token.clone());
                    }
                }
                let jwt = read_k8s_jwt_file(jwt_file)?;
                let (token, lease_duration) =
                    perform_k8s_login(&self.client, &self.base_url, mount, role, &jwt).await?;
                let lease_duration_secs = if lease_duration == 0 {
                    60
                } else {
                    lease_duration
                };
                let now = tokio::time::Instant::now();
                let refresh_at = now + Duration::from_secs_f64(lease_duration_secs as f64 * 0.6);
                *guard = Some(K8sSession {
                    token: token.clone(),
                    lease_duration_secs,
                    login_time: now,
                    refresh_at,
                });
                Ok(token)
            }
        }
    }

    /// Call OpenBao Transit engine to sign input bytes using RS256 (`pkcs1v15` + `sha2-256`).
    /// Returns the raw decoded signature bytes.
    pub async fn transit_sign_rs256(
        &self,
        mount: &str,
        key: &str,
        input: &[u8],
    ) -> Result<Vec<u8>, OpenBaoClientError> {
        let mount = mount.trim_matches('/');
        let key = key.trim_matches('/');
        let url = format!("{}/v1/{}/sign/{}", self.base_url, mount, key);

        let body = json!({
            "input": STANDARD.encode(input),
            "signature_algorithm": "pkcs1v15",
            "hash_algorithm": "sha2-256",
        });

        let token = self.get_token().await?;
        let resp = self
            .client
            .post(&url)
            .header("X-Vault-Token", token.as_str())
            .json(&body)
            .send()
            .await
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

        let resp = if resp.status() == reqwest::StatusCode::FORBIDDEN
            && !matches!(self.auth, TokenState::Static(_))
        {
            let new_token = self.refresh_token_after_403(token.as_str()).await?;
            self.client
                .post(&url)
                .header("X-Vault-Token", new_token.as_str())
                .json(&body)
                .send()
                .await
                .map_err(|e| OpenBaoClientError::Http(e.to_string()))?
        } else {
            resp
        };

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(OpenBaoClientError::Api {
                status: status.as_u16(),
                message: err_text,
            });
        }

        let resp_json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| OpenBaoClientError::Serialization(e.to_string()))?;

        let vault_sig = resp_json
            .get("data")
            .and_then(|d| d.get("signature"))
            .and_then(|s| s.as_str())
            .ok_or_else(|| {
                OpenBaoClientError::Transit(
                    "missing data.signature in transit sign response".into(),
                )
            })?;

        // Format is "vault:v1:<std-b64>"
        let raw_b64 = match vault_sig.splitn(3, ':').collect::<Vec<_>>().as_slice() {
            ["vault", _ver, sig_b64] => *sig_b64,
            _ => {
                return Err(OpenBaoClientError::Transit(format!(
                    "unexpected vault signature format: {}",
                    vault_sig
                )))
            }
        };

        let raw_sig = STANDARD.decode(raw_b64).map_err(|e| {
            OpenBaoClientError::Transit(format!("failed to decode signature: {}", e))
        })?;

        Ok(raw_sig)
    }

    /// Convenience wrapper that signs RS256 and returns URL-safe unpadded base64 for JWTs.
    pub async fn transit_sign_rs256_b64url(
        &self,
        mount: &str,
        key: &str,
        input: &[u8],
    ) -> Result<String, OpenBaoClientError> {
        let raw_sig = self.transit_sign_rs256(mount, key, input).await?;
        Ok(URL_SAFE_NO_PAD.encode(&raw_sig))
    }

    /// Reads data from OpenBao KV v2 secret engine at `v1/{mount}/data/{path}`.
    /// Returns `None` if status is 404.
    pub async fn kv_read(
        &self,
        mount: &str,
        path: &str,
    ) -> Result<Option<serde_json::Value>, OpenBaoClientError> {
        Ok(self.kv_read_inner(mount, path).await?.map(|(data, _)| data))
    }

    /// Like `kv_read`, also returning the KV v2 version, to pass to `kv_write_cas`.
    pub async fn kv_read_versioned(
        &self,
        mount: &str,
        path: &str,
    ) -> Result<Option<(serde_json::Value, u64)>, OpenBaoClientError> {
        let Some((data, version)) = self.kv_read_inner(mount, path).await? else {
            return Ok(None);
        };
        let version = version.ok_or_else(|| {
            OpenBaoClientError::Serialization("kv read response has no version".into())
        })?;
        Ok(Some((data, version)))
    }

    async fn kv_read_inner(
        &self,
        mount: &str,
        path: &str,
    ) -> Result<Option<(serde_json::Value, Option<u64>)>, OpenBaoClientError> {
        let mount = mount.trim_matches('/');
        let path = path.trim_matches('/');
        let url = format!("{}/v1/{}/data/{}", self.base_url, mount, path);

        let token = self.get_token().await?;
        let resp = self
            .client
            .get(&url)
            .header("X-Vault-Token", token.as_str())
            .send()
            .await
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

        let resp = if resp.status() == reqwest::StatusCode::FORBIDDEN
            && !matches!(self.auth, TokenState::Static(_))
        {
            let new_token = self.refresh_token_after_403(token.as_str()).await?;
            self.client
                .get(&url)
                .header("X-Vault-Token", new_token.as_str())
                .send()
                .await
                .map_err(|e| OpenBaoClientError::Http(e.to_string()))?
        } else {
            resp
        };

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(OpenBaoClientError::Api {
                status: status.as_u16(),
                message: err_text,
            });
        }

        let resp_json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| OpenBaoClientError::Serialization(e.to_string()))?;

        let Some(data) = resp_json.get("data").and_then(|d| d.get("data")).cloned() else {
            return Ok(None);
        };
        let version = resp_json
            .get("data")
            .and_then(|d| d.get("metadata"))
            .and_then(|m| m.get("version"))
            .and_then(|v| v.as_u64());

        Ok(Some((data, version)))
    }

    /// Writes data to OpenBao KV v2 secret engine at `v1/{mount}/data/{path}`.
    pub async fn kv_write(
        &self,
        mount: &str,
        path: &str,
        data: serde_json::Value,
    ) -> Result<(), OpenBaoClientError> {
        self.kv_write_cas(mount, path, data, None).await
    }

    /// Writes with the KV v2 `cas` option: the write succeeds only when the stored version
    /// equals `cas` (`0` means the key must not exist). A lost race is `CasConflict`.
    pub async fn kv_write_cas(
        &self,
        mount: &str,
        path: &str,
        data: serde_json::Value,
        cas: Option<u64>,
    ) -> Result<(), OpenBaoClientError> {
        let mount = mount.trim_matches('/');
        let path = path.trim_matches('/');
        let url = format!("{}/v1/{}/data/{}", self.base_url, mount, path);

        let mut body = json!({
            "data": data,
        });
        if let Some(cas) = cas {
            body["options"] = json!({ "cas": cas });
        }

        let token = self.get_token().await?;
        let resp = self
            .client
            .post(&url)
            .header("X-Vault-Token", token.as_str())
            .json(&body)
            .send()
            .await
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

        let resp = if resp.status() == reqwest::StatusCode::FORBIDDEN
            && !matches!(self.auth, TokenState::Static(_))
        {
            let new_token = self.refresh_token_after_403(token.as_str()).await?;
            self.client
                .post(&url)
                .header("X-Vault-Token", new_token.as_str())
                .json(&body)
                .send()
                .await
                .map_err(|e| OpenBaoClientError::Http(e.to_string()))?
        } else {
            resp
        };

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            if cas.is_some()
                && status == reqwest::StatusCode::BAD_REQUEST
                && err_text.contains("check-and-set")
            {
                return Err(OpenBaoClientError::CasConflict);
            }
            return Err(OpenBaoClientError::Api {
                status: status.as_u16(),
                message: err_text,
            });
        }

        Ok(())
    }

    /// Fetches the latest version of a transit key.
    pub async fn transit_get_key_latest_version(
        &self,
        mount: &str,
        key: &str,
    ) -> Result<u64, OpenBaoClientError> {
        let mount = mount.trim_matches('/');
        let key = key.trim_matches('/');
        let url = format!("{}/v1/{}/keys/{}", self.base_url, mount, key);

        let token = self.get_token().await?;
        let resp = self
            .client
            .get(&url)
            .header("X-Vault-Token", token.as_str())
            .send()
            .await
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

        let resp = if resp.status() == reqwest::StatusCode::FORBIDDEN
            && !matches!(self.auth, TokenState::Static(_))
        {
            let new_token = self.refresh_token_after_403(token.as_str()).await?;
            self.client
                .get(&url)
                .header("X-Vault-Token", new_token.as_str())
                .send()
                .await
                .map_err(|e| OpenBaoClientError::Http(e.to_string()))?
        } else {
            resp
        };

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(OpenBaoClientError::Api {
                status: status.as_u16(),
                message: err_text,
            });
        }

        let resp_json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| OpenBaoClientError::Serialization(e.to_string()))?;

        resp_json
            .get("data")
            .and_then(|d| d.get("latest_version"))
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                OpenBaoClientError::Transit(
                    "missing data.latest_version in transit key read response".into(),
                )
            })
    }

    /// Call OpenBao Transit engine to sign input bytes using Ed25519 (EdDSA).
    /// Returns the raw 64 decoded signature bytes.
    pub async fn transit_sign_eddsa(
        &self,
        mount: &str,
        key: &str,
        input: &[u8],
        key_version: u64,
    ) -> Result<Vec<u8>, OpenBaoClientError> {
        let mount = mount.trim_matches('/');
        let key = key.trim_matches('/');
        let url = format!("{}/v1/{}/sign/{}", self.base_url, mount, key);

        let body = json!({
            "input": STANDARD.encode(input),
            "key_version": key_version,
            "prehashed": false,
        });

        let token = self.get_token().await?;
        let resp = self
            .client
            .post(&url)
            .header("X-Vault-Token", token.as_str())
            .json(&body)
            .send()
            .await
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

        let resp = if resp.status() == reqwest::StatusCode::FORBIDDEN
            && !matches!(self.auth, TokenState::Static(_))
        {
            let new_token = self.refresh_token_after_403(token.as_str()).await?;
            self.client
                .post(&url)
                .header("X-Vault-Token", new_token.as_str())
                .json(&body)
                .send()
                .await
                .map_err(|e| OpenBaoClientError::Http(e.to_string()))?
        } else {
            resp
        };

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(OpenBaoClientError::Api {
                status: status.as_u16(),
                message: err_text,
            });
        }

        let resp_json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| OpenBaoClientError::Serialization(e.to_string()))?;

        let vault_sig = resp_json
            .get("data")
            .and_then(|d| d.get("signature"))
            .and_then(|s| s.as_str())
            .ok_or_else(|| {
                OpenBaoClientError::Transit(
                    "missing data.signature in transit sign response".into(),
                )
            })?;

        // Format is "vault:v<N>:<std-b64>"
        let raw_b64 = match vault_sig.splitn(3, ':').collect::<Vec<_>>().as_slice() {
            ["vault", _ver, sig_b64] => *sig_b64,
            _ => {
                return Err(OpenBaoClientError::Transit(format!(
                    "unexpected vault signature format: {}",
                    vault_sig
                )))
            }
        };

        let raw_sig = STANDARD.decode(raw_b64).map_err(|e| {
            OpenBaoClientError::Transit(format!("failed to decode signature: {}", e))
        })?;

        Ok(raw_sig)
    }

    /// Lists metadata keys under `v1/{mount}/metadata/{path}`.
    pub async fn kv_list_metadata(
        &self,
        mount: &str,
        path: &str,
    ) -> Result<Vec<String>, OpenBaoClientError> {
        let mount = mount.trim_matches('/');
        let path = path.trim_matches('/');
        let url = format!("{}/v1/{}/metadata/{}?list=true", self.base_url, mount, path);

        let token = self.get_token().await?;
        let resp = self
            .client
            .get(&url)
            .header("X-Vault-Token", token.as_str())
            .send()
            .await
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

        let resp = if resp.status() == reqwest::StatusCode::FORBIDDEN
            && !matches!(self.auth, TokenState::Static(_))
        {
            let new_token = self.refresh_token_after_403(token.as_str()).await?;
            self.client
                .get(&url)
                .header("X-Vault-Token", new_token.as_str())
                .send()
                .await
                .map_err(|e| OpenBaoClientError::Http(e.to_string()))?
        } else {
            resp
        };

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(OpenBaoClientError::Api {
                status: status.as_u16(),
                message: err_text,
            });
        }

        let resp_json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| OpenBaoClientError::Serialization(e.to_string()))?;

        let keys = resp_json
            .get("data")
            .and_then(|d| d.get("keys"))
            .and_then(|k| k.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        Ok(keys)
    }

    /// Deletes metadata (and all versions) at `v1/{mount}/metadata/{path}`.
    pub async fn kv_delete_metadata(
        &self,
        mount: &str,
        path: &str,
    ) -> Result<(), OpenBaoClientError> {
        let mount = mount.trim_matches('/');
        let path = path.trim_matches('/');
        let url = format!("{}/v1/{}/metadata/{}", self.base_url, mount, path);

        let token = self.get_token().await?;
        let resp = self
            .client
            .delete(&url)
            .header("X-Vault-Token", token.as_str())
            .send()
            .await
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

        let resp = if resp.status() == reqwest::StatusCode::FORBIDDEN
            && !matches!(self.auth, TokenState::Static(_))
        {
            let new_token = self.refresh_token_after_403(token.as_str()).await?;
            self.client
                .delete(&url)
                .header("X-Vault-Token", new_token.as_str())
                .send()
                .await
                .map_err(|e| OpenBaoClientError::Http(e.to_string()))?
        } else {
            resp
        };

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(OpenBaoClientError::Api {
                status: status.as_u16(),
                message: err_text,
            });
        }

        Ok(())
    }
}
