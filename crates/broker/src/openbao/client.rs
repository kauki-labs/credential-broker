//! OpenBao client with secure token custody and Transit/KV operations.
use std::{
    fmt,
    fs::File,
    io::{BufReader, Read},
    os::unix::fs::MetadataExt,
    os::unix::io::FromRawFd,
    path::Path,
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

/// Client for OpenBao HTTP API holding token in `Zeroizing` memory.
#[derive(Clone)]
pub struct OpenBaoClient {
    base_url: String,
    token: Arc<Zeroizing<String>>,
    client: reqwest::Client,
}

impl fmt::Debug for OpenBaoClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoClient")
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl OpenBaoClient {
    /// Create a client reading the authentication token from a secure 0600 file.
    pub fn from_token_file(
        base_url: impl Into<String>,
        token_path: impl AsRef<Path>,
    ) -> Result<Self, OpenBaoClientError> {
        let token = read_secure_token_file(token_path)?;
        Ok(Self::new_with_token(base_url, token))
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
            token: Arc::new(token),
            client,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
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

        let resp = self
            .client
            .post(&url)
            .header("X-Vault-Token", self.token.as_str())
            .json(&body)
            .send()
            .await
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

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
        let mount = mount.trim_matches('/');
        let path = path.trim_matches('/');
        let url = format!("{}/v1/{}/data/{}", self.base_url, mount, path);

        let resp = self
            .client
            .get(&url)
            .header("X-Vault-Token", self.token.as_str())
            .send()
            .await
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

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

        let data = resp_json.get("data").and_then(|d| d.get("data")).cloned();

        Ok(data)
    }

    /// Writes data to OpenBao KV v2 secret engine at `v1/{mount}/data/{path}`.
    pub async fn kv_write(
        &self,
        mount: &str,
        path: &str,
        data: serde_json::Value,
    ) -> Result<(), OpenBaoClientError> {
        let mount = mount.trim_matches('/');
        let path = path.trim_matches('/');
        let url = format!("{}/v1/{}/data/{}", self.base_url, mount, path);

        let body = json!({
            "data": data,
        });

        let resp = self
            .client
            .post(&url)
            .header("X-Vault-Token", self.token.as_str())
            .json(&body)
            .send()
            .await
            .map_err(|e| OpenBaoClientError::Http(e.to_string()))?;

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
