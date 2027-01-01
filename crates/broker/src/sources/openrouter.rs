//! OpenRouter dynamic spend-capped key credential source.
//!
//! Reads an OpenRouter management key from OpenBao KV on demand,
//! calls `POST /api/v1/keys` to create a spend-capped, short-TTL API key,
//! stores the key hash as `upstream_handle`, and on revoke calls `DELETE /api/v1/keys/{hash}`
//! followed by a verification probe.
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::github::sanitize_error;
use crate::{
    openbao::client::OpenBaoClient,
    policy::{Denied, PolicyError},
    source::{BoxFuture, CredentialSource, MintedLease, SourceError},
};

/// CredentialSource creating spend-capped, temporary OpenRouter keys.
#[derive(Clone)]
pub struct OpenRouterLeaseSource {
    name: String,
    kv_mount: String,
    kv_path: String,
    kv_field: String,
    api_base: String,
    openbao: Arc<OpenBaoClient>,
    http_client: reqwest::Client,
}

impl OpenRouterLeaseSource {
    pub fn new(
        kv_mount: impl Into<String>,
        kv_path: impl Into<String>,
        kv_field: impl Into<String>,
        api_base: impl Into<String>,
        openbao: Arc<OpenBaoClient>,
    ) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client build");

        Self {
            name: "openrouter".to_string(),
            kv_mount: kv_mount.into(),
            kv_path: kv_path.into(),
            kv_field: kv_field.into(),
            api_base: api_base.into().trim_end_matches('/').to_string(),
            openbao,
            http_client,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    async fn get_management_key(&self) -> Result<Zeroizing<String>, SourceError> {
        let data = self
            .openbao
            .kv_read(&self.kv_mount, &self.kv_path)
            .await
            .map_err(|e| SourceError::Upstream(format!("failed to read management key: {}", e)))?
            .ok_or_else(|| {
                SourceError::NotFound(format!("kv path '{}' not found", self.kv_path))
            })?;

        let val = data
            .get(&self.kv_field)
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                SourceError::NotFound(format!(
                    "field '{}' not found in kv at '{}'",
                    self.kv_field, self.kv_path
                ))
            })?;

        Ok(Zeroizing::new(val.to_string()))
    }
}

impl CredentialSource for OpenRouterLeaseSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_scope(&self, scope: &serde_json::Value) -> Result<(), PolicyError> {
        let obj = scope
            .as_object()
            .ok_or_else(|| PolicyError::Invalid("openrouter scope must be a JSON object".into()))?;

        for key in obj.keys() {
            if key != "limit" && key != "name" {
                return Err(PolicyError::Invalid(format!(
                    "unrecognized key '{}' in openrouter scope (allowed: 'limit', 'name')",
                    key
                )));
            }
        }

        if let Some(limit_val) = obj.get("limit") {
            let limit = limit_val.as_f64().ok_or_else(|| {
                PolicyError::Invalid("openrouter 'limit' must be a number".into())
            })?;
            if limit <= 0.0 {
                return Err(PolicyError::Invalid(
                    "openrouter 'limit' must be strictly positive".into(),
                ));
            }
        }

        if let Some(name_val) = obj.get("name") {
            if !name_val.is_string() {
                return Err(PolicyError::Invalid(
                    "openrouter 'name' must be a string".into(),
                ));
            }
        }

        Ok(())
    }

    fn validate_narrowing(
        &self,
        rule_scope: &serde_json::Value,
        req_narrow: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Denied> {
        let Some(narrow) = req_narrow else {
            return Ok(rule_scope.clone());
        };

        let narrow_obj = narrow.as_object().ok_or(Denied::ScopeWidening)?;
        for key in narrow_obj.keys() {
            if key != "limit" && key != "name" {
                return Err(Denied::ScopeWidening);
            }
        }

        let rule_limit = rule_scope.get("limit").and_then(|v| v.as_f64());
        let req_limit = if let Some(lv) = narrow.get("limit") {
            let l = lv.as_f64().ok_or(Denied::ScopeWidening)?;
            if l <= 0.0 {
                return Err(Denied::ScopeWidening);
            }
            Some(l)
        } else {
            None
        };

        if let (Some(rl), Some(ql)) = (rule_limit, req_limit) {
            if ql > rl {
                // Requested higher spending limit -> Denied
                return Err(Denied::ScopeWidening);
            }
        }

        let mut merged = rule_scope.clone();
        if let Some(obj) = merged.as_object_mut() {
            if let Some(ql) = req_limit {
                obj.insert("limit".into(), json!(ql));
            }
            if let Some(name) = narrow.get("name") {
                let name_str = name.as_str().ok_or(Denied::ScopeWidening)?;
                obj.insert("name".into(), json!(name_str));
            }
        }
        Ok(merged)
    }

    fn mint<'a>(
        &'a self,
        scope: &'a serde_json::Value,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        Box::pin(async move {
            let mgmt_key = self.get_management_key().await?;

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let expires_at = if ttl_secs > 0 {
                now + ttl_secs
            } else {
                now + 3600
            };

            let name = scope
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("credential-broker-lease");
            let limit = scope.get("limit").and_then(|l| l.as_f64());

            let url = format!("{}/api/v1/keys", self.api_base);
            let mut body = json!({
                "name": name,
                "expires_at": expires_at,
            });
            if let Some(lim) = limit {
                body.as_object_mut()
                    .unwrap()
                    .insert("limit".into(), json!(lim));
            }

            let resp = self
                .http_client
                .post(&url)
                .header("Authorization", format!("Bearer {}", mgmt_key.as_str()))
                .header("Content-Type", "application/json")
                .header("User-Agent", "credential-broker")
                .json(&body)
                .send()
                .await
                .map_err(|e| SourceError::Upstream(format!("openrouter request failed: {}", e)))?;

            let status = resp.status();
            if !status.is_success() {
                let err_text = resp.text().await.unwrap_or_default();
                let sanitized = sanitize_error(&err_text, &[mgmt_key.as_str()]);
                return Err(SourceError::Upstream(format!(
                    "openrouter create key returned status {}: {}",
                    status, sanitized
                )));
            }

            let resp_json: serde_json::Value = resp.json().await.map_err(|e| {
                SourceError::Upstream(format!("failed to parse openrouter response: {}", e))
            })?;

            let key_str = resp_json
                .get("key")
                .or_else(|| resp_json.get("data").and_then(|d| d.get("key")))
                .and_then(|k| k.as_str())
                .ok_or_else(|| {
                    SourceError::Upstream("missing 'key' in openrouter response".into())
                })?
                .to_string();

            let hash_str = resp_json
                .get("hash")
                .or_else(|| resp_json.get("data").and_then(|d| d.get("hash")))
                .and_then(|h| h.as_str())
                .map(|h| h.to_string())
                .unwrap_or_else(|| {
                    let mut hasher = Sha256::new();
                    hasher.update(key_str.as_bytes());
                    let res = hasher.finalize();
                    res.iter().map(|b| format!("{:02x}", b)).collect()
                });

            Ok(MintedLease {
                token: Some(zeroize::Zeroizing::new(key_str)),
                expires_at: Some(expires_at),
                upstream_handle: Some(hash_str),
                revocable: true,
            })
        })
    }

    fn revoke<'a>(&'a self, handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move {
            let mgmt_key = self.get_management_key().await?;
            let hash = handle;

            // Step 1: DELETE /api/v1/keys/{hash}
            let delete_url = format!("{}/api/v1/keys/{}", self.api_base, hash);
            let resp = self
                .http_client
                .delete(&delete_url)
                .header("Authorization", format!("Bearer {}", mgmt_key.as_str()))
                .header("User-Agent", "credential-broker")
                .send()
                .await
                .map_err(|e| {
                    SourceError::RevokeFailed(format!("openrouter delete request failed: {}", e))
                })?;

            let status = resp.status();
            if !status.is_success() && status != reqwest::StatusCode::NOT_FOUND {
                let err_text = resp.text().await.unwrap_or_default();
                let sanitized = sanitize_error(&err_text, &[mgmt_key.as_str(), hash]);
                return Err(SourceError::RevokeFailed(format!(
                    "openrouter delete returned status {}: {}",
                    status, sanitized
                )));
            }

            // Step 2: Verification Probe GET /api/v1/keys/{hash}
            let probe_url = format!("{}/api/v1/keys/{}", self.api_base, hash);
            let probe_resp = self
                .http_client
                .get(&probe_url)
                .header("Authorization", format!("Bearer {}", mgmt_key.as_str()))
                .header("User-Agent", "credential-broker")
                .send()
                .await
                .map_err(|e| {
                    SourceError::Upstream(format!("openrouter probe request failed: {}", e))
                })?;

            let probe_status = probe_resp.status();
            if probe_status == reqwest::StatusCode::OK {
                // Key still exists!
                return Err(SourceError::Upstream(
                    "revoke probe failed: key still valid".into(),
                ));
            }

            if probe_status != reqwest::StatusCode::NOT_FOUND
                && probe_status != reqwest::StatusCode::UNAUTHORIZED
            {
                let err_text = probe_resp.text().await.unwrap_or_default();
                let sanitized = sanitize_error(&err_text, &[mgmt_key.as_str(), hash]);
                return Err(SourceError::Upstream(format!(
                    "openrouter probe unexpected status {}: {}",
                    probe_status, sanitized
                )));
            }

            // Probe confirmed key is gone
            Ok(())
        })
    }
}
