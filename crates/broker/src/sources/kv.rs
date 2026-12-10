//! OpenBao KV v2 static credential source.
//!
//! Reads held secrets from an OpenBao KV v2 secret engine.
//! The returned lease has `revocable: false` and `upstream_handle: None`.
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use zeroize::Zeroizing;

use crate::{
    openbao::client::OpenBaoClient,
    policy::{Denied, PolicyError},
    source::{BoxFuture, CredentialSource, MintedLease, SourceError},
};

/// CredentialSource reading held secrets from OpenBao KV v2.
#[derive(Clone)]
pub struct OpenBaoKvSource {
    name: String,
    mount: String,
    openbao: Arc<OpenBaoClient>,
}

impl OpenBaoKvSource {
    pub fn new(mount: impl Into<String>, openbao: Arc<OpenBaoClient>) -> Self {
        Self {
            name: "kv".to_string(),
            mount: mount.into(),
            openbao,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }
}

impl CredentialSource for OpenBaoKvSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_scope(&self, scope: &serde_json::Value) -> Result<(), PolicyError> {
        let obj = scope
            .as_object()
            .ok_or_else(|| PolicyError::Invalid("kv scope must be a JSON object".into()))?;

        let kv_path = obj.get("kv_path").and_then(|p| p.as_str()).ok_or_else(|| {
            PolicyError::Invalid("kv scope must specify non-empty 'kv_path'".into())
        })?;
        if kv_path.trim().is_empty() {
            return Err(PolicyError::Invalid(
                "kv scope 'kv_path' cannot be empty".into(),
            ));
        }

        let field = obj.get("field").and_then(|f| f.as_str()).ok_or_else(|| {
            PolicyError::Invalid("kv scope must specify non-empty 'field'".into())
        })?;
        if field.trim().is_empty() {
            return Err(PolicyError::Invalid(
                "kv scope 'field' cannot be empty".into(),
            ));
        }

        Ok(())
    }

    fn validate_narrowing(
        &self,
        rule_scope: &serde_json::Value,
        _req_narrow: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Denied> {
        // Narrowing static secrets is not supported
        Ok(rule_scope.clone())
    }

    fn mint<'a>(
        &'a self,
        scope: &'a serde_json::Value,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        Box::pin(async move {
            let kv_path = scope
                .get("kv_path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| SourceError::Upstream("missing 'kv_path' in scope".into()))?;
            let field = scope
                .get("field")
                .and_then(|f| f.as_str())
                .ok_or_else(|| SourceError::Upstream("missing 'field' in scope".into()))?;

            let data_opt = self
                .openbao
                .kv_read(&self.mount, kv_path)
                .await
                .map_err(|e| SourceError::Upstream(format!("failed to read kv: {}", e)))?;

            let data = data_opt
                .ok_or_else(|| SourceError::NotFound(format!("kv path '{}' not found", kv_path)))?;

            let secret_val = data.get(field).and_then(|v| v.as_str()).ok_or_else(|| {
                SourceError::NotFound(format!(
                    "field '{}' not found in kv data at '{}'",
                    field, kv_path
                ))
            })?;

            let secret_zeroized = Zeroizing::new(secret_val.to_string());

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let expires_at = if ttl_secs > 0 {
                Some(now + ttl_secs)
            } else {
                None
            };

            Ok(MintedLease {
                token: secret_zeroized.to_string(),
                expires_at,
                upstream_handle: None,
                revocable: false,
            })
        })
    }

    fn revoke<'a>(&'a self, _handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move { Ok(()) })
    }
}
