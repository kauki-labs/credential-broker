//! OpenBao KV v2 round-robin pool credential source.
use std::sync::Arc;

use crate::{
    openbao::client::OpenBaoClient,
    policy::{Denied, PolicyError},
    source::{BoxFuture, CredentialSource, MintedLease, SourceError},
};

#[derive(Clone)]
pub struct OpenBaoKvPoolSource {
    name: String,
    mount: String,
    openbao: Arc<OpenBaoClient>,
}

impl OpenBaoKvPoolSource {
    pub fn new(mount: impl Into<String>, openbao: Arc<OpenBaoClient>) -> Self {
        Self {
            name: "kv-pool".to_string(),
            mount: mount.into(),
            openbao,
        }
    }
}

impl CredentialSource for OpenBaoKvPoolSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_scope(&self, scope: &serde_json::Value) -> Result<(), PolicyError> {
        let pool = scope.get("pool").and_then(|p| p.as_str()).unwrap_or("");
        if pool.trim().is_empty() {
            return Err(PolicyError::Invalid(
                "kv-pool requires non-empty 'pool'".into(),
            ));
        }
        Ok(())
    }

    fn validate_narrowing(
        &self,
        rule_scope: &serde_json::Value,
        _req_narrow: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Denied> {
        Ok(rule_scope.clone())
    }

    fn mint<'a>(
        &'a self,
        _scope: &'a serde_json::Value,
        _ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        Box::pin(async move {
            Err(SourceError::Upstream(
                "RED: kv_pool stub not implemented".into(),
            ))
        })
    }

    fn revoke<'a>(&'a self, _handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move { Ok(()) })
    }
}
