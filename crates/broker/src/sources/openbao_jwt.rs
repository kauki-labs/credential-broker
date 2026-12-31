//! OpenBao Ed25519 JWT memory token credential source.
use std::sync::Arc;

use crate::{
    openbao::client::OpenBaoClient,
    policy::{Denied, PolicyError},
    source::{BoxFuture, CredentialSource, MintedLease, SourceError},
};

#[derive(Clone)]
pub struct OpenBaoJwtSource {
    name: String,
    transit_mount: String,
    transit_key: String,
    kv_mount: String,
    revocations_prefix: String,
    openbao: Arc<OpenBaoClient>,
}

impl OpenBaoJwtSource {
    pub fn new(
        transit_mount: impl Into<String>,
        transit_key: impl Into<String>,
        kv_mount: impl Into<String>,
        revocations_prefix: impl Into<String>,
        openbao: Arc<OpenBaoClient>,
    ) -> Self {
        Self {
            name: "openbao-jwt".to_string(),
            transit_mount: transit_mount.into(),
            transit_key: transit_key.into(),
            kv_mount: kv_mount.into(),
            revocations_prefix: revocations_prefix.into(),
            openbao,
        }
    }

    pub async fn purge_expired_revocations(&self, _now: u64) -> Result<usize, SourceError> {
        Err(SourceError::Upstream(
            "RED: purge_expired_revocations stub not implemented".into(),
        ))
    }
}

impl CredentialSource for OpenBaoJwtSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_scope(&self, _scope: &serde_json::Value) -> Result<(), PolicyError> {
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
                "RED: openbao_jwt stub not implemented".into(),
            ))
        })
    }

    fn revoke<'a>(&'a self, _handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move {
            Err(SourceError::RevokeFailed(
                "RED: openbao_jwt revoke stub not implemented".into(),
            ))
        })
    }
}
