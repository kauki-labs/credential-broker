//! Kaneo API key credential source (skeleton; implementation follows).
use std::sync::Arc;

use crate::{
    openbao::client::OpenBaoClient,
    policy::{Denied, PolicyError},
    source::{BoxFuture, CredentialSource, MintedLease, SourceError},
};

/// CredentialSource minting short-lived Kaneo API keys for a dedicated service user.
#[derive(Clone)]
pub struct KaneoLeaseSource {
    name: String,
    kv_mount: String,
    kv_path: String,
    api_base: String,
    openbao: Arc<OpenBaoClient>,
    http_client: reqwest::Client,
}

impl KaneoLeaseSource {
    pub fn new(
        kv_mount: impl Into<String>,
        kv_path: impl Into<String>,
        api_base: impl Into<String>,
        openbao: Arc<OpenBaoClient>,
    ) -> Self {
        Self {
            name: "kaneo".to_string(),
            kv_mount: kv_mount.into(),
            kv_path: kv_path.into(),
            api_base: api_base.into().trim_end_matches('/').to_string(),
            openbao,
            http_client: reqwest::Client::new(),
        }
    }
}

impl CredentialSource for KaneoLeaseSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_scope(&self, _scope: &serde_json::Value) -> Result<(), PolicyError> {
        todo!()
    }

    fn validate_narrowing(
        &self,
        _rule_scope: &serde_json::Value,
        _req_narrow: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Denied> {
        todo!()
    }

    fn mint<'a>(
        &'a self,
        _scope: &'a serde_json::Value,
        _ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        let _ = (&self.kv_mount, &self.kv_path, &self.api_base, &self.openbao, &self.http_client);
        todo!()
    }

    fn revoke<'a>(&'a self, _handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        todo!()
    }
}
