//! Pass-through credential source for targets requiring no authentication.
use crate::{
    policy::{Denied, PolicyError},
    source::{BoxFuture, CredentialSource, MintedLease, SourceError},
};

#[derive(Clone, Default)]
pub struct PassThroughSource {
    name: String,
}

impl PassThroughSource {
    pub fn new() -> Self {
        Self {
            name: "pass-through".to_string(),
        }
    }
}

impl CredentialSource for PassThroughSource {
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
            Err(SourceError::Upstream("RED: pass_through stub not implemented".into()))
        })
    }

    fn revoke<'a>(&'a self, _handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move { Ok(()) })
    }
}
