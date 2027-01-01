//! Pluggable credential sources and lease storage.
//!
//! A single `CredentialSource` trait abstracts token minting and revocation.
//! `SourceRegistry` validates source existence and scopes against policy at startup.
//! `LeaseStore` persists lease metadata and tracks runner lockout on failed revokes.
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::policy::{Denied, Policy, PolicyError};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A credential minted by a source.
///
/// `Debug` redacts `token` and `upstream_handle` (INV-2, INV-6).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedLease {
    pub token: Option<zeroize::Zeroizing<String>>,
    pub expires_at: Option<u64>,
    pub upstream_handle: Option<String>,
    pub revocable: bool,
}

impl std::fmt::Debug for MintedLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedLease")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("expires_at", &self.expires_at)
            .field(
                "upstream_handle",
                &self.upstream_handle.as_ref().map(|_| "<redacted>"),
            )
            .field("revocable", &self.revocable)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("upstream error: {0}")]
    Upstream(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("revoke failed: {0}")]
    RevokeFailed(String),
}

/// A pluggable backend that mints and revokes credentials for a class of targets.
pub trait CredentialSource: Send + Sync {
    /// The unique name of this source (e.g. "github", "transit", "static").
    fn name(&self) -> &str;

    /// Validates the format and parameters of a scope defined in the policy file.
    fn validate_scope(&self, scope: &serde_json::Value) -> Result<(), PolicyError>;

    /// Ensures that an optional requested narrowing does not widen permissions granted by the rule scope.
    fn validate_narrowing(
        &self,
        rule_scope: &serde_json::Value,
        req_narrow: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Denied>;

    /// Mints a fresh credential scoped as specified for at most `ttl_secs`.
    fn mint<'a>(
        &'a self,
        scope: &'a serde_json::Value,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>>;

    /// Revokes an active credential given the upstream handle saved at mint time.
    fn revoke<'a>(&'a self, handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>>;

    /// Appends Prometheus metrics exported by this source to the `/metrics` output buffer.
    fn append_metrics(&self, _output: &mut String) {}
}

/// Registry of known credential sources.
#[derive(Default, Clone)]
pub struct SourceRegistry {
    sources: HashMap<String, Arc<dyn CredentialSource>>,
}

impl SourceRegistry {
    pub fn new() -> Self {
        Self {
            sources: HashMap::new(),
        }
    }

    pub fn register(&mut self, source: Arc<dyn CredentialSource>) {
        self.sources.insert(source.name().to_string(), source);
    }

    pub fn get(&self, name: &str) -> Option<&Arc<dyn CredentialSource>> {
        self.sources.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<dyn CredentialSource>> {
        self.sources.values()
    }

    /// Validates that every rule in the policy references a registered source,
    /// and that each rule's scope is accepted by the respective source.
    pub fn validate_policy(&self, policy: &Policy) -> Result<(), PolicyError> {
        for rule in policy.rules() {
            let source = self.sources.get(&rule.source).ok_or_else(|| {
                PolicyError::Invalid(format!("unknown credential source '{}'", rule.source))
            })?;
            source.validate_scope(&rule.scope).map_err(|e| {
                PolicyError::Invalid(format!(
                    "rule for '{}' -> '{}': {}",
                    rule.spiffe_id, rule.target, e
                ))
            })?;
        }
        Ok(())
    }
}

/// An active or historical lease record.
///
/// `Debug` redacts `upstream_handle`: for some sources it is the raw token (INV-2).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub lease_id: String,
    pub spiffe_id: String,
    pub target: String,
    pub source: String,
    pub upstream_handle: Option<String>,
    pub expires_at: Option<u64>,
    pub revocable: bool,
    pub revoked: bool,
    /// Sandy profile the lease was minted for; `None` is the legacy empty profile.
    /// Defaulted so records stored before this field existed still load.
    #[serde(default)]
    pub profile: Option<String>,
    /// Run id from the mint request, for audit lines of later revokes and lockouts.
    #[serde(default)]
    pub run_id: Option<String>,
    /// Set while a supersede holds this lease: the one claimed supersede mints and releases it.
    #[serde(default)]
    pub superseding: bool,
    /// Unix seconds when the current supersede claim was taken. `None` on a claim written
    /// before this field existed.
    #[serde(default)]
    pub superseding_since: Option<u64>,
}

/// A supersede claim older than this counts as abandoned. A normal mint and release take seconds,
/// but a degraded OpenBao or upstream (each call up to 10 s, plus logins) can outlast it, so the
/// claim carries its stamp as an owner id: `abort_supersede` drops only the claim it took.
pub const SUPERSEDE_CLAIM_TTL_SECS: u64 = 120;

/// Seconds since the Unix epoch.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

impl LeaseRecord {
    /// True while a supersede with a stamp holds this lease. A stamp up to one TTL ahead of `now`
    /// (clock skew between replicas) still holds; one further ahead is a broken clock and counts
    /// as abandoned, so it cannot lock the lease for as long as it is ahead. A claim with no stamp
    /// is not judged here: see `supersede_claim_unstamped`.
    pub fn supersede_claim_held(&self, now: u64) -> bool {
        self.superseding
            && self.superseding_since.is_some_and(|since| {
                since <= now.saturating_add(SUPERSEDE_CLAIM_TTL_SECS)
                    && now.saturating_sub(since) < SUPERSEDE_CLAIM_TTL_SECS
            })
    }

    /// A claim written by a pod that predates the stamp. It may be live (rolling update), so the
    /// store stamps it and treats it as held for one TTL rather than taking it over at once.
    pub fn supersede_claim_unstamped(&self) -> bool {
        self.superseding && self.superseding_since.is_none()
    }

    /// Takes the claim for a supersede that starts now.
    pub fn take_supersede_claim(&mut self, now: u64) {
        self.superseding = true;
        self.superseding_since = Some(now);
    }

    /// Drops the claim.
    pub fn release_supersede_claim(&mut self) {
        self.superseding = false;
        self.superseding_since = None;
    }

    /// Drops the claim only if it is the one stamped `claim`; true when it was dropped.
    pub fn release_supersede_claim_if(&mut self, claim: u64) -> bool {
        if self.superseding && self.superseding_since == Some(claim) {
            self.release_supersede_claim();
            true
        } else {
            false
        }
    }
}

impl std::fmt::Debug for LeaseRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseRecord")
            .field("lease_id", &self.lease_id)
            .field("spiffe_id", &self.spiffe_id)
            .field("target", &self.target)
            .field("source", &self.source)
            .field(
                "upstream_handle",
                &self.upstream_handle.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .field("revocable", &self.revocable)
            .field("revoked", &self.revoked)
            .field("profile", &self.profile)
            .field("run_id", &self.run_id)
            .field("superseding", &self.superseding)
            .field("superseding_since", &self.superseding_since)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("lease store error: {0}")]
    Storage(String),
}

/// Result of `LeaseStore::claim_supersede`.
// LeaseRecord is large; these values are built once per request.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupersedeClaim {
    /// This caller now holds the lease and alone may mint its replacement and release it.
    Claimed(LeaseRecord),
    /// Another supersede holds the lease.
    Contended,
    /// The lease is missing or already revoked.
    Gone,
}

/// Storage interface for active lease records and runner lockout states.
///
/// The lockout methods take the bare SPIFFE id: a lock covers every profile of the runner,
/// because the profile is caller-asserted and a per-profile lock could be dodged by renaming it.
pub trait LeaseStore: Send + Sync {
    fn put<'a>(&'a self, lease: LeaseRecord) -> BoxFuture<'a, Result<(), StoreError>>;
    fn get<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LeaseRecord>, StoreError>>;
    fn mark_revoked<'a>(&'a self, lease_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>>;
    /// Atomically claims a live lease for one supersede. Must hold across broker replicas.
    fn claim_supersede<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<SupersedeClaim, StoreError>>;
    /// Drops a claim taken by `claim_supersede` when the supersede did not complete.
    /// `claim` is the `superseding_since` of the record `claim_supersede` returned. Only the
    /// claim that still carries that stamp is dropped, so a slow claimer whose claim was taken
    /// over cannot clear the taker's.
    fn abort_supersede<'a>(
        &'a self,
        lease_id: &'a str,
        claim: u64,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn mark_runner_locked<'a>(
        &'a self,
        spiffe_id: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn is_runner_locked<'a>(
        &'a self,
        spiffe_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;
}

/// In-memory lease store suitable for testing and local operation.
#[derive(Default, Clone)]
pub struct InMemoryLeaseStore {
    leases: Arc<RwLock<HashMap<String, LeaseRecord>>>,
    locked_runners: Arc<RwLock<HashSet<String>>>,
}

impl InMemoryLeaseStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn all_leases(&self) -> Vec<LeaseRecord> {
        self.leases.read().await.values().cloned().collect()
    }
}

impl LeaseStore for InMemoryLeaseStore {
    fn put<'a>(&'a self, lease: LeaseRecord) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.leases
                .write()
                .await
                .insert(lease.lease_id.clone(), lease);
            Ok(())
        })
    }

    fn get<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LeaseRecord>, StoreError>> {
        Box::pin(async move {
            let map = self.leases.read().await;
            Ok(map.get(lease_id).cloned())
        })
    }

    fn mark_revoked<'a>(&'a self, lease_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut map = self.leases.write().await;
            if let Some(record) = map.get_mut(lease_id) {
                record.revoked = true;
                record.release_supersede_claim();
            }
            Ok(())
        })
    }

    fn claim_supersede<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<SupersedeClaim, StoreError>> {
        Box::pin(async move {
            let mut map = self.leases.write().await;
            Ok(match map.get_mut(lease_id) {
                None => SupersedeClaim::Gone,
                Some(record) if record.revoked => SupersedeClaim::Gone,
                Some(record) if record.supersede_claim_unstamped() => {
                    record.superseding_since = Some(unix_now());
                    SupersedeClaim::Contended
                }
                Some(record) if record.supersede_claim_held(unix_now()) => {
                    SupersedeClaim::Contended
                }
                Some(record) => {
                    record.take_supersede_claim(unix_now());
                    SupersedeClaim::Claimed(record.clone())
                }
            })
        })
    }

    fn abort_supersede<'a>(
        &'a self,
        lease_id: &'a str,
        claim: u64,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if let Some(record) = self.leases.write().await.get_mut(lease_id) {
                record.release_supersede_claim_if(claim);
            }
            Ok(())
        })
    }

    fn mark_runner_locked<'a>(
        &'a self,
        spiffe_id: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.locked_runners
                .write()
                .await
                .insert(spiffe_id.to_string());
            Ok(())
        })
    }

    fn is_runner_locked<'a>(
        &'a self,
        spiffe_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move { Ok(self.locked_runners.read().await.contains(spiffe_id)) })
    }
}

/// Standard helper to validate narrowing for repo-and-write style scopes.
pub fn validate_repo_write_narrowing(
    rule_scope: &serde_json::Value,
    req_narrow: Option<&serde_json::Value>,
) -> Result<serde_json::Value, Denied> {
    let Some(narrow) = req_narrow else {
        return Ok(rule_scope.clone());
    };

    // If rule defines allowed repos, req_narrow cannot request repos outside the rule
    if let Some(rule_repos) = rule_scope.get("repos").and_then(|r| r.as_array()) {
        let allowed_repos: HashSet<String> = rule_repos
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        if let Some(req_repos) = narrow.get("repos").and_then(|r| r.as_array()) {
            for req_repo in req_repos {
                if let Some(s) = req_repo.as_str() {
                    if !allowed_repos.contains(s) {
                        return Err(Denied::ScopeWidening);
                    }
                }
            }
        }
    }

    // If rule has write == false, narrow cannot ask for write == true
    let rule_write = rule_scope
        .get("write")
        .and_then(|w| w.as_bool())
        .unwrap_or(false);
    let req_write = narrow
        .get("write")
        .and_then(|w| w.as_bool())
        .unwrap_or(rule_write);

    if !rule_write && req_write {
        return Err(Denied::ScopeWidening);
    }

    // Merge: start from rule_scope, overlay requested narrowing
    let mut merged = rule_scope.clone();
    if let (Some(m_obj), Some(n_obj)) = (merged.as_object_mut(), narrow.as_object()) {
        for (k, v) in n_obj {
            m_obj.insert(k.clone(), v.clone());
        }
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minted_lease_debug_should_redact_token_and_upstream_handle() {
        let lease = MintedLease {
            token: Some(zeroize::Zeroizing::new("secret_token_12345".to_string())),
            expires_at: Some(123456),
            upstream_handle: Some("secret_handle_67890".to_string()),
            revocable: true,
        };
        let debug_str = format!("{:?}", lease);
        assert!(!debug_str.contains("secret_token_12345"));
        assert!(!debug_str.contains("secret_handle_67890"));
        assert!(debug_str.contains("<redacted>"));
    }
}

#[cfg(all(test, not(feature = "kaneo")))]
mod kaneo_feature_off_tests {
    use super::*;

    #[test]
    fn policy_naming_kaneo_should_fail_when_feature_is_off() {
        let policy = Policy::parse(
            r#"{"rules":[{"spiffe_id":"spiffe://kauki.xyz/runner/a","target":"kaneo.test","source":"kaneo","scope":{},"max_ttl_secs":60}]}"#,
        )
        .unwrap();
        let err = SourceRegistry::new().validate_policy(&policy).unwrap_err();
        assert!(
            err.to_string()
                .contains("unknown credential source 'kaneo'"),
            "{err}"
        );
    }
}
