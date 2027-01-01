//! Lease revalidation without an upstream call (INV-6), and the `supersedes` pre-checks.
//!
//! Both read only the lease store and the loaded policy. Neither touches a credential source,
//! so a revalidation cycle costs no upstream token (the hinge, spec acceptance criterion 5).
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    policy::Policy,
    source::{LeaseRecord, LeaseStore, StoreError},
};

/// Outcome of `GET /v1/leases/{id}`, decided in this order: ownership, gone, lockout, policy.
// LeaseRecord is 208 bytes since `superseding_since`; these values are built once per request.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The runner may still hold the lease.
    Active(LeaseRecord),
    /// Unknown lease, or one owned by another identity (do not leak existence).
    NotFound,
    /// Revoked, superseded or expired.
    Gone,
    /// The owning runner is locked after a failed upstream release, under any profile.
    RunnerLocked,
    /// No policy rule matches `(spiffe_id, target)` any more.
    PolicyDenied,
}

/// Outcome of the `supersedes` checks, all made before any mint.
// LeaseRecord is 208 bytes since `superseding_since`; these values are built once per request.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SupersedeCheck {
    /// The old lease may be superseded; it is released once the new lease exists.
    Allowed(LeaseRecord),
    /// Unknown lease, or one owned by another identity.
    NotFound,
    /// The old lease belongs to another profile of the same identity.
    ProfileMismatch,
    /// The old lease is already revoked, superseded or expired.
    Gone,
}

/// Seconds since the Unix epoch, the unit of `LeaseRecord::expires_at`.
pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn is_gone(record: &LeaseRecord, now: u64) -> bool {
    record.revoked || record.expires_at.is_some_and(|exp| exp <= now)
}

/// Loads `lease_id` when `spiffe_id` owns it.
async fn owned(
    store: &dyn LeaseStore,
    spiffe_id: &str,
    lease_id: &str,
) -> Result<Option<LeaseRecord>, StoreError> {
    Ok(store
        .get(lease_id)
        .await?
        .filter(|record| record.spiffe_id == spiffe_id))
}

/// Re-runs ownership, revoked/expired, lockout and policy checks for a lease. Store errors
/// propagate so the caller fails closed instead of answering `200`.
pub(crate) async fn revalidate(
    policy: &Policy,
    store: &dyn LeaseStore,
    spiffe_id: &str,
    lease_id: &str,
    now: u64,
) -> Result<Verdict, StoreError> {
    let Some(record) = owned(store, spiffe_id, lease_id).await? else {
        return Ok(Verdict::NotFound);
    };
    if is_gone(&record, now) {
        return Ok(Verdict::Gone);
    }
    // Per runner, not per profile: the profile is caller-asserted (see `LeaseStore`).
    if store.is_runner_locked(spiffe_id).await? {
        return Ok(Verdict::RunnerLocked);
    }
    // A rule that now names another source did not grant this lease.
    match policy.decide(spiffe_id, &record.target) {
        Ok(rule) if rule.source == record.source => Ok(Verdict::Active(record)),
        _ => Ok(Verdict::PolicyDenied),
    }
}

/// Checks that `spiffe_id` may supersede `lease_id` from a request for `profile` (`None` is
/// the empty profile): 404, then 400, then 410, so a refusal never mints or releases.
pub(crate) async fn check_supersede(
    store: &dyn LeaseStore,
    spiffe_id: &str,
    lease_id: &str,
    profile: Option<&str>,
    now: u64,
) -> Result<SupersedeCheck, StoreError> {
    let Some(record) = owned(store, spiffe_id, lease_id).await? else {
        return Ok(SupersedeCheck::NotFound);
    };
    if record.profile.as_deref().filter(|p| !p.is_empty()) != profile.filter(|p| !p.is_empty()) {
        return Ok(SupersedeCheck::ProfileMismatch);
    }
    if is_gone(&record, now) {
        return Ok(SupersedeCheck::Gone);
    }
    Ok(SupersedeCheck::Allowed(record))
}

#[cfg(test)]
mod check_order {
    use super::*;
    use crate::source::InMemoryLeaseStore;

    const PILOT: &str = "spiffe://kauki.xyz/runner/pilot";
    const OTHER: &str = "spiffe://kauki.xyz/runner/other";
    const NOW: u64 = 1_000_000;
    const POLICY: &str = r#"{"rules":[{"spiffe_id":"spiffe://kauki.xyz/runner/pilot",
        "target":"api.github.com","source":"s","max_ttl_secs":60}]}"#;
    const NO_PILOT: &str = r#"{"rules":[{"spiffe_id":"spiffe://kauki.xyz/runner/other",
        "target":"api.github.com","source":"s","max_ttl_secs":60}]}"#;

    fn record(profile: Option<&str>) -> LeaseRecord {
        LeaseRecord {
            lease_id: "lease-1".into(),
            spiffe_id: PILOT.into(),
            target: "api.github.com".into(),
            source: "s".into(),
            upstream_handle: None,
            expires_at: Some(NOW + 60),
            revocable: true,
            revoked: false,
            profile: profile.map(str::to_owned),
            run_id: None,
            superseding: false,
            superseding_since: None,
        }
    }

    async fn stored(record: LeaseRecord) -> InMemoryLeaseStore {
        let store = InMemoryLeaseStore::new();
        store.put(record).await.expect("put");
        store
    }

    fn policy(json: &str) -> Policy {
        Policy::parse(json).expect("policy")
    }

    #[tokio::test]
    async fn revalidate_should_be_active_when_owned_live_unlocked_and_allowed() {
        let store = stored(record(Some("dev"))).await;
        let verdict = revalidate(&policy(POLICY), &store, PILOT, "lease-1", NOW).await;
        assert_eq!(
            verdict.expect("store"),
            Verdict::Active(record(Some("dev")))
        );
    }

    #[tokio::test]
    async fn revalidate_should_be_not_found_when_foreign_even_if_revoked_and_locked() {
        let mut revoked = record(Some("dev"));
        revoked.revoked = true;
        let store = stored(revoked).await;
        store.mark_runner_locked(OTHER).await.expect("lock");
        let verdict = revalidate(&policy(POLICY), &store, OTHER, "lease-1", NOW).await;
        assert_eq!(verdict.expect("store"), Verdict::NotFound);
    }

    #[tokio::test]
    async fn revalidate_should_be_gone_before_locked_when_revoked_or_expired() {
        let mut revoked = record(Some("dev"));
        revoked.revoked = true;
        let store = stored(revoked).await;
        store.mark_runner_locked(PILOT).await.expect("lock");
        let verdict = revalidate(&policy(POLICY), &store, PILOT, "lease-1", NOW).await;
        assert_eq!(verdict.expect("store"), Verdict::Gone);

        let at_expiry = NOW + 60;
        let store = stored(record(Some("dev"))).await;
        let verdict = revalidate(&policy(POLICY), &store, PILOT, "lease-1", at_expiry).await;
        assert_eq!(verdict.expect("store"), Verdict::Gone);
    }

    #[tokio::test]
    async fn revalidate_should_be_locked_before_policy_when_runner_is_locked() {
        let store = stored(record(Some("dev"))).await;
        store.mark_runner_locked(PILOT).await.expect("lock");
        let verdict = revalidate(&policy(NO_PILOT), &store, PILOT, "lease-1", NOW).await;
        assert_eq!(verdict.expect("store"), Verdict::RunnerLocked);
    }

    /// The key is the bare SPIFFE id, so a lock from before profiles existed covers a profiled lease.
    #[tokio::test]
    async fn revalidate_should_be_locked_when_profiled_lease_meets_bare_identity_lock() {
        let store = stored(record(Some("dev"))).await;
        store.mark_runner_locked(PILOT).await.expect("legacy lock");
        let verdict = revalidate(&policy(POLICY), &store, PILOT, "lease-1", NOW).await;
        assert_eq!(verdict.expect("store"), Verdict::RunnerLocked);
    }

    #[tokio::test]
    async fn revalidate_should_ignore_other_runner_lock_and_deny_when_rule_removed() {
        let store = stored(record(Some("dev"))).await;
        store.mark_runner_locked(OTHER).await.expect("lock");
        let verdict = revalidate(&policy(POLICY), &store, PILOT, "lease-1", NOW).await;
        assert!(matches!(verdict, Ok(Verdict::Active(_))));
        let verdict = revalidate(&policy(NO_PILOT), &store, PILOT, "lease-1", NOW).await;
        assert_eq!(verdict.expect("store"), Verdict::PolicyDenied);
    }

    #[tokio::test]
    async fn revalidate_should_be_locked_when_lease_has_no_profile() {
        let store = stored(record(None)).await;
        store.mark_runner_locked(PILOT).await.expect("legacy lock");
        let verdict = revalidate(&policy(POLICY), &store, PILOT, "lease-1", NOW).await;
        assert_eq!(verdict.expect("store"), Verdict::RunnerLocked);
    }

    #[tokio::test]
    async fn check_supersede_should_refuse_in_order_not_found_mismatch_gone() {
        let mut revoked = record(Some("dev"));
        revoked.revoked = true;
        let store = stored(revoked).await;
        let check = |id, profile| check_supersede(&store, id, "lease-1", profile, NOW);
        assert_eq!(
            check(OTHER, Some("dev")).await.expect("store"),
            SupersedeCheck::NotFound
        );
        assert_eq!(
            check(PILOT, Some("ci")).await.expect("store"),
            SupersedeCheck::ProfileMismatch
        );
        assert_eq!(
            check(PILOT, None).await.expect("store"),
            SupersedeCheck::ProfileMismatch
        );
        assert_eq!(
            check(PILOT, Some("dev")).await.expect("store"),
            SupersedeCheck::Gone
        );
    }

    #[tokio::test]
    async fn check_supersede_should_allow_when_empty_profile_matches_legacy_record() {
        let store = stored(record(None)).await;
        let check = check_supersede(&store, PILOT, "lease-1", Some(""), NOW).await;
        assert!(matches!(check, Ok(SupersedeCheck::Allowed(_))));
    }

    /// A rule that now names another source did not grant this lease.
    #[tokio::test]
    async fn revalidate_should_deny_when_rule_source_changed_since_mint() {
        let store = stored(record(Some("dev"))).await;
        let moved = r#"{"rules":[{"spiffe_id":"spiffe://kauki.xyz/runner/pilot",
            "target":"api.github.com","source":"other","max_ttl_secs":60}]}"#;
        let verdict = revalidate(&policy(moved), &store, PILOT, "lease-1", NOW).await;
        assert_eq!(verdict.expect("store"), Verdict::PolicyDenied);
    }

    /// `upstream_handle` is the raw token for some sources (INV-2).
    #[test]
    fn lease_record_debug_should_redact_upstream_handle() {
        let mut rec = record(Some("dev"));
        rec.upstream_handle = Some("ghs_secret_handle".into());
        let rendered = format!("{rec:?} {:?}", Verdict::Active(rec.clone()));
        assert!(!rendered.contains("ghs_secret_handle"), "{rendered}");
    }
}
