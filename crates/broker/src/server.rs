//! The mTLS HTTP lease server: `POST /v1/leases` (with optional `supersedes`),
//! `GET /v1/leases/{id}` (revalidate, no upstream call) and `DELETE /v1/leases/{id}`.

// Declared here rather than in `lib.rs` to keep Block 2 inside its write-set.
#[path = "revalidate.rs"]
mod revalidate;

use std::{
    convert::Infallible,
    future::Future,
    io,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use serde::Deserialize;
use serde_json::json;
use tokio::{net::TcpListener, sync::watch, task::JoinSet};
use tokio_rustls::TlsAcceptor;
use x509_parser::extensions::GeneralName;

use self::revalidate::{check_supersede, now_secs, revalidate, SupersedeCheck, Verdict};
use crate::{
    audit::{current_timestamp, AuditEvent, AuditSink},
    policy::Policy,
    reload::{AcceptorHandle, PolicyHandle},
    source::{LeaseRecord, LeaseStore, SourceRegistry, SupersedeClaim},
};

pub const DEFAULT_SPIFFE_PREFIX: &str = "spiffe://kauki.xyz/runner/";

/// PEM inputs for the listener. The client CA is the only trust root for runners.
#[derive(Clone)]
pub struct TlsMaterial {
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_ca_pem: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("tls material is not usable: {0}")]
    Tls(String),
    #[error("listener failed: {0}")]
    Io(#[from] io::Error),
}

pub(crate) fn build_acceptor(tls: &TlsMaterial) -> Result<TlsAcceptor, ServeError> {
    let bad = |e: &dyn std::fmt::Display| ServeError::Tls(e.to_string());
    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(tls.client_ca_pem.as_bytes()) {
        roots.add(ca.map_err(|e| bad(&e))?).map_err(|e| bad(&e))?;
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|e| bad(&e))?;
    let chain = CertificateDer::pem_slice_iter(tls.server_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| bad(&e))?;
    let key = PrivateKeyDer::from_pem_slice(tls.server_key_pem.as_bytes()).map_err(|e| bad(&e))?;
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| bad(&e))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|e| bad(&e))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpiffeAuthResult {
    Identified(String),
    NoSpiffeSan,
    MultipleSpiffeSans,
    InvalidCert,
}

/// Extracts a SPIFFE identity exclusively from X.509 SubjectAlternativeName URI entries matching prefix.
/// Requires exact count == 1 matching SPIFFE URI. CN is completely ignored.
///
/// A matching URI with a NUL byte is `InvalidCert`: no valid SPIFFE id contains one, and a
/// malformed id must not reach store keys, lockout hashes or audit lines.
pub fn extract_spiffe_identity(cert: &CertificateDer<'_>, prefix: &str) -> SpiffeAuthResult {
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(cert.as_ref()) else {
        return SpiffeAuthResult::InvalidCert;
    };
    let mut matching = Vec::new();
    for ext in parsed.extensions() {
        if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
            ext.parsed_extension()
        {
            for name in &san.general_names {
                if let GeneralName::URI(uri) = name {
                    if uri.starts_with(prefix) {
                        matching.push((*uri).to_string());
                    }
                }
            }
        }
    }
    match matching.len() {
        1 if matching[0].contains('\0') => SpiffeAuthResult::InvalidCert,
        1 => SpiffeAuthResult::Identified(matching.remove(0)),
        0 => SpiffeAuthResult::NoSpiffeSan,
        _ => SpiffeAuthResult::MultipleSpiffeSans,
    }
}

/// Metrics counters exposed at `/metrics`.
#[derive(Default)]
pub struct Metrics {
    pub minted_total: AtomicU64,
    pub revoked_total: AtomicU64,
    pub denials_total: AtomicU64,
    /// Runner lockouts after a failed upstream release; an alert source.
    pub lockouts_total: AtomicU64,
}

pub struct State {
    pub policy: PolicyHandle,
    pub tls: AcceptorHandle,
    pub sources: SourceRegistry,
    pub store: Arc<dyn LeaseStore>,
    pub audit: Arc<dyn AuditSink>,
    pub spiffe_prefix: String,
    pub metrics: Metrics,
    /// Mints between the policy check and the lease write. Shutdown waits for these: a cut
    /// between the upstream mint and the store write would orphan a credential.
    pub critical: AtomicUsize,
}

/// Decrements `State::critical` when a lease request task ends, however it ends.
struct CriticalGuard(Arc<State>);

impl Drop for CriticalGuard {
    fn drop(&mut self) {
        self.0.critical.fetch_sub(1, Ordering::SeqCst);
    }
}

fn reply(status: StatusCode, body: serde_json::Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("static response is valid")
}

fn generate_lease_id() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    format!("lease-{}", hex)
}

#[derive(Deserialize)]
struct CreateLeaseBody {
    target: String,
    ttl_secs: Option<u64>,
    #[serde(alias = "scope")]
    scope_narrow: Option<serde_json::Value>,
    run_id: Option<String>,
    profile: Option<String>,
    /// A lease of the same identity and profile to release once the new lease exists.
    supersedes: Option<String>,
}

const MAX_FIELD_LEN: usize = 64;

/// A lease id as `generate_lease_id` makes it: `lease-` and 32 lowercase hex. Anything else is
/// unknown, and never reaches the store's `leases/<id>` path.
fn valid_lease_id(v: &str) -> bool {
    v.strip_prefix("lease-").is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// `run_id`: 1 to 64 chars of `A-Za-z0-9_-`.
fn valid_run_id(v: &str) -> bool {
    (1..=MAX_FIELD_LEN).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Prefixes of well-known credentials; a profile name must never be one (INV-2: it reaches the audit).
const CREDENTIAL_PREFIXES: [&str; 8] = [
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk_",
    "sk-",
];

/// `profile`: the sandy profile-name grammar (`identity-profiles.md`): 1 to 64 chars of
/// `A-Za-z0-9-_.`, a letter or digit first, and not shaped like a credential.
fn valid_profile(v: &str) -> bool {
    let grammar = (1..=MAX_FIELD_LEN).contains(&v.len())
        && v.as_bytes()[0].is_ascii_alphanumeric()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    let credential_like = CREDENTIAL_PREFIXES
        .iter()
        .any(|p| v.to_ascii_lowercase().starts_with(p))
        || (v.len() >= 32 && v.bytes().all(|b| b.is_ascii_hexdigit()));
    grammar && !credential_like
}

/// Trace id of a W3C `traceparent` (`00-<32 hex>-<16 hex>-<2 hex>`, lowercase, no all-zero id).
fn traceparent_trace_id(v: &str) -> Option<String> {
    let parts: Vec<&str> = v.split('-').collect();
    let [version, trace, parent, flags] = parts[..] else {
        return None;
    };
    let lower_hex = |s: &str, n: usize| {
        s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let nonzero = |s: &str| s.bytes().any(|b| b != b'0');
    (lower_hex(version, 2)
        && version != "ff"
        && lower_hex(trace, 32)
        && nonzero(trace)
        && lower_hex(parent, 16)
        && nonzero(parent)
        && lower_hex(flags, 2)
        && v.len() == 55)
        .then(|| trace.to_string())
}

/// The trace id of the one `traceparent` header, `Ok(None)` when absent, `Err` when repeated or malformed.
fn read_traceparent(req: &Request<Incoming>) -> Result<Option<String>, ()> {
    let mut values = req.headers().get_all("traceparent").iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first
        .to_str()
        .ok()
        .and_then(traceparent_trace_id)
        .map(Some)
        .ok_or(())
}

async fn handle_post_lease(
    state: &State,
    spiffe_id: &str,
    trace_id: Option<String>,
    traceparent_trace_id: Option<String>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    // The `traceparent` trace id joins sandy's span, so it wins over the legacy `x-trace-id`.
    let trace_id = traceparent_trace_id.or(trace_id);
    let Ok(body_bytes) = req.into_body().collect().await.map(|b| b.to_bytes()) else {
        return reply(StatusCode::BAD_REQUEST, json!({"error": "bad-request"}));
    };
    let Ok(parsed_body) = serde_json::from_slice::<CreateLeaseBody>(&body_bytes) else {
        return reply(StatusCode::BAD_REQUEST, json!({"error": "bad-request"}));
    };
    let run_id = parsed_body.run_id.clone();
    // An empty profile is the legacy "no profile".
    let profile = parsed_body.profile.clone().filter(|p| !p.is_empty());
    if run_id.as_deref().is_some_and(|v| !valid_run_id(v))
        || profile.as_deref().is_some_and(|v| !valid_profile(v))
    {
        return reply(StatusCode::BAD_REQUEST, json!({"error": "bad-request"}));
    }

    // 0. `supersedes`: refuse before any mint, so a refusal changes nothing upstream.
    let mut superseded = match parsed_body.supersedes.as_deref() {
        None => None,
        Some(old_id) => {
            let check = if valid_lease_id(old_id) {
                check_supersede(
                    state.store.as_ref(),
                    spiffe_id,
                    old_id,
                    profile.as_deref(),
                    now_secs(),
                )
                .await
            } else {
                Ok(SupersedeCheck::NotFound)
            };
            let refusal = match check {
                // The old lease stays live until the new one is stored and audited.
                Ok(SupersedeCheck::Allowed(old)) => Ok(old),
                Ok(SupersedeCheck::NotFound) => Err((StatusCode::NOT_FOUND, "not-found")),
                Ok(SupersedeCheck::ProfileMismatch) => {
                    Err((StatusCode::BAD_REQUEST, "supersedes-profile-mismatch"))
                }
                Ok(SupersedeCheck::Gone) => Err((StatusCode::GONE, "superseded-lease-gone")),
                Err(e) => {
                    tracing::error!(%e, "lease store read failed on supersedes");
                    return reply(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({"error": "store-failed"}),
                    );
                }
            };
            match refusal {
                Ok(old) => Some(old),
                Err((status, code)) => {
                    return deny_supersede(
                        state,
                        spiffe_id,
                        trace_id,
                        parsed_body.target,
                        run_id,
                        profile,
                        status,
                        code,
                    );
                }
            }
        }
    };

    // 1. Check if runner is locked out. Per runner, not per profile: the profile is
    // caller-asserted, so a per-profile lock could be dodged by sending another name.
    // Fail closed on store read errors so an OpenBao outage never bypasses a lockout.
    let is_locked = match state.store.is_runner_locked(spiffe_id).await {
        Ok(locked) => locked,
        Err(e) => {
            tracing::error!(spiffe_id, %e, "lease store read failed on mint lockout check");
            return reply(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "store-failed"}),
            );
        }
    };
    if is_locked {
        state.metrics.denials_total.fetch_add(1, Ordering::Relaxed);
        let _ = state.audit.record(&AuditEvent {
            ts: current_timestamp(),
            trace_id,
            spiffe_id: spiffe_id.to_string(),
            target: parsed_body.target,
            lease_id: None,
            action: "mint".to_string(),
            outcome: "denied".to_string(),
            reason: Some("runner-locked".to_string()),
            run_id: run_id.clone(),
            profile: profile.clone(),
        });
        return reply(StatusCode::FORBIDDEN, json!({"error": "runner-locked"}));
    }

    // 2. Policy decision
    // One snapshot per request: a reload mid-request does not change the policy it runs on.
    let policy = state.policy.load();
    let rule = match policy.decide(spiffe_id, &parsed_body.target) {
        Ok(rule) => rule,
        Err(denied) => {
            state.metrics.denials_total.fetch_add(1, Ordering::Relaxed);
            let _ = state.audit.record(&AuditEvent {
                ts: current_timestamp(),
                trace_id,
                spiffe_id: spiffe_id.to_string(),
                target: parsed_body.target,
                lease_id: None,
                action: "mint".to_string(),
                outcome: "denied".to_string(),
                reason: Some(denied.code().to_string()),
                run_id: run_id.clone(),
                profile: profile.clone(),
            });
            return reply(StatusCode::FORBIDDEN, json!({"error": denied.code()}));
        }
    };

    // 3. Resolve source
    let Some(source) = state.sources.get(&rule.source) else {
        return reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "source-not-found"}),
        );
    };

    // 4. Validate scope narrowing
    let effective_scope =
        match source.validate_narrowing(&rule.scope, parsed_body.scope_narrow.as_ref()) {
            Ok(scope) => scope,
            Err(denied) => {
                state.metrics.denials_total.fetch_add(1, Ordering::Relaxed);
                let _ = state.audit.record(&AuditEvent {
                    ts: current_timestamp(),
                    trace_id,
                    spiffe_id: spiffe_id.to_string(),
                    target: parsed_body.target,
                    lease_id: None,
                    action: "mint".to_string(),
                    outcome: "denied".to_string(),
                    reason: Some(denied.code().to_string()),
                    run_id: run_id.clone(),
                    profile: profile.clone(),
                });
                return reply(StatusCode::FORBIDDEN, json!({"error": denied.code()}));
            }
        };

    // 5. Clamp TTL
    let effective_ttl = rule.clamp_ttl(parsed_body.ttl_secs);

    // 5b. Claim the old lease atomically, still before any mint: the store settles which of
    // several concurrent (possibly cross-replica) supersedes goes on to mint and release.
    if let Some(checked) = superseded.take() {
        let refusal = match state.store.claim_supersede(&checked.lease_id).await {
            Ok(SupersedeClaim::Claimed(old)) => {
                superseded = Some(old);
                None
            }
            Ok(SupersedeClaim::Contended) => Some((StatusCode::CONFLICT, "supersede-in-progress")),
            Ok(SupersedeClaim::Gone) => Some((StatusCode::GONE, "superseded-lease-gone")),
            Err(e) => {
                tracing::error!(%e, "lease store claim failed on supersedes");
                return reply(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error": "store-failed"}),
                );
            }
        };
        if let Some((status, code)) = refusal {
            return deny_supersede(
                state,
                spiffe_id,
                trace_id,
                parsed_body.target,
                run_id,
                profile,
                status,
                code,
            );
        }
    }

    let lease_id = generate_lease_id();
    let mut mint_scope = effective_scope.clone();
    if let Some(obj) = mint_scope.as_object_mut() {
        obj.insert("_spiffe_id".to_string(), json!(spiffe_id));
        obj.insert("_lease_id".to_string(), json!(lease_id));
        if let Some(r) = &run_id {
            obj.insert("_run_id".to_string(), json!(r));
        }
    }

    // 6. Mint lease
    let minted = match source.mint(&mint_scope, effective_ttl).await {
        Ok(minted) => minted,
        Err(err) => {
            abort_claim(state, superseded.as_ref()).await;
            tracing::warn!(spiffe_id, target = %parsed_body.target, %err, "mint failed");
            state.metrics.denials_total.fetch_add(1, Ordering::Relaxed);
            let _ = state.audit.record(&AuditEvent {
                ts: current_timestamp(),
                trace_id,
                spiffe_id: spiffe_id.to_string(),
                target: parsed_body.target,
                lease_id: None,
                action: "mint".to_string(),
                outcome: "failed".to_string(),
                reason: Some("mint-failed".to_string()),
                run_id: run_id.clone(),
                profile: profile.clone(),
            });
            return reply(StatusCode::BAD_GATEWAY, json!({"error": "mint-failed"}));
        }
    };

    // 7. Store lease record
    let record = LeaseRecord {
        lease_id: lease_id.clone(),
        spiffe_id: spiffe_id.to_string(),
        target: parsed_body.target.clone(),
        source: rule.source.clone(),
        upstream_handle: minted.upstream_handle.clone(),
        expires_at: minted.expires_at,
        revocable: minted.revocable,
        revoked: false,
        profile: profile.clone(),
        run_id: run_id.clone(),
        superseding: false,
        superseding_since: None,
    };

    if let Err(e) = state.store.put(record).await {
        tracing::error!(%e, "lease store put failed");
        abort_claim(state, superseded.as_ref()).await;
        if let Some(ref handle) = minted.upstream_handle {
            let _ = source.revoke(handle).await;
        }
        return reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "store-failed"}),
        );
    }

    // 8. Write audit record (Fail Closed!)
    let audit_event = AuditEvent {
        ts: current_timestamp(),
        trace_id,
        spiffe_id: spiffe_id.to_string(),
        target: parsed_body.target,
        lease_id: Some(lease_id.clone()),
        action: "mint".to_string(),
        outcome: "ok".to_string(),
        reason: None,
        run_id: run_id.clone(),
        profile: profile.clone(),
    };

    if let Err(e) = state.audit.record(&audit_event) {
        tracing::error!(%e, "audit sink record failed - failing closed and revoking mint");
        // Fail closed: revoke orphan upstream token and mark revoked in store
        if let Some(ref handle) = minted.upstream_handle {
            let _ = source.revoke(handle).await;
        }
        let _ = state.store.mark_revoked(&lease_id).await;
        abort_claim(state, superseded.as_ref()).await;
        state.metrics.denials_total.fetch_add(1, Ordering::Relaxed);
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "audit-failed"}),
        );
    }

    state.metrics.minted_total.fetch_add(1, Ordering::Relaxed);

    // 9. Release the superseded lease. A failure locks the runner (via `release`) but the
    // new lease is still returned: it is stored, audited and revocable.
    if let Some(old) = superseded {
        release(
            state,
            spiffe_id,
            audit_event.trace_id.clone(),
            old,
            Some("superseded"),
        )
        .await;
    }

    let token_val = match minted.token {
        Some(t) => serde_json::Value::String((*t).clone()),
        None => serde_json::Value::Null,
    };

    let mut resp = json!({
        "lease_id": lease_id,
        "token": token_val,
        "expires_at": minted.expires_at,
        "revocable": minted.revocable,
    });

    if let Some(route) = rule.route() {
        if let Some(obj) = resp.as_object_mut() {
            obj.insert("route".to_string(), serde_json::to_value(&route).unwrap());
        }
    }

    reply(StatusCode::CREATED, resp)
}

/// Counts, audits and answers a refused supersede.
#[allow(clippy::too_many_arguments)]
fn deny_supersede(
    state: &State,
    spiffe_id: &str,
    trace_id: Option<String>,
    target: String,
    run_id: Option<String>,
    profile: Option<String>,
    status: StatusCode,
    code: &str,
) -> Response<Full<Bytes>> {
    state.metrics.denials_total.fetch_add(1, Ordering::Relaxed);
    let _ = state.audit.record(&AuditEvent {
        ts: current_timestamp(),
        trace_id,
        spiffe_id: spiffe_id.to_string(),
        target,
        lease_id: None,
        action: "mint".to_string(),
        outcome: "denied".to_string(),
        reason: Some(code.to_string()),
        run_id,
        profile,
    });
    reply(status, json!({"error": code}))
}

/// Drops the supersede claim after a failure before the release, so the caller can retry.
/// A failed abort leaves the old lease claimed; it still expires and `DELETE` still works.
async fn abort_claim(state: &State, claimed: Option<&LeaseRecord>) {
    if let Some(old) = claimed {
        let claim = old.superseding_since.unwrap_or(0);
        if let Err(e) = state.store.abort_supersede(&old.lease_id, claim).await {
            tracing::error!(lease_id = %old.lease_id, %e, "supersede claim abort failed");
        }
    }
}

async fn handle_delete_lease(
    state: &State,
    spiffe_id: &str,
    trace_id: Option<String>,
    lease_id: &str,
) -> Response<Full<Bytes>> {
    let lease = match state.store.get(lease_id).await {
        Ok(Some(lease)) => lease,
        _ => return reply(StatusCode::NOT_FOUND, json!({"error": "not-found"})),
    };

    // Tenant isolation: foreign runner gets 404 (do not leak lease existence)
    if lease.spiffe_id != spiffe_id {
        return reply(StatusCode::NOT_FOUND, json!({"error": "not-found"}));
    }

    // Idempotent 204 if already revoked
    if lease.revoked {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .expect("valid response");
    }

    if release(state, spiffe_id, trace_id, lease, None).await {
        Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .expect("valid response")
    } else {
        reply(StatusCode::BAD_GATEWAY, json!({"error": "revoke-failed"}))
    }
}

/// Revokes `lease` upstream and marks it revoked; `false` when the upstream refused.
///
/// A refusal locks the runner for every profile and increments `lockouts_total`. Audit lines
/// carry the lease's recorded `run_id` and `profile`; neither is part of the lockout key.
async fn release(
    state: &State,
    spiffe_id: &str,
    trace_id: Option<String>,
    lease: LeaseRecord,
    reason: Option<&str>,
) -> bool {
    let source = state.sources.get(&lease.source);
    let revoke_res = if lease.revocable {
        if let (Some(source), Some(handle)) = (source, &lease.upstream_handle) {
            source.revoke(handle).await
        } else {
            Ok(())
        }
    } else {
        Ok(())
    };

    let lease_id = lease.lease_id.as_str();
    let (released, outcome, reason) = match revoke_res {
        Ok(()) => {
            let _ = state.store.mark_revoked(lease_id).await;
            state.metrics.revoked_total.fetch_add(1, Ordering::Relaxed);
            (true, "ok", reason)
        }
        Err(err) => {
            tracing::warn!(spiffe_id, lease_id, %err, "upstream revoke failed - locking runner");
            // The counter is the alert, so it fires either way; the audit says whether the lock held.
            state.metrics.lockouts_total.fetch_add(1, Ordering::Relaxed);
            // Lock the lease's owner, not the caller-supplied id (hardening: they match today).
            match state.store.mark_runner_locked(&lease.spiffe_id).await {
                Ok(()) => (false, "lockout", Some("revoke-failed")),
                Err(e) => {
                    tracing::error!(spiffe_id, lease_id, %e, "lockout store write failed");
                    (false, "lockout-failed", Some("revoke-failed"))
                }
            }
        }
    };
    let _ = state.audit.record(&AuditEvent {
        ts: current_timestamp(),
        trace_id,
        spiffe_id: spiffe_id.to_string(),
        target: lease.target.clone(),
        lease_id: Some(lease.lease_id.clone()),
        action: "revoke".to_string(),
        outcome: outcome.to_string(),
        reason: reason.map(str::to_owned),
        run_id: lease.run_id.clone(),
        profile: lease.profile.clone(),
    });
    released
}

/// `GET /v1/leases/{id}`: re-runs ownership, revoked/expired, lockout and policy checks.
/// Makes no upstream call (INV-6) and never returns the credential.
async fn handle_get_lease(state: &State, spiffe_id: &str, lease_id: &str) -> Response<Full<Bytes>> {
    if !valid_lease_id(lease_id) {
        return reply(StatusCode::NOT_FOUND, json!({"error": "not-found"}));
    }
    let verdict = revalidate(
        &state.policy.load(),
        state.store.as_ref(),
        spiffe_id,
        lease_id,
        now_secs(),
    )
    .await;
    match verdict {
        Ok(Verdict::Active(record)) => reply(
            StatusCode::OK,
            json!({
                "lease_id": record.lease_id,
                "expires_at": record.expires_at,
                "state": "active",
            }),
        ),
        Ok(Verdict::NotFound) => reply(StatusCode::NOT_FOUND, json!({"error": "not-found"})),
        Ok(Verdict::Gone) => reply(StatusCode::GONE, json!({"reason": "gone"})),
        Ok(Verdict::RunnerLocked) => {
            reply(StatusCode::FORBIDDEN, json!({"reason": "runner-locked"}))
        }
        Ok(Verdict::PolicyDenied) => {
            reply(StatusCode::FORBIDDEN, json!({"reason": "policy-denied"}))
        }
        // Fail closed: a broker error is never a `200` (INV-4).
        Err(e) => {
            tracing::error!(%e, "lease store read failed on revalidate");
            reply(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "store-failed"}),
            )
        }
    }
}

fn handle_metrics(state: &State) -> Response<Full<Bytes>> {
    let minted = state.metrics.minted_total.load(Ordering::Relaxed);
    let revoked = state.metrics.revoked_total.load(Ordering::Relaxed);
    let denials = state.metrics.denials_total.load(Ordering::Relaxed);
    let lockouts = state.metrics.lockouts_total.load(Ordering::Relaxed);
    let (reloads_ok, reloads_failed) = state.policy.reload_counts();
    let (tls_ok, tls_failed) = state.tls.reload_counts();

    let mut body = format!(
        "# HELP credbroker_leases_minted_total Total leases minted\n\
         # TYPE credbroker_leases_minted_total counter\n\
         credbroker_leases_minted_total {}\n\
         # HELP credbroker_leases_revoked_total Total leases revoked\n\
         # TYPE credbroker_leases_revoked_total counter\n\
         credbroker_leases_revoked_total {}\n\
         # HELP credbroker_denials_total Total requests denied\n\
         # TYPE credbroker_denials_total counter\n\
         credbroker_denials_total {}\n\
         # HELP credbroker_lockouts_total Runners locked after a failed upstream release\n\
         # TYPE credbroker_lockouts_total counter\n\
         credbroker_lockouts_total {}\n\
         # HELP credbroker_policy_reloads_total Policy reloads judged, by result; unchanged bad content counts once\n\
         # TYPE credbroker_policy_reloads_total counter\n\
         credbroker_policy_reloads_total{{result=\"success\"}} {}\n\
         credbroker_policy_reloads_total{{result=\"failure\"}} {}\n\
         # HELP credbroker_tls_reloads_total TLS cert, key and client CA reloads judged, by result\n\
         # TYPE credbroker_tls_reloads_total counter\n\
         credbroker_tls_reloads_total{{result=\"success\"}} {}\n\
         credbroker_tls_reloads_total{{result=\"failure\"}} {}\n",
        minted, revoked, denials, lockouts, reloads_ok, reloads_failed, tls_ok, tls_failed
    );

    for source in state.sources.iter() {
        source.append_metrics(&mut body);
    }

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/plain; version=0.0.4")
        .body(Full::new(Bytes::from(body)))
        .expect("valid response")
}

async fn handle(
    state: Arc<State>,
    auth: SpiffeAuthResult,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    if req.method() == Method::GET && req.uri().path() == "/metrics" {
        return handle_metrics(&state);
    }

    // Require valid, unambiguous SPIFFE identity for all lease API operations
    let spiffe_id = match auth {
        SpiffeAuthResult::Identified(id) => id,
        _ => return reply(StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"})),
    };

    let trace_id = req
        .headers()
        .get("x-trace-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let path = req.uri().path();
    if req.method() == Method::POST && path == "/v1/leases" {
        let Ok(traceparent) = read_traceparent(&req) else {
            return reply(StatusCode::BAD_REQUEST, json!({"error": "bad-request"}));
        };
        // Detached from the connection: dropping a connection (drain deadline, client hang-up)
        // must not cancel a mint between the upstream call and the lease write.
        state.critical.fetch_add(1, Ordering::SeqCst);
        let task_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let _done = CriticalGuard(Arc::clone(&task_state));
            handle_post_lease(&task_state, &spiffe_id, trace_id, traceparent, req).await
        });
        match task.await {
            Ok(response) => response,
            Err(e) => {
                tracing::error!(%e, "lease request task failed");
                reply(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": "internal"}),
                )
            }
        }
    } else if req.method() == Method::GET && path.starts_with("/v1/leases/") {
        handle_get_lease(&state, &spiffe_id, &path["/v1/leases/".len()..]).await
    } else if req.method() == Method::DELETE && path.starts_with("/v1/leases/") {
        let lease_id = &path["/v1/leases/".len()..];
        if lease_id.is_empty() {
            return reply(StatusCode::BAD_REQUEST, json!({"error": "bad-request"}));
        }
        handle_delete_lease(&state, &spiffe_id, trace_id, lease_id).await
    } else {
        reply(StatusCode::NOT_FOUND, json!({"error": "not-found"}))
    }
}

/// Serve until the listener fails. Every connection must present a client certificate
/// that chains to the client CA and carries a valid single SPIFFE URI SAN.
pub async fn serve(
    listener: TcpListener,
    tls: &TlsMaterial,
    policy: Policy,
    sources: SourceRegistry,
    store: Arc<dyn LeaseStore>,
    audit: Arc<dyn AuditSink>,
) -> Result<(), ServeError> {
    serve_with_prefix(
        listener,
        tls,
        policy,
        sources,
        store,
        audit,
        DEFAULT_SPIFFE_PREFIX,
    )
    .await
}

/// Serve with a configurable SPIFFE trust domain prefix.
pub async fn serve_with_prefix(
    listener: TcpListener,
    tls: &TlsMaterial,
    policy: Policy,
    sources: SourceRegistry,
    store: Arc<dyn LeaseStore>,
    audit: Arc<dyn AuditSink>,
    spiffe_prefix: &str,
) -> Result<(), ServeError> {
    serve_with_handle(
        listener,
        tls,
        PolicyHandle::new(policy),
        sources,
        store,
        audit,
        spiffe_prefix,
    )
    .await
}

/// Time limits of the listener. `Default` is the production setting.
#[derive(Clone, Copy, Debug)]
pub struct ServeLimits {
    /// After shutdown starts: how long open connections get to finish their request.
    pub drain: Duration,
    /// After the drain: how long a mint already past the policy check gets to reach the store.
    pub critical_wait: Duration,
    /// Close a keep-alive connection that sends no request header for this long.
    pub idle_timeout: Duration,
    /// Close any connection this old once its current request ends, so a client cannot stay
    /// authenticated under a rotated-out client CA indefinitely.
    pub max_conn_age: Duration,
    /// Give up on a TLS handshake after this long.
    pub handshake_timeout: Duration,
}

impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            drain: Duration::from_secs(15),
            critical_wait: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(60),
            max_conn_age: Duration::from_secs(600),
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

/// Serve against a policy that a reloader may swap while running (see `reload::spawn_reloader`).
/// The TLS material is fixed; use `serve_until` for reloadable TLS and graceful shutdown.
pub async fn serve_with_handle(
    listener: TcpListener,
    tls: &TlsMaterial,
    policy: PolicyHandle,
    sources: SourceRegistry,
    store: Arc<dyn LeaseStore>,
    audit: Arc<dyn AuditSink>,
    spiffe_prefix: &str,
) -> Result<(), ServeError> {
    serve_until(
        listener,
        AcceptorHandle::from_material(tls)?,
        policy,
        sources,
        store,
        audit,
        spiffe_prefix,
        std::future::pending(),
        ServeLimits {
            drain: Duration::ZERO,
            critical_wait: Duration::ZERO,
            ..ServeLimits::default()
        },
    )
    .await
}

/// Serve until `shutdown` resolves or the listener fails. After `shutdown`, stop accepting,
/// ask every open connection to finish its current request and close, and wait up to
/// `limits.drain` for them, then up to `limits.critical_wait` for mints past the policy check;
/// connections still open after that are dropped.
#[allow(clippy::too_many_arguments)]
pub async fn serve_until(
    listener: TcpListener,
    acceptor: AcceptorHandle,
    policy: PolicyHandle,
    sources: SourceRegistry,
    store: Arc<dyn LeaseStore>,
    audit: Arc<dyn AuditSink>,
    spiffe_prefix: &str,
    shutdown: impl Future<Output = ()>,
    limits: ServeLimits,
) -> Result<(), ServeError> {
    let state = Arc::new(State {
        policy,
        tls: acceptor.clone(),
        sources,
        store,
        audit,
        spiffe_prefix: spiffe_prefix.to_string(),
        metrics: Metrics::default(),
        critical: AtomicUsize::new(0),
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut conns = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        let (tcp, _) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(conn) => conn,
                Err(e) => {
                    // EMFILE and friends are transient; returning would drop every open request.
                    tracing::warn!(%e, "accept failed; retrying");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
            // Reap finished connections so the set does not grow without bound.
            _ = conns.join_next(), if !conns.is_empty() => continue,
        };
        // One snapshot per connection: a cert or CA reload never changes an open handshake.
        let acceptor = acceptor.load();
        let state = Arc::clone(&state);
        let mut stop = stop_rx.clone();
        conns.spawn(async move {
            let Ok(Ok(stream)) =
                tokio::time::timeout(limits.handshake_timeout, acceptor.accept(tcp)).await
            else {
                return;
            };
            let auth = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|cert| extract_spiffe_identity(cert, &state.spiffe_prefix))
                .unwrap_or(SpiffeAuthResult::NoSpiffeSan);

            let service = service_fn(move |req| {
                let state = Arc::clone(&state);
                let auth = auth.clone();
                async move { Ok::<_, Infallible>(handle(state, auth, req).await) }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.idle_timeout)
                .serve_connection(TokioIo::new(stream), service);
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = stop.changed() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
                _ = tokio::time::sleep(limits.max_conn_age) => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }

    // Stop listening now: a client that still connects gets a refusal and can retry elsewhere,
    // instead of waiting in the backlog until this process exits.
    drop(listener);
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(limits.drain, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    let critical_deadline = tokio::time::Instant::now() + limits.critical_wait;
    while state.critical.load(Ordering::SeqCst) > 0
        && tokio::time::Instant::now() < critical_deadline
    {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(())
}

#[cfg(test)]
mod spiffe_san {
    use rcgen::{CertificateParams, KeyPair, SanType};

    use super::*;

    fn cert_with_uri(uri: &str) -> CertificateDer<'static> {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .subject_alt_names
            .push(SanType::URI(uri.to_string().try_into().expect("ia5 uri")));
        let key = KeyPair::generate().expect("key");
        params.self_signed(&key).expect("self sign").der().clone()
    }

    #[test]
    fn extract_spiffe_identity_should_identify_when_uri_is_plain() {
        let cert = cert_with_uri("spiffe://kauki.xyz/runner/a");
        assert_eq!(
            extract_spiffe_identity(&cert, DEFAULT_SPIFFE_PREFIX),
            SpiffeAuthResult::Identified("spiffe://kauki.xyz/runner/a".into())
        );
    }

    /// No valid SPIFFE id contains a NUL; refuse it before it reaches store keys or audit lines.
    #[test]
    fn extract_spiffe_identity_should_refuse_when_uri_contains_nul() {
        let cert = cert_with_uri("spiffe://kauki.xyz/runner/a\0dev");
        assert_eq!(
            extract_spiffe_identity(&cert, DEFAULT_SPIFFE_PREFIX),
            SpiffeAuthResult::InvalidCert
        );
    }
}
