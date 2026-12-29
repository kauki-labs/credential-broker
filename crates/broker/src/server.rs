//! The mTLS HTTP lease server: `POST /v1/leases` and `DELETE /v1/leases/{id}`.
use std::{
    convert::Infallible,
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use x509_parser::extensions::GeneralName;

use crate::{
    audit::{current_timestamp, AuditEvent, AuditSink},
    policy::Policy,
    source::{LeaseRecord, LeaseStore, SourceRegistry},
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

fn acceptor(tls: &TlsMaterial) -> Result<TlsAcceptor, ServeError> {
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
}

pub struct State {
    pub policy: Policy,
    pub sources: SourceRegistry,
    pub store: Arc<dyn LeaseStore>,
    pub audit: Arc<dyn AuditSink>,
    pub spiffe_prefix: String,
    pub metrics: Metrics,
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
}

const MAX_FIELD_LEN: usize = 64;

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

    // 1. Check if runner is locked out
    if state
        .store
        .is_runner_locked(spiffe_id)
        .await
        .unwrap_or(false)
    {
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
    let rule = match state.policy.decide(spiffe_id, &parsed_body.target) {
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

    // 6. Mint lease
    let minted = match source.mint(&effective_scope, effective_ttl).await {
        Ok(minted) => minted,
        Err(err) => {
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

    let lease_id = generate_lease_id();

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
    };

    if let Err(e) = state.store.put(record).await {
        tracing::error!(%e, "lease store put failed");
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
        state.metrics.denials_total.fetch_add(1, Ordering::Relaxed);
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "audit-failed"}),
        );
    }

    state.metrics.minted_total.fetch_add(1, Ordering::Relaxed);
    reply(
        StatusCode::CREATED,
        json!({
            "lease_id": lease_id,
            "token": minted.token,
            "expires_at": minted.expires_at,
            "revocable": minted.revocable,
        }),
    )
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

    match revoke_res {
        Ok(()) => {
            let _ = state.store.mark_revoked(lease_id).await;
            state.metrics.revoked_total.fetch_add(1, Ordering::Relaxed);
            let _ = state.audit.record(&AuditEvent {
                ts: current_timestamp(),
                trace_id,
                spiffe_id: spiffe_id.to_string(),
                target: lease.target,
                lease_id: Some(lease_id.to_string()),
                action: "revoke".to_string(),
                outcome: "ok".to_string(),
                reason: None,
                run_id: None,
                profile: None,
            });
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
                .expect("valid response")
        }
        Err(err) => {
            tracing::warn!(spiffe_id, lease_id, %err, "upstream revoke failed - locking runner");
            let _ = state.store.mark_runner_locked(spiffe_id).await;
            let _ = state.audit.record(&AuditEvent {
                ts: current_timestamp(),
                trace_id,
                spiffe_id: spiffe_id.to_string(),
                target: lease.target,
                lease_id: Some(lease_id.to_string()),
                action: "revoke".to_string(),
                outcome: "lockout".to_string(),
                reason: Some("revoke-failed".to_string()),
                run_id: None,
                profile: None,
            });
            reply(StatusCode::BAD_GATEWAY, json!({"error": "revoke-failed"}))
        }
    }
}

fn handle_metrics(state: &State) -> Response<Full<Bytes>> {
    let minted = state.metrics.minted_total.load(Ordering::Relaxed);
    let revoked = state.metrics.revoked_total.load(Ordering::Relaxed);
    let denials = state.metrics.denials_total.load(Ordering::Relaxed);

    let body = format!(
        "# HELP credbroker_leases_minted_total Total leases minted\n\
         # TYPE credbroker_leases_minted_total counter\n\
         credbroker_leases_minted_total {}\n\
         # HELP credbroker_leases_revoked_total Total leases revoked\n\
         # TYPE credbroker_leases_revoked_total counter\n\
         credbroker_leases_revoked_total {}\n\
         # HELP credbroker_denials_total Total requests denied\n\
         # TYPE credbroker_denials_total counter\n\
         credbroker_denials_total {}\n",
        minted, revoked, denials
    );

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
        handle_post_lease(&state, &spiffe_id, trace_id, traceparent, req).await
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
    let acceptor = acceptor(tls)?;
    let state = Arc::new(State {
        policy,
        sources,
        store,
        audit,
        spiffe_prefix: spiffe_prefix.to_string(),
        metrics: Metrics::default(),
    });

    loop {
        let (tcp, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let Ok(stream) = acceptor.accept(tcp).await else {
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
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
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

    /// `spiffe://…/a\0dev` with no profile would hash to the lockout key of `…/a` with profile `dev`.
    #[test]
    fn extract_spiffe_identity_should_refuse_when_uri_contains_nul() {
        let cert = cert_with_uri("spiffe://kauki.xyz/runner/a\0dev");
        assert_eq!(
            extract_spiffe_identity(&cert, DEFAULT_SPIFFE_PREFIX),
            SpiffeAuthResult::InvalidCert
        );
    }
}
