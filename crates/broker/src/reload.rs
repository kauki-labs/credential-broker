//! Live reload of the policy file and of the TLS material (server cert, key, client CA).
//!
//! A reloader re-reads its files on SIGHUP and, when `poll` is set, whenever their content
//! differs from the last content it judged. Hashing content, not mtime, sees a Kubernetes
//! ConfigMap or Secret update, which swaps a directory symlink and leaves the path's own mtime
//! alone. New content that fails to read, parse or validate never replaces what is active.
use std::{
    fs, io,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::Duration,
};

use sha2::{Digest, Sha256};
use tokio::{
    signal::unix::{signal, SignalKind},
    time::{interval, MissedTickBehavior},
};
use tokio_rustls::TlsAcceptor;

use crate::{
    policy::{Policy, PolicyError},
    server::{build_acceptor, TlsMaterial},
    source::SourceRegistry,
};

/// Reload outcomes since start, exposed at `/metrics`.
#[derive(Default)]
pub struct Reloads {
    success: AtomicU64,
    failure: AtomicU64,
}

impl Reloads {
    /// `(successful, failed)`.
    pub fn counts(&self) -> (u64, u64) {
        (
            self.success.load(Ordering::Relaxed),
            self.failure.load(Ordering::Relaxed),
        )
    }

    fn record(&self, ok: bool) {
        let counter = if ok { &self.success } else { &self.failure };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

type Digest32 = [u8; 32];

fn digest_parts(parts: &[&str]) -> Digest32 {
    let mut h = Sha256::new();
    for part in parts {
        // Length prefix: moving bytes between parts must change the digest.
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().into()
}

// ----------------------------------------------------------------------------
// Policy
// ----------------------------------------------------------------------------

/// The active policy, shared by the server and the reloader. Cloning shares the same policy.
#[derive(Clone)]
pub struct PolicyHandle {
    current: Arc<RwLock<Arc<Policy>>>,
    reloads: Arc<Reloads>,
}

impl PolicyHandle {
    pub fn new(policy: Policy) -> Self {
        Self {
            current: Arc::new(RwLock::new(Arc::new(policy))),
            reloads: Arc::new(Reloads::default()),
        }
    }

    /// A snapshot. A holder keeps this policy even if a reload swaps in another one.
    pub fn load(&self) -> Arc<Policy> {
        // The lock guards one pointer; a poisoned lock still holds a whole policy.
        Arc::clone(&self.current.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn store(&self, policy: Policy) {
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(policy);
    }

    pub fn reload_counts(&self) -> (u64, u64) {
        self.reloads.counts()
    }
}

/// Reason text for the log. Never includes rule contents: serde messages, source scope errors
/// and duplicate-rule errors can all quote values an operator pasted by mistake.
fn parse_reason(raw: &str, e: &PolicyError) -> String {
    match e {
        PolicyError::Empty => "the policy has no rules".to_string(),
        PolicyError::DuplicateRule { .. } => "two rules share one spiffe_id and target".to_string(),
        PolicyError::Invalid(_) => match serde_json::from_str::<serde::de::IgnoredAny>(raw) {
            Err(j) => format!("not valid JSON at line {} column {}", j.line(), j.column()),
            Ok(_) => "JSON does not match the policy schema".to_string(),
        },
    }
}

fn apply_policy(raw: &str, sources: &SourceRegistry, handle: &PolicyHandle) {
    let policy = match Policy::parse(raw) {
        Ok(p) => p,
        Err(e) => return refuse_policy(handle, &parse_reason(raw, &e)),
    };
    if sources.validate_policy(&policy).is_err() {
        return refuse_policy(
            handle,
            "a rule names an unknown source or a scope its source rejects",
        );
    }
    let rules = policy.rules().len();
    handle.store(policy);
    handle.reloads.record(true);
    tracing::info!(rules, "policy reloaded");
}

fn refuse_policy(handle: &PolicyHandle, reason: &str) {
    handle.reloads.record(false);
    tracing::warn!(reason, "policy reload refused; keeping the active policy");
}

/// Starts the policy reloader. The SIGHUP handler is installed before this returns, so a signal
/// sent right after is not lost. Must be called inside a tokio runtime.
pub fn spawn_reloader(
    path: PathBuf,
    handle: PolicyHandle,
    sources: SourceRegistry,
    poll: Option<Duration>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    // Known only if the file is exactly what `handle` already serves, so the first poll judges
    // anything else. Closes the gap between the startup read and this task starting.
    let initial = fs::read_to_string(&path)
        .ok()
        .filter(|raw| Policy::parse(raw).ok().as_ref() == Some(&*handle.load()))
        .map(|raw| digest_parts(&[&raw]));
    let reloads = Arc::clone(&handle.reloads);
    let read_path = path.clone();
    spawn_watch(
        "policy",
        poll,
        initial,
        reloads,
        move || {
            let raw = fs::read_to_string(&read_path)?;
            Ok((digest_parts(&[&raw]), raw))
        },
        move |raw| apply_policy(&raw, &sources, &handle),
    )
}

// ----------------------------------------------------------------------------
// TLS
// ----------------------------------------------------------------------------

/// The active TLS acceptor. The accept loop takes one snapshot per connection, so open
/// connections finish on the certificate and client CA they were accepted with.
#[derive(Clone)]
pub struct AcceptorHandle {
    current: Arc<RwLock<TlsAcceptor>>,
    served: Digest32,
    reloads: Arc<Reloads>,
}

impl AcceptorHandle {
    /// Builds the acceptor for `tls`, or says why the material is unusable.
    pub fn from_material(tls: &TlsMaterial) -> Result<Self, crate::server::ServeError> {
        Ok(Self {
            current: Arc::new(RwLock::new(build_acceptor(tls)?)),
            served: tls_digest(tls),
            reloads: Arc::new(Reloads::default()),
        })
    }

    pub fn load(&self) -> TlsAcceptor {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn reload_counts(&self) -> (u64, u64) {
        self.reloads.counts()
    }
}

fn tls_digest(tls: &TlsMaterial) -> Digest32 {
    digest_parts(&[
        &tls.server_cert_pem,
        &tls.server_key_pem,
        &tls.client_ca_pem,
    ])
}

/// The three files the listener is built from.
#[derive(Clone, Debug)]
pub struct TlsPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub client_ca: PathBuf,
}

impl TlsPaths {
    pub fn read(&self) -> io::Result<TlsMaterial> {
        Ok(TlsMaterial {
            server_cert_pem: fs::read_to_string(&self.cert)?,
            server_key_pem: fs::read_to_string(&self.key)?,
            client_ca_pem: fs::read_to_string(&self.client_ca)?,
        })
    }
}

/// Starts the TLS reloader. An unusable cert, key or CA (including an empty CA, which would
/// trust no runner, and a key that does not match its cert) keeps the active acceptor, so the
/// listener never falls back to a weaker configuration. Same SIGHUP and polling rules as
/// `spawn_reloader`.
pub fn spawn_tls_reloader(
    paths: TlsPaths,
    handle: AcceptorHandle,
    poll: Option<Duration>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    let reloads = Arc::clone(&handle.reloads);
    let initial = Some(handle.served);
    spawn_watch(
        "tls",
        poll,
        initial,
        reloads,
        move || {
            let tls = paths.read()?;
            Ok((tls_digest(&tls), tls))
        },
        move |tls: TlsMaterial| match build_acceptor(&tls) {
            Ok(acceptor) => {
                *handle.current.write().unwrap_or_else(|e| e.into_inner()) = acceptor;
                handle.reloads.record(true);
                tracing::info!("tls material reloaded");
            }
            Err(e) => {
                handle.reloads.record(false);
                // rustls errors name the defect, never key bytes.
                tracing::warn!(reason = %e, "tls reload refused; keeping the active certificate and client CA");
            }
        },
    )
}

// ----------------------------------------------------------------------------
// Shared watch loop
// ----------------------------------------------------------------------------

/// Runs `read` on SIGHUP and on each poll tick; calls `apply` when the content digest changed
/// (always on SIGHUP). `apply` records its own outcome; a failed `read` is recorded here.
fn spawn_watch<T: Send + 'static>(
    what: &'static str,
    poll: Option<Duration>,
    mut last: Option<Digest32>,
    reloads: Arc<Reloads>,
    read: impl Fn() -> io::Result<(Digest32, T)> + Send + 'static,
    apply: impl Fn(T) + Send + 'static,
) -> io::Result<tokio::task::JoinHandle<()>> {
    let mut hup = signal(SignalKind::hangup())?;
    Ok(tokio::spawn(async move {
        let mut ticker = poll.map(|every| {
            let mut t = interval(every);
            t.set_missed_tick_behavior(MissedTickBehavior::Delay);
            t
        });
        let mut read_failing = false;
        loop {
            let forced = tokio::select! {
                got = hup.recv() => {
                    if got.is_none() {
                        return;
                    }
                    true
                }
                _ = async {
                    match ticker.as_mut() {
                        Some(t) => { t.tick().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => false,
            };
            match read() {
                Err(e) => {
                    // Count a missing or unreadable file once per outage, not once per tick.
                    if forced || !read_failing {
                        reloads.record(false);
                        tracing::warn!(error = %e, what, "reload could not read its files; keeping the active configuration");
                    }
                    read_failing = true;
                }
                Ok((seen, value)) => {
                    read_failing = false;
                    if !forced && last == Some(seen) {
                        continue;
                    }
                    last = Some(seen);
                    apply(value);
                }
            }
        }
    }))
}
