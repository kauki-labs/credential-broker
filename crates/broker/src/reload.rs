//! Live policy reload. `PolicyHandle` holds the active policy; `spawn_reloader` swaps it when
//! the operator sends SIGHUP or when the policy file's content changes. A file that fails to
//! read, parse or validate never replaces the active policy.
use std::{
    fs, io,
    path::{Path, PathBuf},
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

use crate::{
    policy::{Policy, PolicyError},
    source::SourceRegistry,
};

#[derive(Default)]
struct Counters {
    success: AtomicU64,
    failure: AtomicU64,
}

/// The active policy, shared by the server and the reloader. Cloning shares the same policy.
#[derive(Clone)]
pub struct PolicyHandle {
    current: Arc<RwLock<Arc<Policy>>>,
    counters: Arc<Counters>,
}

impl PolicyHandle {
    pub fn new(policy: Policy) -> Self {
        Self {
            current: Arc::new(RwLock::new(Arc::new(policy))),
            counters: Arc::new(Counters::default()),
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

    /// `(successful, failed)` reload counts since start.
    pub fn reload_counts(&self) -> (u64, u64) {
        (
            self.counters.success.load(Ordering::Relaxed),
            self.counters.failure.load(Ordering::Relaxed),
        )
    }

    fn record(&self, ok: bool) {
        let counter = if ok {
            &self.counters.success
        } else {
            &self.counters.failure
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

type Digest32 = [u8; 32];

fn digest(raw: &str) -> Digest32 {
    Sha256::digest(raw.as_bytes()).into()
}

/// Parse and validate `raw`, then swap it in. Logs the outcome; never logs rule contents.
fn apply(raw: &str, sources: &SourceRegistry, handle: &PolicyHandle) {
    let result = Policy::parse(raw).and_then(|policy| {
        sources.validate_policy(&policy)?;
        Ok(policy)
    });
    match result {
        Ok(policy) => {
            let rules = policy.rules().len();
            handle.store(policy);
            handle.record(true);
            tracing::info!(rules, "policy reloaded");
        }
        Err(e) => {
            handle.record(false);
            tracing::warn!(
                reason = %describe(raw, &e),
                "policy reload refused; keeping the active policy"
            );
        }
    }
}

/// Reason text for the log. A serde message can quote the offending value, so JSON and schema
/// errors are reduced to a position or a category.
fn describe(raw: &str, e: &PolicyError) -> String {
    match e {
        PolicyError::Invalid(msg)
            if msg.starts_with("unknown credential source") || msg.starts_with("rule for") =>
        {
            msg.clone()
        }
        PolicyError::Invalid(_) => match serde_json::from_str::<serde::de::IgnoredAny>(raw) {
            Err(j) => format!("not valid JSON at line {} column {}", j.line(), j.column()),
            Ok(_) => "JSON does not match the policy schema".to_string(),
        },
        other => other.to_string(),
    }
}

/// Starts the reload task. It reloads on SIGHUP, and, when `poll` is set, whenever the file's
/// content differs from the last content it judged. Hashing the content (not the mtime) sees a
/// Kubernetes ConfigMap update, which swaps a symlink and leaves the path's own mtime alone.
///
/// The SIGHUP handler is installed before this returns, so a signal sent right after is not lost.
/// Must be called inside a tokio runtime.
pub fn spawn_reloader(
    path: PathBuf,
    handle: PolicyHandle,
    sources: SourceRegistry,
    poll: Option<Duration>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    let mut hup = signal(SignalKind::hangup())?;
    let mut last = initial_digest(&path, &handle);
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
            match fs::read_to_string(&path) {
                Err(e) => {
                    // Count a missing or unreadable file once per outage, not once per tick.
                    if forced || !read_failing {
                        handle.record(false);
                        tracing::warn!(
                            error = %e,
                            path = %path.display(),
                            "policy reload could not read the file; keeping the active policy"
                        );
                    }
                    read_failing = true;
                }
                Ok(raw) => {
                    read_failing = false;
                    let seen = digest(&raw);
                    if !forced && last == Some(seen) {
                        continue;
                    }
                    last = Some(seen);
                    apply(&raw, &sources, &handle);
                }
            }
        }
    }))
}

/// Digest of the file if it is exactly what `handle` already serves, else `None` so the first
/// poll judges it. Closes the gap between the startup read and the reloader starting.
fn initial_digest(path: &Path, handle: &PolicyHandle) -> Option<Digest32> {
    let raw = fs::read_to_string(path).ok()?;
    let parsed = Policy::parse(&raw).ok()?;
    (parsed == *handle.load()).then(|| digest(&raw))
}
