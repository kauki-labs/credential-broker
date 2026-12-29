//! Fail-closed, secret-free audit logging.
//!
//! Every mint, revoke, or denied attempt emits a structured JSONL event.
//! Tokens are never stored or logged here.
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::SystemTime,
};

use serde::{Deserialize, Serialize};

/// A secret-free record of a lease action or denial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub spiffe_id: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    pub action: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("audit sink i/o failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("audit serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("audit sink failed: {0}")]
    Sink(String),
}

/// A sink that records audit events.
pub trait AuditSink: Send + Sync {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError>;
}

/// An audit sink writing JSON lines to a local file.
pub struct FileAuditSink {
    path: PathBuf,
    file: Mutex<File>,
}

impl FileAuditSink {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path_buf = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path_buf)?;
        Ok(Self {
            path: path_buf,
            file: Mutex::new(file),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AuditSink for FileAuditSink {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        let mut f = self
            .file
            .lock()
            .map_err(|_| AuditError::Sink("audit lock poisoned".to_string()))?;
        f.write_all(&line)?;
        f.flush()?;
        Ok(())
    }
}

/// An in-memory audit sink for testing and verification.
#[derive(Default, Clone)]
pub struct MemoryAuditSink {
    events: Arc<Mutex<Vec<AuditEvent>>>,
    fail: Arc<AtomicBool>,
}

impl MemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_fail(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    pub fn events(&self) -> Vec<AuditEvent> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(AuditError::Sink("injected audit sink failure".to_string()));
        }
        let mut g = self
            .events
            .lock()
            .map_err(|_| AuditError::Sink("lock poisoned".to_string()))?;
        g.push(event.clone());
        Ok(())
    }
}

/// Formats the current time as a simple ISO8601 UTC string (seconds precision).
pub fn current_timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Format unix seconds into ISO8601 UTC
    let s = now % 60;
    let m = (now / 60) % 60;
    let h = (now / 3600) % 24;
    let days = (now / 86400) as i64;

    // Civil day calculation from days since unix epoch (1970-01-01)
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mon = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mon <= 2 { y + 1 } else { y };

    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", yr, mon, d, h, m, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_audit_sink_should_record_jsonl_events() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let sink = FileAuditSink::open(&path).expect("open");

        let event = AuditEvent {
            ts: current_timestamp(),
            trace_id: Some("tr-123".into()),
            spiffe_id: "spiffe://kauki.xyz/runner/test".into(),
            target: "api.github.com".into(),
            lease_id: Some("lease-abc".into()),
            action: "mint".into(),
            outcome: "ok".into(),
            reason: None,
            run_id: None,
            profile: None,
        };

        sink.record(&event).expect("record");

        let content = std::fs::read_to_string(&path).expect("read");
        assert!(content.contains("\"action\":\"mint\""));
        assert!(content.contains("\"lease_id\":\"lease-abc\""));
        assert!(!content.contains("token"));
    }

    #[test]
    fn memory_audit_sink_fails_when_commanded() {
        let sink = MemoryAuditSink::new();
        sink.set_fail(true);
        let event = AuditEvent {
            ts: current_timestamp(),
            trace_id: None,
            spiffe_id: "spiffe://kauki.xyz/runner/test".into(),
            target: "api.github.com".into(),
            lease_id: None,
            action: "mint".into(),
            outcome: "denied".into(),
            reason: Some("no-rule".into()),
            run_id: None,
            profile: None,
        };
        assert!(sink.record(&event).is_err());
    }
}
