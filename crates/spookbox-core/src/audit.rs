//! Metadata-only ISO 8601 UTC structured JSON audit logger (`[LOG R3–R5, annexe A]`).
//!
//! Strictly enforces that zero PTY bytes, zero authentication tokens, and zero
//! raw secret values ever enter emitted audit records.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Classification of security-relevant Spookbox events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    /// Caller authenticated via `#token=`, session cookie, bearer, or trusted proxy.
    AuthSuccess,
    /// Caller failed authentication or CSRF validation.
    AuthFailure,
    /// Sandbox session created.
    SessionCreated,
    /// Client attached to a session PTY stream.
    SessionAttached,
    /// Client detached from a session PTY stream.
    SessionDetached,
    /// Slow client evicted from PTY fan-out.
    ClientEvicted,
    /// Sandbox session stopped.
    SessionStopped,
    /// Sandbox session removed.
    SessionRemoved,
    /// Guest attempted to send a secret placeholder to an unauthorized host.
    SecretViolation,
    /// Sealed workspace archive uploaded into a sandbox.
    WorkspaceUploaded,
    /// Sealed workspace diff computed.
    WorkspaceDiffed,
    /// Sealed workspace changes applied to host.
    WorkspaceApplied,
    /// Sealed workspace apply failed closed due to host conflicts or security block.
    WorkspaceConflict,
}

/// Structured ISO 8601 UTC audit log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// ISO 8601 / RFC 3339 UTC timestamp (for example `2026-12-15T17:45:00.123456Z`).
    pub timestamp: String,
    /// Event kind.
    pub event: AuditEventKind,
    /// Principal ID or `"anonymous"`.
    pub actor_id: String,
    /// Optional session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Outcome label (`"ok"`, `"denied"`, `"conflict"`, `"error"`).
    pub outcome: String,
    /// Sanitized low-cardinality metadata fields (never secrets, tokens, or PTY bytes).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Destination sink for emitted [`AuditRecord`] JSON lines.
pub trait AuditSink: Send + Sync {
    /// Records one sanitized audit event.
    fn write_record(&self, record: &AuditRecord);
}

/// In-memory audit sink for deterministic unit and integration tests.
#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    records: Mutex<Vec<AuditRecord>>,
    lines: Mutex<Vec<String>>,
}

impl MemoryAuditSink {
    /// Creates an empty in-memory sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of all recorded [`AuditRecord`] entries.
    #[must_use]
    pub fn records(&self) -> Vec<AuditRecord> {
        self.records.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Returns all serialized JSON lines emitted to the sink.
    #[must_use]
    pub fn json_lines(&self) -> Vec<String> {
        self.lines.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl AuditSink for MemoryAuditSink {
    fn write_record(&self, record: &AuditRecord) {
        if let Ok(mut guard) = self.records.lock() {
            guard.push(record.clone());
        }
        if let Ok(line) = serde_json::to_string(record)
            && let Ok(mut guard) = self.lines.lock()
        {
            guard.push(line);
        }
    }
}

/// JSON Lines audit sink writing to any `Write + Send + Sync` stream (for example stderr).
pub struct WriterAuditSink<W: Write + Send> {
    writer: Mutex<W>,
}

impl<W: Write + Send> WriterAuditSink<W> {
    /// Wraps a writer for synchronized JSONL audit output.
    #[must_use]
    pub fn new(writer: W) -> Self {
        Self {
            writer: Mutex::new(writer),
        }
    }
}

impl<W: Write + Send> AuditSink for WriterAuditSink<W> {
    fn write_record(&self, record: &AuditRecord) {
        if let Ok(line) = serde_json::to_string(record)
            && let Ok(mut guard) = self.writer.lock()
        {
            let _ = writeln!(guard, "{line}");
            let _ = guard.flush();
        }
    }
}

/// Metadata keys that are unconditionally redacted if any caller attempts to log them.
const FORBIDDEN_METADATA_KEY_FRAGMENTS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "pty",
    "stdin",
    "stdout",
    "stderr",
    "payload",
    "csrf",
];

/// Structured audit logger enforcing metadata-only sanitization.
#[derive(Clone)]
pub struct AuditLogger {
    sink: Arc<dyn AuditSink>,
}

impl std::fmt::Debug for AuditLogger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLogger").finish()
    }
}

impl AuditLogger {
    /// Creates an [`AuditLogger`] backed by `sink`.
    #[must_use]
    pub fn new(sink: Arc<dyn AuditSink>) -> Self {
        Self { sink }
    }

    /// Creates a no-op logger backed by an in-memory sink (convenient for tests).
    #[must_use]
    pub fn in_memory() -> (Self, Arc<MemoryAuditSink>) {
        let sink = Arc::new(MemoryAuditSink::new());
        (Self::new(sink.clone()), sink)
    }

    /// Emits a sanitized ISO 8601 UTC audit event.
    pub fn log(
        &self,
        event: AuditEventKind,
        actor_id: impl Into<String>,
        session_id: Option<&str>,
        outcome: impl Into<String>,
        metadata: BTreeMap<String, String>,
    ) {
        let sanitized = sanitize_metadata(metadata);
        let record = AuditRecord {
            timestamp: Timestamp::now().to_string(),
            event,
            actor_id: sanitize_scalar(&actor_id.into(), 128),
            session_id: session_id.map(|s| sanitize_scalar(s, 128)),
            outcome: sanitize_scalar(&outcome.into(), 64),
            metadata: sanitized,
        };
        self.sink.write_record(&record);
    }
}

fn is_forbidden_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    FORBIDDEN_METADATA_KEY_FRAGMENTS
        .iter()
        .any(|frag| lower.contains(frag))
}

fn sanitize_metadata(raw: BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let clean_key = sanitize_scalar(&k, 64);
        if is_forbidden_key(&clean_key) {
            out.insert(clean_key, "[REDACTED]".to_owned());
        } else {
            out.insert(clean_key, sanitize_scalar(&v, 256));
        }
    }
    out
}

fn sanitize_scalar(input: &str, max_chars: usize) -> String {
    let mut clean = String::with_capacity(input.len().min(max_chars));
    for ch in input.chars().take(max_chars) {
        if ch.is_control() {
            clean.push(' ');
        } else {
            clean.push(ch);
        }
    }
    clean
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_iso8601_utc_and_redacts_secrets_tokens_and_pty_fields() {
        let (logger, sink) = AuditLogger::in_memory();
        let mut meta = BTreeMap::new();
        meta.insert("host".to_owned(), "api.openai.com".to_owned());
        meta.insert(
            "secret_value".to_owned(),
            "sk-live-never-log-me-9999".to_owned(),
        );
        meta.insert(
            "bearer_token".to_owned(),
            "tok_super_secret_abcdef".to_owned(),
        );
        meta.insert(
            "pty_stdout".to_owned(),
            "raw terminal bytes \x1b[31msecret\x1b[0m".to_owned(),
        );

        logger.log(
            AuditEventKind::SecretViolation,
            "alice",
            Some("sess-01"),
            "denied",
            meta,
        );

        let lines = sink.json_lines();
        assert_eq!(lines.len(), 1);
        let line = match lines.first() {
            Some(l) => l,
            None => panic!("expected one JSON line"),
        };

        assert!(!line.contains("sk-live-never-log-me-9999"));
        assert!(!line.contains("tok_super_secret_abcdef"));
        assert!(!line.contains("raw terminal bytes"));
        assert!(line.contains("api.openai.com"));
        assert!(line.contains("[REDACTED]"));

        let parsed: AuditRecord = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(err) => panic!("invalid audit JSON: {err}"),
        };
        assert!(parsed.timestamp.ends_with('Z'));
        assert_eq!(parsed.event, AuditEventKind::SecretViolation);
    }
}
