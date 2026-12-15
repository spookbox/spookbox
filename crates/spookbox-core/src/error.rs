//! Core error types for Spookbox.

use spookbox_protocol::ProtocolError;
use thiserror::Error;

/// Domain errors returned by `spookbox-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Wire protocol or DTO validation failure.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    /// Invalid configuration or runtime option.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Requested declarative template was not found.
    #[error("template not found: {0}")]
    TemplateNotFound(String),

    /// Failed to parse or validate a declarative template file.
    #[error("failed to load template '{path}': {reason}")]
    TemplateParse {
        /// Template file path or source label.
        path: String,
        /// Safe parse/validation error detail.
        reason: String,
    },

    /// Required secret mapping could not be resolved from the active `SecretStore`.
    #[error("required secret '{0}' is not available in the secret store")]
    SecretMissing(String),

    /// Referenced session ID does not exist.
    #[error("session not found: {0}")]
    SessionNotFound(String),

    /// Session ID or name already exists.
    #[error("session already exists: {0}")]
    SessionAlreadyExists(String),

    /// Caller lacks permission for the requested session or operation (IDOR / read-only).
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Caller failed authentication (missing, expired, or replayed token/cookie).
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Host workspace files changed since baseline; safe apply failed closed.
    #[error("workspace conflict on host paths: {}", conflicts.join(", "))]
    WorkspaceConflict {
        /// Relative POSIX paths with conflicting host modifications.
        conflicts: Vec<String>,
    },

    /// Workspace archive or apply operation violated a security boundary
    /// (path traversal, symlink escape, denied secret glob, or decompression limit).
    #[error("workspace security policy violation: {0}")]
    WorkspaceSecurity(String),

    /// Underlying sandbox runtime or PTY error (never includes secret values).
    #[error("sandbox backend error: {0}")]
    Backend(String),

    /// Filesystem or OS I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
