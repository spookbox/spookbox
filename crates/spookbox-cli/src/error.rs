//! Error types and exit code mapping for the `spookbox` CLI.

use spookbox_core::CoreError;
use spookbox_protocol::ProtocolError;
use thiserror::Error;

/// Errors returned by `spookbox` CLI subcommands.
#[derive(Debug, Error)]
pub enum CliError {
    /// Invalid CLI arguments, URL, or local configuration.
    #[error("{0}")]
    Usage(String),

    /// HTTP or WebSocket gateway API request returned an error status.
    #[error("gateway returned HTTP {status} ({code}): {message}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// Structured gateway error code.
        code: String,
        /// Sanitized gateway error message.
        message: String,
    },

    /// Transport-level HTTP or WebSocket failure.
    #[error("gateway transport error: {0}")]
    Transport(String),

    /// Host workspace files changed since baseline; safe `apply` failed closed.
    #[error(
        "workspace apply aborted due to host conflicts on {} path(s): {}\nRe-run with --patch to export a diff or --force to overwrite.",
        conflicts.len(),
        conflicts.join(", ")
    )]
    WorkspaceConflict {
        /// Conflicting relative POSIX paths on the host.
        conflicts: Vec<String>,
    },

    /// Requested runtime or server feature was disabled at compile time.
    #[error("feature not enabled in this build: {0}")]
    FeatureDisabled(String),

    /// Underlying `spookbox-core` error.
    #[error("{0}")]
    Core(#[from] CoreError),

    /// Underlying wire protocol error.
    #[error("{0}")]
    Protocol(#[from] ProtocolError),

    /// Underlying gateway error (when compiled with the `server` feature).
    #[cfg(feature = "server")]
    #[error("{0}")]
    Gateway(#[from] spookbox_gateway::GatewayError),

    /// Local filesystem or terminal I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl CliError {
    /// Maps CLI errors to conventional process exit codes (`2` for conflicts, `1` otherwise).
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::WorkspaceConflict { .. } => 2,
            _ => 1,
        }
    }
}
