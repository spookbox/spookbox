//! Core domain engine for Spookbox: sandbox backends (`microsandbox 0.8.4+` +
//! `FakeBackend`), pure-data TOML/YAML templates, native proxy-scoped secrets
//! and egress policies, multi-client PTY session hub, reconnect replay,
//! sealed `tar.zst` workspaces, auth/secret-store traits, and metadata-only
//! ISO 8601 UTC audit logging.

pub mod audit;
pub mod auth;
pub mod backend;
pub mod error;
pub mod hub;
pub mod network;
pub mod replay;
pub mod secrets;
pub mod templates;
pub mod workspace;

pub use audit::{
    AuditEventKind, AuditLogger, AuditRecord, AuditSink, MemoryAuditSink, WriterAuditSink,
};
pub use auth::{
    AuthProvider, IssuedSessionToken, Principal, SingleTenantAuthProvider, constant_time_str_eq,
    generate_hex_secret,
};
pub use backend::{
    CommandResult, CreateSandboxSpec, FakeBackend, GIT_CREDENTIAL_ENV_VAR,
    GIT_CREDENTIAL_PLACEHOLDER, MicrosandboxBackend, PtyControl, RecordedCommand, SandboxBackend,
    SandboxPtyEvent, SpawnedPty, extract_git_https_host, init_git_clone_workspace,
    prepare_git_clone_secret_mapping,
};
pub use error::CoreError;
pub use hub::{
    ClientAttachment, ClientControl, DEFAULT_CLIENT_CHANNEL_CAPACITY,
    DEFAULT_CLIENT_MAX_PENDING_BYTES, SessionHub, SessionHubConfig,
};
pub use network::{
    EgressConfig, build_network_policy, configure_sandbox_network, map_violation_action,
};
pub use replay::{DEFAULT_REPLAY_CAPACITY_BYTES, ReplaySnapshot, RingBufferReplay, TerminalReplay};
pub use secrets::{
    EnvAndEphemeralSecretStore, OverlaySecretStore, ResolvedSecret, SecretStore, SecretValue,
    resolve_secret_mappings,
};
pub use templates::{
    MAX_TEMPLATE_FILE_BYTES, ResolvedLaunchSpec, TemplateCatalog, parse_template_toml,
    parse_template_yaml,
};
pub use workspace::{
    DEFAULT_MAX_ARCHIVE_FILES, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_TOTAL_BYTES, ManifestEntry,
    PackedWorkspace, SecretPathFilter, UnpackedFile, WorkspaceLimits, WorkspaceManifest,
    apply_workspace_changes, diff_workspace, pack_in_memory_archive, pack_sealed_workspace,
    sanitized_git_baseline_args, unpack_sealed_archive, validate_workspace_rel_path,
};

use spookbox_protocol::{DEFAULT_FLOW_WINDOW_BYTES, PROTOCOL_VERSION};

/// Returns the protocol version supported by this core build.
#[must_use]
pub const fn supported_protocol_version() -> u8 {
    PROTOCOL_VERSION
}

/// Returns the default per-client FlowAck credit window in bytes.
#[must_use]
pub const fn default_client_credit_window() -> u32 {
    DEFAULT_FLOW_WINDOW_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_exposes_protocol_defaults() {
        assert_eq!(supported_protocol_version(), 1);
        assert_eq!(default_client_credit_window(), 256 * 1024);
    }
}
