//! Typed REST JSON DTOs and pure-data declarative template specifications.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;

/// Response payload for `GET /api/v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Service status string (for example `"ok"`).
    pub status: String,
    /// Server crate version.
    pub version: String,
    /// Wire protocol version.
    pub protocol_version: u8,
    /// Active sandbox backend (`"local"`, `"cloud"`, or `"fake"`).
    pub backend: String,
}

/// Outbound network mode requested for a sandbox session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetMode {
    /// Default-deny egress except explicitly allowlisted hosts (plus sandbox DNS).
    #[default]
    Allowlist,
    /// Public internet egress while still denying RFC1918, loopback, link-local,
    /// metadata (`169.254.169.254`), multicast, and host gateway addresses.
    Public,
    /// Complete network isolation (no egress or ingress).
    None,
}

/// Action enforced by `microsandbox` when a guest attempts to send a secret
/// placeholder to a disallowed host or non-TLS endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretViolationPolicy {
    /// Block the request and log a violation without terminating the sandbox.
    /// Default to mitigate upstream `microsandbox` `#2311` DNS TTL expiry false positives.
    #[default]
    BlockAndLog,
    /// Block the request silently.
    Block,
    /// Block the request and terminate the sandbox.
    BlockAndTerminate,
}

/// Pure-data declarative secret substitution rule inside a template or request.
///
/// Notice this struct NEVER carries raw secret values—only the logical name,
/// guest environment variable, allowed destination hosts, and substitution scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMappingSpec {
    /// Logical secret name resolved host-side from the active `SecretStore`.
    pub name: String,
    /// Environment variable exposed inside the guest holding the opaque placeholder.
    pub env_var: String,
    /// Destination hosts permitted to receive the real secret via TLS proxy substitution.
    /// Exact hosts (`api.openai.com`) or single-level wildcards (`*.anthropic.com`).
    /// Unrestricted `*` is rejected by validation.
    pub allowed_hosts: Vec<String>,
    /// Optional HTTP header field allowlist (ASCII case-insensitive, e.g. `["authorization"]`).
    /// Strongly recommended so an untrusted guest cannot bounce placeholders through echoed headers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_fields: Vec<String>,
    /// Whether this secret must be present before starting the sandbox.
    #[serde(default)]
    pub required: bool,
    /// Violation action override for this secret (defaults to `block_and_log`).
    #[serde(default)]
    pub violation_action: SecretViolationPolicy,
}

impl SecretMappingSpec {
    /// Validates host-scoping and identifier invariants for this secret rule.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_identifier("secret.name", &self.name)?;
        validate_env_name("secret.env_var", &self.env_var)?;
        if self.allowed_hosts.is_empty() {
            return Err(ProtocolError::Validation(format!(
                "secret '{}' must declare at least one allowed host",
                self.name
            )));
        }
        for host in &self.allowed_hosts {
            validate_host_pattern(host)?;
        }
        for field in &self.header_fields {
            validate_header_name(field)?;
        }
        Ok(())
    }
}

/// Pure-data declarative sandbox template (loaded from TOML or YAML).
///
/// Zero agent-specific behavior lives in Rust; any tool or coding agent is
/// described purely through OCI image, command, allowed hosts, and secret mappings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateSpec {
    /// Unique template slug (lowercase alphanumeric, `-`, `_`).
    pub id: String,
    /// Human-readable display title.
    pub name: String,
    /// Short description displayed in CLI and web UI.
    #[serde(default)]
    pub description: String,
    /// OCI image reference (for example `docker.io/library/debian:bookworm-slim`).
    pub image: String,
    /// Command and arguments executed inside the guest PTY.
    pub command: Vec<String>,
    /// Working directory inside the guest microVM (defaults to `/workspace`).
    #[serde(default = "default_workdir")]
    pub workdir: String,
    /// Default egress policy mode (`allowlist` by default).
    #[serde(default)]
    pub net_mode: NetMode,
    /// Egress hosts allowed in `allowlist` mode.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Non-sensitive environment variables injected into the guest.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Declarative host-side proxy secret mappings (never raw values).
    #[serde(default)]
    pub secrets: Vec<SecretMappingSpec>,
    /// Optional vCPU count override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u8>,
    /// Optional memory limit in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
}

fn default_workdir() -> String {
    "/workspace".to_owned()
}

impl TemplateSpec {
    /// Validates template fields against strict safety constraints.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_identifier("template.id", &self.id)?;
        if self.name.trim().is_empty() {
            return Err(ProtocolError::Validation(
                "template.name must not be empty".to_owned(),
            ));
        }
        if self.image.trim().is_empty()
            || self
                .image
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(ProtocolError::Validation(format!(
                "template '{}' has invalid OCI image reference",
                self.id
            )));
        }
        if self.command.is_empty() || self.command.first().is_some_and(|c| c.trim().is_empty()) {
            return Err(ProtocolError::Validation(format!(
                "template '{}' must declare a non-empty command",
                self.id
            )));
        }
        if !self.workdir.starts_with('/') || self.workdir.contains('\0') {
            return Err(ProtocolError::Validation(format!(
                "template '{}' workdir must be an absolute Unix path",
                self.id
            )));
        }
        for host in &self.allowed_hosts {
            validate_host_pattern(host)?;
        }
        for key in self.env.keys() {
            validate_env_name("template.env", key)?;
            if key.starts_with("MSB_") {
                return Err(ProtocolError::Validation(format!(
                    "template '{}' env key '{key}' uses reserved MSB_ prefix",
                    self.id
                )));
            }
        }
        for secret in &self.secrets {
            secret.validate()?;
        }
        if let Some(cpus) = self.cpus
            && cpus == 0
        {
            return Err(ProtocolError::Validation(
                "template.cpus must be >= 1 when specified".to_owned(),
            ));
        }
        if let Some(mem) = self.memory_mib
            && mem < 128
        {
            return Err(ProtocolError::Validation(
                "template.memory_mib must be >= 128 MiB when specified".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Workspace initialization mode when creating a sandbox session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkspaceSource {
    /// Start with an empty `/workspace` directory.
    #[default]
    Scratch,
    /// Clone a Git repository inside the guest using proxy-injected credentials.
    GitClone {
        /// HTTPS repository URL (only `https://` allowed; embedded userinfo rejected).
        url: String,
        /// Optional branch, tag, or commit ref to check out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_ref: Option<String>,
        /// Optional logical secret name holding the Git credential injected via TLS proxy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_secret: Option<String>,
    },
    /// Sealed filtered `tar.zst` archive uploaded by the CLI (`spookbox up [dir]`).
    SealedArchive {
        /// SHA-256 hex digest of the baseline manifest recorded at upload time.
        baseline_digest: String,
    },
}

impl WorkspaceSource {
    /// Validates workspace source safety constraints (e.g. rejects non-HTTPS or credential-bearing URLs).
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Scratch => Ok(()),
            Self::GitClone {
                url,
                git_ref,
                credential_secret,
            } => {
                validate_git_https_url(url)?;
                if let Some(r) = git_ref {
                    validate_git_ref(r)?;
                }
                if let Some(secret_name) = credential_secret {
                    validate_identifier("workspace.credential_secret", secret_name)?;
                }
                Ok(())
            }
            Self::SealedArchive { baseline_digest } => {
                if baseline_digest.len() != 64
                    || !baseline_digest.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(ProtocolError::Validation(
                        "sealed archive baseline_digest must be a 64-char SHA-256 hex digest"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Request payload for `POST /api/v1/sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    /// Optional declarative template ID to base this session on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    /// Optional human-friendly session name (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional OCI image override (required if `template_id` is omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Optional command override (required if `template_id` is omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// Optional network mode override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_mode: Option<NetMode>,
    /// Additional allowlisted egress hosts merged with the template's allowlist.
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// Workspace initialization source (scratch, Git clone, or sealed archive).
    #[serde(default)]
    pub workspace: WorkspaceSource,
    /// Optional non-sensitive env overrides.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Initial terminal width in columns (defaults to 80).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    /// Initial terminal height in rows (defaults to 24).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
}

impl CreateSessionRequest {
    /// Validates structural constraints on a create-session request.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.template_id.is_none() && self.image.is_none() {
            return Err(ProtocolError::Validation(
                "either template_id or image must be specified".to_owned(),
            ));
        }
        if let Some(tid) = &self.template_id {
            validate_identifier("template_id", tid)?;
        }
        if let Some(name) = &self.name {
            validate_identifier("name", name)?;
        }
        if let Some(image) = &self.image
            && (image.trim().is_empty()
                || image.chars().any(|c| c.is_control() || c.is_whitespace()))
        {
            return Err(ProtocolError::Validation(
                "image must be a valid non-empty OCI reference".to_owned(),
            ));
        }
        if let Some(cmd) = &self.command
            && (cmd.is_empty() || cmd.first().is_some_and(|c| c.trim().is_empty()))
        {
            return Err(ProtocolError::Validation(
                "command override must be non-empty".to_owned(),
            ));
        }
        for host in &self.allow_hosts {
            validate_host_pattern(host)?;
        }
        for key in self.env.keys() {
            validate_env_name("env", key)?;
            if key.starts_with("MSB_") {
                return Err(ProtocolError::Validation(format!(
                    "env key '{key}' uses reserved MSB_ prefix"
                )));
            }
        }
        self.workspace.validate()?;
        if let Some(cols) = self.cols
            && cols == 0
        {
            return Err(ProtocolError::InvalidDimensions {
                cols,
                rows: self.rows.unwrap_or(24),
            });
        }
        if let Some(rows) = self.rows
            && rows == 0
        {
            return Err(ProtocolError::InvalidDimensions {
                cols: self.cols.unwrap_or(80),
                rows,
            });
        }
        Ok(())
    }
}

/// Lifecycle state of a sandbox session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    /// Sandbox is being provisioned or workspace is initializing.
    Starting,
    /// Sandbox and PTY process are running and accepting client attachments.
    Running,
    /// Sandbox or main PTY process has exited or been stopped.
    Stopped,
    /// Sandbox failed to start or encountered a fatal backend error.
    Failed,
}

/// Public summary of a sandbox session returned by REST endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Unique session identifier.
    pub id: String,
    /// Session display name.
    pub name: String,
    /// Owner principal identifier (used for IDOR enforcement).
    pub owner_id: String,
    /// Template ID used, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    /// Resolved OCI image reference.
    pub image: String,
    /// Effective egress policy mode.
    pub net_mode: NetMode,
    /// Current lifecycle state.
    pub status: SessionStatus,
    /// ISO 8601 UTC creation timestamp.
    pub created_at: String,
    /// Current active read-write client count.
    pub active_writers: u32,
    /// Current active read-only observer count.
    pub observers: u32,
    /// Exit code if the main PTY process has exited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

/// Classification of a single file change inside a sealed workspace diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceFileChangeKind {
    /// File created inside the sandbox.
    Added,
    /// File modified inside the sandbox compared to baseline.
    Modified,
    /// File removed inside the sandbox compared to baseline.
    Deleted,
}

/// Single entry inside a [`WorkspaceDiffResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDiffEntry {
    /// Relative POSIX path within `/workspace`.
    pub path: String,
    /// Change kind (`added`, `modified`, `deleted`).
    pub kind: WorkspaceFileChangeKind,
    /// Baseline SHA-256 hex digest (`None` for `added`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_sha256: Option<String>,
    /// Current guest SHA-256 hex digest (`None` for `deleted`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_sha256: Option<String>,
    /// Baseline sanitized Unix permission bits (`0o644` or `0o755`), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_mode: Option<u32>,
    /// Guest sanitized Unix permission bits (`0o644` or `0o755`), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_mode: Option<u32>,
    /// Unified diff text (omitted for binary files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified_diff: Option<String>,
    /// `true` when content is binary rather than UTF-8 text.
    pub binary: bool,
}

/// Response payload for `GET /api/v1/sessions/:id/workspace/diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDiffResponse {
    /// Session identifier.
    pub session_id: String,
    /// SHA-256 hex digest of the recorded baseline manifest.
    pub baseline_digest: String,
    /// Ordered list of file changes relative to baseline.
    pub entries: Vec<WorkspaceDiffEntry>,
    /// Combined unified patch across all UTF-8 text changes.
    pub patch: String,
}

/// Strategy requested when applying sandbox workspace changes back to the host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceApplyMode {
    /// Fail closed if any target path changed on the host since baseline.
    #[default]
    Safe,
    /// Do not touch host files; export the unified patch only.
    PatchOnly,
    /// Override host conflicts explicitly (`--force`).
    Force,
}

/// Outcome of applying sandbox changes to a host workspace directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceApplyResult {
    /// Whether changes were applied to the host directory.
    pub applied: bool,
    /// Relative paths written or deleted on the host.
    pub applied_paths: Vec<String>,
    /// Relative paths that conflicted with host modifications since baseline.
    pub conflicts: Vec<String>,
    /// Unified patch exported when `PatchOnly` or when requested alongside conflict checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_patch: Option<String>,
}

/// Request payload for `POST /api/v1/auth/exchange` (redeeming a single-use `#token=`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthExchangeRequest {
    /// Single-use 256-bit hex exchange token stripped from the browser URL fragment.
    pub token: String,
}

/// Response payload for `POST /api/v1/auth/exchange` and `GET /api/v1/auth/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthExchangeResponse {
    /// Authenticated principal identifier.
    pub principal_id: String,
    /// Human-readable display label.
    pub display_name: String,
    /// 128-bit hex CSRF token required in `X-Spookbox-CSRF` on state-changing cookie requests.
    pub csrf_token: String,
}

/// Response payload for `PUT /api/v1/sessions/:id/workspace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceUploadResponse {
    /// Session identifier.
    pub session_id: String,
    /// Canonical SHA-256 hex digest of the recorded baseline manifest.
    pub baseline_digest: String,
    /// Number of validated files uploaded into the sandbox workspace.
    pub file_count: usize,
}

/// Structured REST API error envelope (never embeds raw secrets or stack traces).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    /// Stable machine-readable error code.
    pub code: String,
    /// Safe human-readable error message.
    pub message: String,
}

/// Validates a DNS host or single-level wildcard pattern (`api.openai.com`, `*.github.com`).
///
/// Rejects empty strings, unrestricted `*`, schemes, paths, ports, whitespace,
/// control characters, and raw IP literals (enforcing hostname-based allowlisting).
pub fn validate_host_pattern(pattern: &str) -> Result<(), ProtocolError> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed != pattern {
        return Err(ProtocolError::Validation(format!(
            "host pattern '{pattern}' must be non-empty without surrounding whitespace"
        )));
    }
    if trimmed == "*" {
        return Err(ProtocolError::Validation(
            "unrestricted wildcard '*' host pattern is forbidden; use explicit hosts or net_mode = 'public'".to_owned(),
        ));
    }
    let host = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    if host.is_empty()
        || host.len() > 253
        || host.contains('*')
        || host.contains('/')
        || host.contains(':')
        || host.contains('@')
        || host.starts_with('.')
        || host.ends_with('.')
    {
        return Err(ProtocolError::Validation(format!(
            "invalid host pattern '{pattern}'"
        )));
    }
    let mut has_alpha = false;
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ProtocolError::Validation(format!(
                "invalid DNS label '{label}' in host pattern '{pattern}'"
            )));
        }
        if label.bytes().any(|b| b.is_ascii_alphabetic()) {
            has_alpha = true;
        }
    }
    if !has_alpha {
        return Err(ProtocolError::Validation(format!(
            "host pattern '{pattern}' must be a DNS hostname, not a bare IP literal"
        )));
    }
    Ok(())
}

fn validate_identifier(field: &str, value: &str) -> Result<(), ProtocolError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ProtocolError::Validation(format!(
            "{field} must be 1..=64 ASCII alphanumeric, '-', or '_' characters"
        )));
    }
    Ok(())
}

fn validate_env_name(field: &str, value: &str) -> Result<(), ProtocolError> {
    if value.is_empty()
        || value.len() > 128
        || value.contains('=')
        || value.contains('\0')
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ProtocolError::Validation(format!(
            "{field} environment variable name '{value}' is invalid"
        )));
    }
    Ok(())
}

fn validate_header_name(field: &str) -> Result<(), ProtocolError> {
    if field.is_empty()
        || field.len() > 128
        || !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ProtocolError::Validation(format!(
            "invalid HTTP header field name '{field}'"
        )));
    }
    Ok(())
}

fn validate_git_https_url(url: &str) -> Result<(), ProtocolError> {
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        ProtocolError::Validation("git clone URL must use https:// scheme".to_owned())
    })?;
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ProtocolError::Validation(
            "git clone URL must not contain whitespace or control characters".to_owned(),
        ));
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(ProtocolError::Validation(
            "git clone URL must include a host and must not embed plaintext credentials (@)"
                .to_owned(),
        ));
    }
    let host = authority.split(':').next().unwrap_or("");
    validate_host_pattern(host)?;
    Ok(())
}

fn validate_git_ref(git_ref: &str) -> Result<(), ProtocolError> {
    if git_ref.is_empty()
        || git_ref.len() > 256
        || git_ref.starts_with('-')
        || git_ref.contains("..")
        || git_ref.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ProtocolError::Validation(format!(
            "invalid git ref '{git_ref}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_template_and_rejects_wildcard_secret_host() {
        let mut tpl = TemplateSpec {
            id: "dev-shell".to_owned(),
            name: "Dev Shell".to_owned(),
            description: "Minimal shell sandbox".to_owned(),
            image: "docker.io/library/debian:bookworm-slim".to_owned(),
            command: vec!["/bin/bash".to_owned()],
            workdir: "/workspace".to_owned(),
            net_mode: NetMode::Allowlist,
            allowed_hosts: vec!["api.github.com".to_owned(), "*.npmjs.org".to_owned()],
            env: BTreeMap::new(),
            secrets: vec![SecretMappingSpec {
                name: "github_token".to_owned(),
                env_var: "GITHUB_TOKEN".to_owned(),
                allowed_hosts: vec!["api.github.com".to_owned()],
                header_fields: vec!["authorization".to_owned()],
                required: false,
                violation_action: SecretViolationPolicy::BlockAndLog,
            }],
            cpus: Some(2),
            memory_mib: Some(1024),
        };
        assert!(tpl.validate().is_ok());

        if let Some(secret) = tpl.secrets.first_mut() {
            secret.allowed_hosts = vec!["*".to_owned()];
        }
        assert!(tpl.validate().is_err());
    }

    #[test]
    fn git_clone_rejects_embedded_credentials_and_http() {
        let bad_http = WorkspaceSource::GitClone {
            url: "http://github.com/spookbox/spookbox.git".to_owned(),
            git_ref: None,
            credential_secret: None,
        };
        assert!(bad_http.validate().is_err());

        let bad_creds = WorkspaceSource::GitClone {
            url: "https://user:ghp_secret@github.com/spookbox/spookbox.git".to_owned(),
            git_ref: None,
            credential_secret: None,
        };
        assert!(bad_creds.validate().is_err());

        let bad_ref = WorkspaceSource::GitClone {
            url: "https://github.com/spookbox/spookbox.git".to_owned(),
            git_ref: Some("--upload-pack=evil".to_owned()),
            credential_secret: None,
        };
        assert!(bad_ref.validate().is_err());

        let ok = WorkspaceSource::GitClone {
            url: "https://github.com/spookbox/spookbox.git".to_owned(),
            git_ref: Some("main".to_owned()),
            credential_secret: Some("github_pat".to_owned()),
        };
        assert!(ok.validate().is_ok());
    }
}
