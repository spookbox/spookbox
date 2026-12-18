//! Command-line argument definitions for the `spookbox` binary.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use spookbox_protocol::NetMode;

/// Single-binary CLI and gateway for Spookbox isolated microVM workspaces.
#[derive(Debug, Parser)]
#[command(
    name = "spookbox",
    version,
    about = "Remote-first browser terminal workspace and microVM sandbox CLI"
)]
pub struct Cli {
    /// Target Spookbox gateway base URL (for example http://127.0.0.1:8080 or https://sbx.example.com).
    #[arg(
        long,
        global = true,
        env = "SPOOKBOX_GATEWAY_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    pub gateway: String,

    /// CLI bearer token for authenticating to a remote gateway.
    /// Prefer exporting SPOOKBOX_AUTH_TOKEN or using --token-stdin to avoid argv exposure.
    #[arg(
        long,
        global = true,
        env = "SPOOKBOX_AUTH_TOKEN",
        hide_env_values = true
    )]
    pub token: Option<String>,

    /// Read the CLI bearer token from a single line on stdin instead of env/argv.
    #[arg(long, global = true, default_value_t = false)]
    pub token_stdin: bool,

    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level `spookbox` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the 12-factor HTTP/WS Spookbox gateway serving the embedded web workspace.
    Serve(ServeArgs),

    /// Create a sandbox session, optionally sync a sealed host directory, and attach.
    #[command(visible_alias = "run")]
    Up(UpArgs),

    /// Attach an interactive (or --readonly) local terminal to an existing sandbox session.
    Attach(AttachArgs),

    /// Show unified diff between a session's guest workspace and its recorded baseline.
    Diff(DiffArgs),

    /// Apply changes from a session's guest workspace back to the local host directory.
    Apply(ApplyArgs),

    /// List active sandbox sessions on the target gateway.
    Ls,

    /// Stop a running sandbox session without deleting it.
    Stop(SessionIdArg),

    /// Stop and permanently remove a sandbox session.
    Rm(SessionIdArg),

    /// List declarative sandbox templates available on the gateway (or local template directories).
    Templates(TemplatesArgs),
}

/// Selected sandbox runtime backend for `spookbox serve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BackendArg {
    /// Local microVM backend (Hypervisor.framework on macOS / KVM on Linux).
    Local,
    /// Managed Cloud backend (`api.microsandbox.dev`).
    Cloud,
    /// Deterministic in-memory test backend (smoke tests & local UI preview).
    Fake,
}

/// Selected network egress policy for `spookbox up`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NetModeArg {
    /// Default-deny egress except explicitly allowlisted hosts.
    Allowlist,
    /// Public internet egress while still denying RFC1918, loopback, link-local, and metadata IPs.
    Public,
    /// Complete network isolation (no egress or ingress).
    None,
}

impl From<NetModeArg> for NetMode {
    fn from(value: NetModeArg) -> Self {
        match value {
            NetModeArg::Allowlist => Self::Allowlist,
            NetModeArg::Public => Self::Public,
            NetModeArg::None => Self::None,
        }
    }
}

/// Arguments for `spookbox serve`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Sandbox runtime backend (`local`, `cloud`, or `fake`).
    #[arg(long, env = "SPOOKBOX_BACKEND", value_enum, default_value = "cloud")]
    pub backend: BackendArg,

    /// TCP listen address (`host:port`).
    #[arg(long, env = "SPOOKBOX_LISTEN", default_value = "127.0.0.1:8080")]
    pub listen: String,

    /// Canonical public origin (for example `https://spookbox.example.com`) for strict Host/Origin checks.
    #[arg(long, env = "SPOOKBOX_PUBLIC_ORIGIN")]
    pub public_origin: Option<String>,

    /// Trust reverse-proxy authentication headers (`X-Forwarded-User`, `X-Forwarded-Proto`, `X-Forwarded-For`).
    /// Enable ONLY behind a hardened TLS-terminating reverse proxy.
    #[arg(long, env = "SPOOKBOX_TRUST_PROXY", default_value_t = false)]
    pub trust_proxy: bool,

    /// Header name carrying the authenticated subject when `--trust-proxy` is enabled.
    #[arg(
        long,
        env = "SPOOKBOX_PROXY_USER_HEADER",
        default_value = "x-forwarded-user"
    )]
    pub proxy_user_header: String,

    /// Override embedded web UI assets with files served from a confined local directory.
    #[arg(long, env = "SPOOKBOX_WEB_DIR")]
    pub web_dir: Option<PathBuf>,

    /// Additional declarative template directory (may be specified multiple times).
    #[arg(long = "templates-dir", env = "SPOOKBOX_TEMPLATES_DIR")]
    pub templates_dir: Vec<PathBuf>,

    /// Principal identifier used in Phase 1 single-tenant mode.
    #[arg(long, env = "SPOOKBOX_PRINCIPAL_ID", default_value = "local-owner")]
    pub principal_id: String,

    /// Human-readable display name shown in the web UI.
    #[arg(long, env = "SPOOKBOX_DISPLAY_NAME", default_value = "Owner")]
    pub display_name: String,

    /// Name of the host environment variable holding the static CLI bearer token.
    /// If unset on loopback, an ephemeral 256-bit bearer token is generated at startup.
    #[arg(
        long,
        env = "SPOOKBOX_AUTH_TOKEN_ENV",
        default_value = "SPOOKBOX_AUTH_TOKEN"
    )]
    pub bearer_token_env: String,

    /// Allow the gateway to resolve template secrets directly from uppercased host environment variables.
    #[arg(long, env = "SPOOKBOX_ALLOW_HOST_ENV_SECRETS", default_value_t = false)]
    pub allow_host_env_secrets: bool,

    /// Custom local microsandbox state home directory (used with `--backend local`).
    #[arg(long, env = "MSB_HOME")]
    pub microsandbox_home: Option<PathBuf>,

    /// Custom Microsandbox Managed Cloud API base URL (used with `--backend cloud`).
    #[arg(long, env = "MSB_API_URL")]
    pub cloud_api_url: Option<String>,

    /// Optional file path for appending ISO 8601 UTC JSONL audit records (defaults to stderr).
    #[arg(long, env = "SPOOKBOX_AUDIT_LOG")]
    pub audit_log: Option<PathBuf>,

    /// Print a single-use browser `#token=` login URL on stderr even on non-loopback binds.
    /// Loopback binds always print a single-use login URL unless `--trust-proxy` is enabled.
    #[arg(long, default_value_t = false)]
    pub print_login_url: bool,

    /// Open the loopback single-use browser login URL automatically on startup.
    #[arg(long, default_value_t = false)]
    pub open: bool,
}

/// Arguments for `spookbox up` / `spookbox run`.
#[derive(Debug, Args)]
pub struct UpArgs {
    /// Optional local directory to pack and upload as a sealed workspace snapshot.
    pub dir: Option<PathBuf>,

    /// Declarative template ID to launch (for example `shell`, `opencode`, `claude-code`, `codex`, `pi`).
    #[arg(short = 't', long)]
    pub template: Option<String>,

    /// Optional human-friendly session name.
    #[arg(short = 'n', long)]
    pub name: Option<String>,

    /// Explicit OCI image override (required if `--template` is omitted).
    #[arg(long)]
    pub image: Option<String>,

    /// Network egress mode override (`allowlist`, `public`, or `none`).
    #[arg(long, value_enum)]
    pub net: Option<NetModeArg>,

    /// Additional allowlisted egress host (exact domain or `*.domain.tld`; repeatable).
    #[arg(long = "allow-host")]
    pub allow_hosts: Vec<String>,

    /// Non-sensitive guest environment variable override (`KEY=VALUE`; repeatable).
    #[arg(short = 'e', long = "env")]
    pub env_vars: Vec<String>,

    /// Clone an HTTPS Git repository inside the guest instead of starting from scratch.
    #[arg(long)]
    pub git: Option<String>,

    /// Optional Git branch, tag, or commit ref to check out when `--git` is specified.
    #[arg(long)]
    pub git_ref: Option<String>,

    /// Logical secret name providing proxy-injected HTTPS Git credentials for `--git`.
    #[arg(long)]
    pub git_secret: Option<String>,

    /// Logical secret name to forward memory-only from the host environment (repeatable; never pass `KEY=VALUE`).
    #[arg(long = "secret")]
    pub secrets: Vec<String>,

    /// Read a single named secret value from one line of stdin into zeroized memory (never argv).
    #[arg(long = "secret-stdin")]
    pub secret_stdin: Option<String>,

    /// Create (and optionally sync) the session without attaching an interactive terminal.
    #[arg(short = 'd', long, default_value_t = false)]
    pub detach: bool,

    /// Attach in read-only observer mode (`?ro=1`).
    #[arg(short = 'r', long, default_value_t = false)]
    pub readonly: bool,

    /// Open the Spookbox web workspace URL in the local browser after creating the session.
    #[arg(long, default_value_t = false)]
    pub web: bool,

    /// Detach escape key sequence (defaults to `ctrl-]`, or `none` to pass all bytes through).
    #[arg(long, default_value = "ctrl-]")]
    pub detach_keys: String,

    /// Optional command override executed inside the guest PTY (pass after `--`).
    #[arg(last = true)]
    pub command: Vec<String>,
}

/// Arguments for `spookbox attach <session-id>`.
#[derive(Debug, Args)]
pub struct AttachArgs {
    /// Target session identifier.
    pub session_id: String,

    /// Attach as a read-only observer (`?ro=1`; stdin and resize are suppressed).
    #[arg(short = 'r', long, default_value_t = false)]
    pub readonly: bool,

    /// Detach escape key sequence (defaults to `ctrl-]`, or `none`).
    #[arg(long, default_value = "ctrl-]")]
    pub detach_keys: String,
}

/// Arguments for `spookbox diff <session-id>`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Target session identifier.
    pub session_id: String,
}

/// Arguments for `spookbox apply <session-id>`.
#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Target session identifier.
    pub session_id: String,

    /// Host workspace directory to apply changes into (defaults to the directory saved by `spookbox up`).
    #[arg(long)]
    pub dir: Option<PathBuf>,

    /// Export unified diff patch to a file (or stdout with `-`) without modifying host workspace files.
    #[arg(long)]
    pub patch: Option<PathBuf>,

    /// Override host conflict detection and overwrite modified host files.
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

/// Arguments for subcommands taking a single session identifier (`stop`, `rm`).
#[derive(Debug, Args)]
pub struct SessionIdArg {
    /// Target session identifier.
    pub session_id: String,
}

/// Arguments for `spookbox templates`.
#[derive(Debug, Args)]
pub struct TemplatesArgs {
    /// Read templates directly from local template directories instead of querying the gateway.
    #[arg(long, default_value_t = false)]
    pub local: bool,

    /// Additional local template directory when `--local` is enabled.
    #[arg(long = "templates-dir")]
    pub templates_dir: Vec<PathBuf>,
}
