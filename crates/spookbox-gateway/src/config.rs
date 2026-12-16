//! 12-factor configuration for `spookbox-gateway`.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

use spookbox_core::WorkspaceLimits;
use url::Url;

use crate::error::GatewayError;

/// Default loopback bind address for local gateway execution.
pub const DEFAULT_LOOPBACK_ADDR: &str = "127.0.0.1:8080";

/// Default `HttpOnly` browser session cookie name (no `Domain` attribute per ANSSI `[WEB R29]`).
pub const DEFAULT_SESSION_COOKIE_NAME: &str = "spookbox_session";

/// Custom HTTP request header carrying the 128-bit hex CSRF token for cookie-authenticated mutations.
pub const CSRF_HEADER_NAME: &str = "x-spookbox-csrf";

/// Default reverse-proxy identity header inspected only when `--trust-proxy` is enabled.
pub const DEFAULT_PROXY_USER_HEADER: &str = "x-forwarded-user";

/// Default maximum sealed workspace archive upload body size (64 MiB).
pub const DEFAULT_MAX_WORKSPACE_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Maximum incoming WebSocket frame / message size (256 KiB).
pub const MAX_WS_MESSAGE_BYTES: usize = 256 * 1024;

/// Backend target selected by `--backend local|cloud|fake`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GatewayBackendKind {
    /// Local microVM backend (Hypervisor.framework / KVM).
    Local,
    /// Managed cloud backend (`api.microsandbox.dev`).
    #[default]
    Cloud,
    /// Deterministic in-memory test backend.
    Fake,
}

impl fmt::Display for GatewayBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => f.write_str("local"),
            Self::Cloud => f.write_str("cloud"),
            Self::Fake => f.write_str("fake"),
        }
    }
}

impl FromStr for GatewayBackendKind {
    type Err = GatewayError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "cloud" => Ok(Self::Cloud),
            "fake" => Ok(Self::Fake),
            other => Err(GatewayError::Config(format!(
                "unsupported backend '{other}'; expected 'local', 'cloud', or 'fake'"
            ))),
        }
    }
}

/// Runtime configuration for the 12-factor `spookbox-gateway` HTTP/WS server.
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// Selected sandbox runtime backend (`local`, `cloud`, or `fake`).
    pub backend: GatewayBackendKind,
    /// TCP socket address to bind (`127.0.0.1:8080` by default).
    pub listen_addr: SocketAddr,
    /// Optional canonical public origin (e.g. `https://spookbox.example.com`).
    /// When set, `Host` and `Origin` checks enforce this exact origin.
    /// When unset, allowed hosts/origins are derived from the bound socket address.
    pub public_origin: Option<String>,
    /// Trust reverse-proxy headers (`X-Forwarded-User`, `X-Forwarded-Proto`, `X-Forwarded-For`).
    /// MUST stay `false` unless deployed strictly behind a hardened TLS-terminating reverse proxy.
    pub trust_proxy: bool,
    /// Header name carrying the authenticated subject when `trust_proxy` is enabled.
    pub proxy_user_header: String,
    /// Optional filesystem directory overriding embedded `apps/web/dist` assets (`--web-dir`).
    pub web_dir: Option<PathBuf>,
    /// Session cookie name (defaults to `spookbox_session`).
    pub cookie_name: String,
    /// Explicit override for the `Secure` cookie attribute (`None` infers `true` for `https://`).
    pub secure_cookie_override: Option<bool>,
    /// Maximum `POST /api/v1/auth/exchange` attempts per client IP per minute.
    pub auth_rate_limit_per_min: u32,
    /// Maximum `POST /api/v1/sessions` requests per client IP per minute.
    pub create_rate_limit_per_min: u32,
    /// Maximum general `/api/v1/*` requests per client IP per minute.
    pub api_rate_limit_per_min: u32,
    /// Maximum request body bytes accepted on `PUT /api/v1/sessions/:id/workspace`.
    pub max_workspace_upload_bytes: usize,
    /// Sealed workspace archive decompression and file limits.
    pub workspace_limits: WorkspaceLimits,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            backend: GatewayBackendKind::Cloud,
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            public_origin: None,
            trust_proxy: false,
            proxy_user_header: DEFAULT_PROXY_USER_HEADER.to_owned(),
            web_dir: None,
            cookie_name: DEFAULT_SESSION_COOKIE_NAME.to_owned(),
            secure_cookie_override: None,
            auth_rate_limit_per_min: 30,
            create_rate_limit_per_min: 20,
            api_rate_limit_per_min: 300,
            max_workspace_upload_bytes: DEFAULT_MAX_WORKSPACE_UPLOAD_BYTES,
            workspace_limits: WorkspaceLimits::default(),
        }
    }
}

/// Normalized host and origin allowlist computed once at server startup.
#[derive(Debug, Clone)]
pub struct OriginAllowlist {
    allowed_hosts: BTreeSet<String>,
    allowed_origins: BTreeSet<String>,
    secure_cookies: bool,
}

impl OriginAllowlist {
    /// Builds and validates the host/origin allowlist for `config` bound on `bound_addr`.
    pub fn from_config(
        config: &GatewayConfig,
        bound_addr: SocketAddr,
    ) -> Result<Self, GatewayError> {
        let mut allowed_hosts = BTreeSet::new();
        let mut allowed_origins = BTreeSet::new();
        let mut inferred_https = false;

        if let Some(raw_origin) = &config.public_origin {
            let parsed = Url::parse(raw_origin).map_err(|err| {
                GatewayError::Config(format!("invalid --public-origin '{raw_origin}': {err}"))
            })?;
            let scheme = parsed.scheme();
            if scheme != "http" && scheme != "https" {
                return Err(GatewayError::Config(
                    "--public-origin scheme must be 'http' or 'https'".to_owned(),
                ));
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(GatewayError::Config(
                    "--public-origin must not embed credentials".to_owned(),
                ));
            }
            if (parsed.path() != "" && parsed.path() != "/")
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                return Err(GatewayError::Config(
                    "--public-origin must not include a path, query, or fragment".to_owned(),
                ));
            }
            let host = parsed
                .host_str()
                .ok_or_else(|| GatewayError::Config("--public-origin requires a host".to_owned()))?
                .to_ascii_lowercase();
            let port = parsed.port_or_known_default().unwrap_or(80);
            let default_port = if scheme == "https" { 443 } else { 80 };
            inferred_https = scheme == "https";

            let host_with_port = format!("{host}:{port}");
            allowed_hosts.insert(host_with_port.clone());
            if port == default_port {
                allowed_hosts.insert(host.clone());
                allowed_origins.insert(format!("{scheme}://{host}"));
            }
            allowed_origins.insert(format!("{scheme}://{host_with_port}"));
        } else {
            let port = bound_addr.port();
            let ip = bound_addr.ip();
            if ip.is_loopback() || ip.is_unspecified() {
                add_http_host(&mut allowed_hosts, &mut allowed_origins, "127.0.0.1", port);
                add_http_host(&mut allowed_hosts, &mut allowed_origins, "localhost", port);
                add_http_host(&mut allowed_hosts, &mut allowed_origins, "[::1]", port);
            } else {
                let host = match ip {
                    IpAddr::V4(v4) => v4.to_string(),
                    IpAddr::V6(v6) => format!("[{v6}]"),
                };
                add_http_host(&mut allowed_hosts, &mut allowed_origins, &host, port);
            }
        }

        let secure_cookies = config.secure_cookie_override.unwrap_or(inferred_https);
        Ok(Self {
            allowed_hosts,
            allowed_origins,
            secure_cookies,
        })
    }

    /// Returns `true` if the incoming HTTP `Host` header is explicitly allowlisted.
    #[must_use]
    pub fn is_host_allowed(&self, raw_host: &str) -> bool {
        let normalized = raw_host.trim().to_ascii_lowercase();
        !normalized.is_empty() && self.allowed_hosts.contains(&normalized)
    }

    /// Returns `true` if the incoming HTTP `Origin` header is explicitly allowlisted.
    #[must_use]
    pub fn is_origin_allowed(&self, raw_origin: &str) -> bool {
        let normalized = raw_origin.trim().trim_end_matches('/').to_ascii_lowercase();
        !normalized.is_empty() && self.allowed_origins.contains(&normalized)
    }

    /// Returns whether session cookies should carry the `Secure` attribute by default.
    #[must_use]
    pub const fn secure_cookies(&self) -> bool {
        self.secure_cookies
    }
}

fn add_http_host(
    hosts: &mut BTreeSet<String>,
    origins: &mut BTreeSet<String>,
    host: &str,
    port: u16,
) {
    let host_port = format!("{host}:{port}");
    hosts.insert(host_port.clone());
    origins.insert(format!("http://{host_port}"));
    if port == 80 {
        hosts.insert(host.to_owned());
        origins.insert(format!("http://{host}"));
    }
}
