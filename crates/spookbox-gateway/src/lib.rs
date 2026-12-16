//! 12-factor `axum` HTTP/WebSocket gateway serving the Spookbox browser workspace
//! (`apps/web/dist` embedded via `rust-embed`, with `--web-dir` dev override),
//! strict ANSSI security headers, Phase 1 auth (`#token=` cookie + CSRF, CLI Bearer,
//! optional `--trust-proxy`), REST API, and binary `0x00`–`0x05` PTY WebSocket bridge.

pub mod api;
pub mod assets;
pub mod auth;
pub mod config;
pub mod error;
pub mod security;
pub mod ws;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{delete, get, post, put};
use spookbox_core::{AuthProvider, SessionHub, supported_protocol_version};
use tokio::net::TcpListener;

pub use config::{
    CSRF_HEADER_NAME, DEFAULT_LOOPBACK_ADDR, DEFAULT_MAX_WORKSPACE_UPLOAD_BYTES,
    DEFAULT_PROXY_USER_HEADER, DEFAULT_SESSION_COOKIE_NAME, GatewayBackendKind, GatewayConfig,
    MAX_WS_MESSAGE_BYTES, OriginAllowlist,
};
pub use error::GatewayError;
pub use security::{RateBucket, RateLimiter, STRICT_ANSSI_CSP};

/// Shared application state injected into every `axum` route and security middleware.
#[derive(Clone)]
pub struct GatewayState {
    /// Core multi-client sandbox & PTY hub.
    pub hub: Arc<SessionHub>,
    /// Authentication provider (`SingleTenantAuthProvider` in Phase 1; OIDC in Phase 2).
    pub auth: Arc<dyn AuthProvider>,
    /// Gateway runtime configuration.
    pub config: Arc<GatewayConfig>,
    /// Precomputed normalized `Host`/`Origin` allowlist.
    pub allowlist: Arc<OriginAllowlist>,
    /// Per-IP fixed-window rate limiter.
    pub rate_limiter: Arc<RateLimiter>,
}

/// Returns the gateway wire protocol version.
#[must_use]
pub const fn gateway_protocol_version() -> u8 {
    supported_protocol_version()
}

/// Constructs the complete `axum::Router` for `config` bound at `bound_addr`.
pub fn build_router(
    config: GatewayConfig,
    bound_addr: SocketAddr,
    hub: Arc<SessionHub>,
    auth: Arc<dyn AuthProvider>,
) -> Result<Router, GatewayError> {
    let allowlist = OriginAllowlist::from_config(&config, bound_addr)?;
    let rate_limiter = RateLimiter::new(
        config.auth_rate_limit_per_min,
        config.create_rate_limit_per_min,
        config.api_rate_limit_per_min,
    );
    let max_upload = config.max_workspace_upload_bytes;

    let state = GatewayState {
        hub,
        auth,
        config: Arc::new(config),
        allowlist: Arc::new(allowlist),
        rate_limiter: Arc::new(rate_limiter),
    };

    let workspace_upload_route = Router::new()
        .route(
            "/api/v1/sessions/{id}/workspace",
            put(api::upload_workspace_handler),
        )
        .layer(DefaultBodyLimit::max(max_upload));

    let router = Router::new()
        .route("/api/v1/health", get(api::health_handler))
        .route("/api/v1/auth/exchange", post(api::auth_exchange_handler))
        .route("/api/v1/auth/me", get(api::auth_me_handler))
        .route("/api/v1/auth/logout", post(api::auth_logout_handler))
        .route("/api/v1/templates", get(api::list_templates_handler))
        .route(
            "/api/v1/sessions",
            get(api::list_sessions_handler).post(api::create_session_handler),
        )
        .route(
            "/api/v1/sessions/{id}",
            get(api::get_session_handler).delete(api::remove_session_handler),
        )
        .route(
            "/api/v1/sessions/{id}/stop",
            post(api::stop_session_handler),
        )
        .route(
            "/api/v1/sessions/{id}/workspace",
            get(api::download_workspace_handler),
        )
        .route(
            "/api/v1/sessions/{id}/workspace/diff",
            get(api::diff_workspace_handler),
        )
        .route("/api/v1/sessions/{id}/pty", get(ws::pty_ws_handler))
        .merge(workspace_upload_route)
        .route("/api/v1/{*rest}", delete(api_not_found))
        .fallback(assets::serve_static_asset)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security::security_middleware,
        ))
        .with_state(state);

    Ok(router)
}

async fn api_not_found() -> GatewayError {
    GatewayError::NotFound("API route not found".to_owned())
}

/// Bound 12-factor HTTP/WS gateway server supporting graceful shutdown.
pub struct GatewayServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    router: Router,
}

impl GatewayServer {
    /// Binds `config.listen_addr` and constructs the gateway router against the resolved address.
    pub async fn bind(
        config: GatewayConfig,
        hub: Arc<SessionHub>,
        auth: Arc<dyn AuthProvider>,
    ) -> Result<Self, GatewayError> {
        let listener = TcpListener::bind(config.listen_addr).await.map_err(|err| {
            GatewayError::Config(format!("failed to bind {}: {err}", config.listen_addr))
        })?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| GatewayError::Internal(format!("failed to read local_addr: {err}")))?;
        let router = build_router(config, local_addr, hub, auth)?;
        Ok(Self {
            listener,
            local_addr,
            router,
        })
    }

    /// Returns the actual bound TCP socket address (useful when binding port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves HTTP/WS connections until `shutdown` resolves, then drains cleanly.
    pub async fn serve_until<F>(self, shutdown: F) -> Result<(), GatewayError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        axum::serve(
            self.listener,
            self.router
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|err| GatewayError::Internal(format!("gateway server failed: {err}")))
    }

    /// Serves HTTP/WS connections until `SIGTERM` or `SIGINT` (`Ctrl+C`) is received.
    pub async fn serve(self) -> Result<(), GatewayError> {
        self.serve_until(shutdown_signal()).await
    }
}

/// Waits for `SIGINT` or `SIGTERM` (on Unix) for clean 12-factor container shutdown.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_defaults_to_loopback_and_v1_protocol() {
        assert_eq!(DEFAULT_LOOPBACK_ADDR, "127.0.0.1:8080");
        assert_eq!(gateway_protocol_version(), 1);
    }
}
