//! Request authentication, CSRF validation, and cookie handling (`[WEB R23–R33]`).

use std::collections::BTreeMap;

use axum::http::header::{AUTHORIZATION, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, Method};
use spookbox_core::{AuditEventKind, Principal, SecretValue};

use crate::GatewayState;
use crate::config::CSRF_HEADER_NAME;
use crate::error::GatewayError;

/// Mechanism that authenticated the incoming request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    /// Browser `HttpOnly; SameSite=Strict` session cookie.
    Cookie,
    /// CLI `Authorization: Bearer <token>`.
    Bearer,
    /// Trusted reverse-proxy identity header (`--trust-proxy`).
    TrustedProxy,
}

/// Authenticated caller context resolved for a single HTTP or WS request.
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Verified principal identity (used for IDOR checks and audit attribution).
    pub principal: Principal,
    /// Authentication mechanism used.
    pub kind: AuthKind,
    /// Active CSRF token (present when authenticated via browser cookie).
    pub csrf_token: Option<SecretValue>,
    /// Raw cookie value when authenticated via cookie (used only for logout revocation).
    pub raw_cookie: Option<SecretValue>,
}

/// Authenticates an HTTP request and enforces CSRF on cookie-authenticated state-changing methods.
pub async fn authenticate_http(
    state: &GatewayState,
    method: &Method,
    headers: &HeaderMap,
) -> Result<AuthContext, GatewayError> {
    let ctx = resolve_credentials(state, headers).await?;

    let is_state_changing = matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if is_state_changing && ctx.kind == AuthKind::Cookie {
        let expected = ctx
            .csrf_token
            .as_ref()
            .ok_or_else(|| GatewayError::Forbidden {
                code: "csrf_invalid",
                message: "missing server CSRF token".to_owned(),
            })?;
        let presented = headers
            .get(CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if presented.is_empty() || !state.auth.verify_csrf(expected, presented) {
            let mut meta = BTreeMap::new();
            meta.insert("reason".to_owned(), "csrf_mismatch".to_owned());
            state.hub.audit().log(
                AuditEventKind::AuthFailure,
                &ctx.principal.id,
                None,
                "denied",
                meta,
            );
            return Err(GatewayError::Forbidden {
                code: "csrf_invalid",
                message: "missing or invalid X-Spookbox-CSRF header".to_owned(),
            });
        }
    }

    Ok(ctx)
}

/// Authenticates a WebSocket upgrade request and enforces strict `Origin` presence on
/// browser (cookie or trusted-proxy) connections to prevent Cross-Site WebSocket Hijacking.
pub async fn authenticate_ws(
    state: &GatewayState,
    headers: &HeaderMap,
) -> Result<AuthContext, GatewayError> {
    let ctx = resolve_credentials(state, headers).await?;

    if ctx.kind != AuthKind::Bearer {
        let origin_valid = headers
            .get(ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|o| state.allowlist.is_origin_allowed(o));
        if !origin_valid {
            let mut meta = BTreeMap::new();
            meta.insert("reason".to_owned(), "ws_origin_required".to_owned());
            state.hub.audit().log(
                AuditEventKind::AuthFailure,
                &ctx.principal.id,
                None,
                "denied",
                meta,
            );
            return Err(GatewayError::Forbidden {
                code: "forbidden_origin",
                message: "browser WebSocket upgrade requires an allowlisted Origin header"
                    .to_owned(),
            });
        }
    }

    Ok(ctx)
}

async fn resolve_credentials(
    state: &GatewayState,
    headers: &HeaderMap,
) -> Result<AuthContext, GatewayError> {
    // 1. CLI Bearer authentication (never falls through on invalid credentials).
    if let Some(auth_val) = headers.get(AUTHORIZATION) {
        let auth_str = auth_val.to_str().map_err(|_| {
            audit_auth_failure(state, "malformed_authorization_header");
            GatewayError::Unauthorized("malformed Authorization header".to_owned())
        })?;
        let token = auth_str
            .strip_prefix("Bearer ")
            .or_else(|| auth_str.strip_prefix("bearer "))
            .map(str::trim)
            .unwrap_or("");
        if token.is_empty() {
            audit_auth_failure(state, "invalid_bearer_scheme");
            return Err(GatewayError::Unauthorized(
                "Authorization header must use Bearer scheme".to_owned(),
            ));
        }
        let principal = state.auth.authenticate_bearer(token).await.map_err(|err| {
            audit_auth_failure(state, "invalid_bearer");
            GatewayError::from(err)
        })?;
        return Ok(AuthContext {
            principal,
            kind: AuthKind::Bearer,
            csrf_token: None,
            raw_cookie: None,
        });
    }

    // 2. Browser session cookie authentication.
    if let Some(cookie_val) = extract_cookie(headers, &state.config.cookie_name) {
        let (principal, csrf_token) =
            state
                .auth
                .authenticate_cookie(&cookie_val)
                .await
                .map_err(|err| {
                    audit_auth_failure(state, "invalid_session_cookie");
                    GatewayError::from(err)
                })?;
        return Ok(AuthContext {
            principal,
            kind: AuthKind::Cookie,
            csrf_token: Some(csrf_token),
            raw_cookie: Some(SecretValue::new(cookie_val)),
        });
    }

    // 3. Trusted reverse-proxy identity header (strictly opt-in via --trust-proxy).
    if state.config.trust_proxy
        && let Some(subject) = headers
            .get(state.config.proxy_user_header.as_str())
            .and_then(|v| v.to_str().ok())
    {
        let principal = state
            .auth
            .authenticate_trusted_proxy_user(subject)
            .await
            .map_err(|err| {
                audit_auth_failure(state, "invalid_proxy_user");
                GatewayError::from(err)
            })?;
        return Ok(AuthContext {
            principal,
            kind: AuthKind::TrustedProxy,
            csrf_token: None,
            raw_cookie: None,
        });
    }

    audit_auth_failure(state, "missing_credentials");
    Err(GatewayError::Unauthorized(
        "authentication required".to_owned(),
    ))
}

fn audit_auth_failure(state: &GatewayState, reason: &str) {
    let mut meta = BTreeMap::new();
    meta.insert("reason".to_owned(), reason.to_owned());
    state.hub.audit().log(
        AuditEventKind::AuthFailure,
        "anonymous",
        None,
        "denied",
        meta,
    );
}

/// Extracts a named cookie value from all `Cookie` request headers.
#[must_use]
pub fn extract_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    for header_val in headers.get_all(COOKIE) {
        let Ok(raw) = header_val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Some((name, val)) = pair.trim().split_once('=')
                && name.trim() == cookie_name
            {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
    }
    None
}

/// Builds a hardened host-only `Set-Cookie` header value (no `Domain` attribute per `[WEB R29]`).
pub fn build_session_set_cookie(
    state: &GatewayState,
    headers: &HeaderMap,
    cookie_value: &str,
) -> Result<HeaderValue, GatewayError> {
    let is_https = state.allowlist.secure_cookies()
        || (state.config.trust_proxy
            && headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https")));
    let secure_attr = if is_https { "; Secure" } else { "" };
    let formatted = format!(
        "{}={}; HttpOnly; SameSite=Strict; Path=/{}",
        state.config.cookie_name, cookie_value, secure_attr
    );
    HeaderValue::from_str(&formatted)
        .map_err(|_| GatewayError::Internal("failed to format Set-Cookie header".to_owned()))
}

/// Builds a cookie-clearing `Set-Cookie` header value for logout.
pub fn build_clear_session_cookie(
    state: &GatewayState,
    headers: &HeaderMap,
) -> Result<HeaderValue, GatewayError> {
    let is_https = state.allowlist.secure_cookies()
        || (state.config.trust_proxy
            && headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https")));
    let secure_attr = if is_https { "; Secure" } else { "" };
    let formatted = format!(
        "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{}",
        state.config.cookie_name, secure_attr
    );
    HeaderValue::from_str(&formatted)
        .map_err(|_| GatewayError::Internal("failed to format Set-Cookie header".to_owned()))
}

/// Attaches a `Set-Cookie` header onto an HTTP response header map.
pub fn append_set_cookie(headers: &mut HeaderMap, cookie: HeaderValue) {
    headers.append(SET_COOKIE, cookie);
}
