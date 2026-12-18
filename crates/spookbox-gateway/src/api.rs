//! REST API handlers under `/api/v1/*`.

use std::collections::BTreeMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use spookbox_core::AuditEventKind;
use spookbox_protocol::{
    AuthExchangeRequest, AuthExchangeResponse, CreateSessionRequest, HealthResponse,
    PROTOCOL_VERSION, SessionSummary, TemplateSpec, WorkspaceDiffResponse, WorkspaceUploadResponse,
};

use crate::GatewayState;
use crate::auth::{
    AuthKind, append_set_cookie, authenticate_http, build_clear_session_cookie,
    build_session_set_cookie,
};
use crate::error::GatewayError;

/// `GET /api/v1/health` — unauthenticated health probe (still subject to strict `Host` check).
pub async fn health_handler(State(state): State<GatewayState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
        backend: state.hub.backend_kind().to_owned(),
    })
}

/// `POST /api/v1/auth/exchange` — redeems a single-use 256-bit `#token=` into an
/// `HttpOnly; SameSite=Strict; Path=/` cookie plus 128-bit CSRF token.
pub async fn auth_exchange_handler(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(req): Json<AuthExchangeRequest>,
) -> Result<Response, GatewayError> {
    let issued = match state.auth.exchange_one_time_token(&req.token).await {
        Ok(issued) => issued,
        Err(err) => {
            let mut meta = BTreeMap::new();
            meta.insert("reason".to_owned(), "exchange_failed".to_owned());
            state.hub.audit().log(
                AuditEventKind::AuthFailure,
                "anonymous",
                None,
                "denied",
                meta,
            );
            return Err(GatewayError::from(err));
        }
    };

    let set_cookie = build_session_set_cookie(&state, &headers, issued.session_cookie.expose())?;

    let mut meta = BTreeMap::new();
    meta.insert("method".to_owned(), "one_time_token".to_owned());
    state.hub.audit().log(
        AuditEventKind::AuthSuccess,
        &issued.principal.id,
        None,
        "ok",
        meta,
    );

    let mut response = (
        StatusCode::OK,
        Json(AuthExchangeResponse {
            principal_id: issued.principal.id,
            display_name: issued.principal.display_name,
            csrf_token: issued.csrf_token.expose().to_owned(),
        }),
    )
        .into_response();
    append_set_cookie(response.headers_mut(), set_cookie);
    Ok(response)
}

/// `GET /api/v1/auth/me` — returns the authenticated principal and current CSRF token
/// so reloads recover the in-memory CSRF token without using Web Storage.
pub async fn auth_me_handler(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> Result<Json<AuthExchangeResponse>, GatewayError> {
    let ctx = authenticate_http(&state, &Method::GET, &headers).await?;
    Ok(Json(AuthExchangeResponse {
        principal_id: ctx.principal.id,
        display_name: ctx.principal.display_name,
        csrf_token: ctx
            .csrf_token
            .as_ref()
            .map(|c| c.expose().to_owned())
            .unwrap_or_default(),
    }))
}

/// `POST /api/v1/auth/logout` — revokes active browser session cookie and clears it.
pub async fn auth_logout_handler(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> Result<Response, GatewayError> {
    let ctx = authenticate_http(&state, &Method::POST, &headers).await?;
    if ctx.kind == AuthKind::Cookie
        && let Some(raw_cookie) = &ctx.raw_cookie
    {
        let _ = state.auth.revoke_session_cookie(raw_cookie.expose()).await;
    }
    let clear_cookie = build_clear_session_cookie(&state, &headers)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    append_set_cookie(response.headers_mut(), clear_cookie);
    Ok(response)
}

/// `GET /api/v1/templates` — lists declarative templates available in the catalog.
pub async fn list_templates_handler(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> Result<Json<Vec<TemplateSpec>>, GatewayError> {
    let _ctx = authenticate_http(&state, &Method::GET, &headers).await?;
    Ok(Json(state.hub.list_templates().await))
}

/// `GET /api/v1/sessions` — lists sessions owned by the authenticated principal.
pub async fn list_sessions_handler(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> Result<Json<Vec<SessionSummary>>, GatewayError> {
    let ctx = authenticate_http(&state, &Method::GET, &headers).await?;
    Ok(Json(state.hub.list_sessions(&ctx.principal.id).await))
}

/// Zeroized incoming secret wrapper scrubbed automatically on drop (`[RUST R23, R27]`).
#[derive(serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(transparent)]
pub struct IncomingSecret(String);

impl std::fmt::Debug for IncomingSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IncomingSecret([REDACTED])")
    }
}

/// Request envelope for `POST /api/v1/sessions` supporting optional request-scoped
/// ephemeral CLI secrets alongside standard [`CreateSessionRequest`] fields.
#[derive(Debug, serde::Deserialize)]
pub struct CreateSessionApiPayload {
    /// Standard session creation specification.
    #[serde(flatten)]
    pub request: CreateSessionRequest,
    /// Optional request-scoped memory-only secrets forwarded by `spookbox up --secret NAME`.
    /// Scrubbed immediately after `create_sandbox` returns; never stored or logged.
    #[serde(default)]
    pub ephemeral_secrets: BTreeMap<String, IncomingSecret>,
}

/// `POST /api/v1/sessions` — creates a detached sandbox session (scratch or Git clone).
pub async fn create_session_handler(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(payload): Json<CreateSessionApiPayload>,
) -> Result<(StatusCode, Json<SessionSummary>), GatewayError> {
    let ctx = authenticate_http(&state, &Method::POST, &headers).await?;
    payload
        .request
        .validate()
        .map_err(spookbox_core::CoreError::Protocol)?;

    const MAX_EPHEMERAL_SECRETS: usize = 32;
    const MAX_EPHEMERAL_SECRET_BYTES: usize = 64 * 1024;
    if payload.ephemeral_secrets.len() > MAX_EPHEMERAL_SECRETS {
        return Err(GatewayError::BadRequest(format!(
            "at most {MAX_EPHEMERAL_SECRETS} ephemeral secrets may be supplied per session"
        )));
    }

    let mut secrets = BTreeMap::new();
    for (name, mut secret) in payload.ephemeral_secrets {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(GatewayError::BadRequest(
                "ephemeral secret names must be 1..=64 ASCII alphanumeric, '_', or '-' characters"
                    .to_owned(),
            ));
        }
        if secret.0.is_empty() || secret.0.len() > MAX_EPHEMERAL_SECRET_BYTES {
            return Err(GatewayError::BadRequest(format!(
                "ephemeral secret '{trimmed}' must be 1..={MAX_EPHEMERAL_SECRET_BYTES} bytes"
            )));
        }
        secrets.insert(
            trimmed.to_owned(),
            spookbox_core::SecretValue::new(std::mem::take(&mut secret.0)),
        );
    }

    let summary = state
        .hub
        .create_session_with_ephemeral_secrets(&ctx.principal.id, payload.request, secrets)
        .await?;
    Ok((StatusCode::CREATED, Json(summary)))
}

/// `GET /api/v1/sessions/{id}` — inspects a session (enforcing per-session IDOR ownership).
pub async fn get_session_handler(
    State(state): State<GatewayState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<SessionSummary>, GatewayError> {
    let ctx = authenticate_http(&state, &Method::GET, &headers).await?;
    let summary = state
        .hub
        .get_session(&ctx.principal.id, &session_id)
        .await?;
    Ok(Json(summary))
}

/// `POST /api/v1/sessions/{id}/stop` — stops a running sandbox session (IDOR-checked).
pub async fn stop_session_handler(
    State(state): State<GatewayState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, GatewayError> {
    let ctx = authenticate_http(&state, &Method::POST, &headers).await?;
    state
        .hub
        .stop_session(&ctx.principal.id, &session_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/sessions/{id}` — stops and removes a sandbox session (IDOR-checked).
pub async fn remove_session_handler(
    State(state): State<GatewayState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, GatewayError> {
    let ctx = authenticate_http(&state, &Method::DELETE, &headers).await?;
    state
        .hub
        .remove_session(&ctx.principal.id, &session_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /api/v1/sessions/{id}/workspace` — uploads a validated sealed `tar.zst` archive
/// into the session workspace and records its SHA-256 baseline manifest.
pub async fn upload_workspace_handler(
    State(state): State<GatewayState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<WorkspaceUploadResponse>, GatewayError> {
    let ctx = authenticate_http(&state, &Method::PUT, &headers).await?;
    let manifest = state
        .hub
        .upload_workspace(
            &ctx.principal.id,
            &session_id,
            body,
            &state.config.workspace_limits,
        )
        .await?;
    Ok(Json(WorkspaceUploadResponse {
        session_id,
        baseline_digest: manifest.baseline_digest,
        file_count: manifest.entries.len(),
    }))
}

/// `GET /api/v1/sessions/{id}/workspace/diff` — computes unified diff against baseline.
pub async fn diff_workspace_handler(
    State(state): State<GatewayState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceDiffResponse>, GatewayError> {
    let ctx = authenticate_http(&state, &Method::GET, &headers).await?;
    let diff = state
        .hub
        .diff_session_workspace(
            &ctx.principal.id,
            &session_id,
            &state.config.workspace_limits,
        )
        .await?;
    Ok(Json(diff))
}

/// `GET /api/v1/sessions/{id}/workspace` — downloads sanitized guest workspace as `tar.zst`.
pub async fn download_workspace_handler(
    State(state): State<GatewayState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, GatewayError> {
    let ctx = authenticate_http(&state, &Method::GET, &headers).await?;
    let (archive_zst, baseline_digest) = state
        .hub
        .download_workspace(
            &ctx.principal.id,
            &session_id,
            &state.config.workspace_limits,
        )
        .await?;

    let mut response = (StatusCode::OK, archive_zst).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/zstd"));
    if let Some(digest) = baseline_digest
        && let Ok(val) = HeaderValue::from_str(&digest)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-spookbox-baseline-digest"), val);
    }
    Ok(response)
}
