//! Structured HTTP error mapping for `spookbox-gateway`.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use spookbox_core::CoreError;
use spookbox_protocol::ErrorResponse;
use thiserror::Error;

/// Gateway-layer errors mapped cleanly to HTTP status codes and JSON `ErrorResponse`.
#[derive(Debug, Error)]
pub enum GatewayError {
    /// Invalid gateway startup configuration.
    #[error("gateway configuration error: {0}")]
    Config(String),

    /// Caller failed authentication (missing, expired, or replayed token/cookie).
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Caller violated Host/Origin, CSRF, IDOR, or read-only policy.
    #[error("forbidden: {message}")]
    Forbidden {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Safe human-readable detail.
        message: String,
    },

    /// Requested resource or asset was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Client supplied invalid input or violated workspace security limits.
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Resource already exists or workspace conflict detected.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Client exceeded configured per-IP rate limit.
    #[error("rate limit exceeded")]
    RateLimited {
        /// Seconds until the current rate-limit window resets.
        retry_after_secs: u64,
    },

    /// Unexpected internal error (sanitized before returning to clients).
    #[error("internal server error: {0}")]
    Internal(String),
}

impl From<CoreError> for GatewayError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Unauthorized(msg) => Self::Unauthorized(msg),
            CoreError::Forbidden(msg) => Self::Forbidden {
                code: "forbidden",
                message: msg,
            },
            CoreError::SessionNotFound(msg) | CoreError::TemplateNotFound(msg) => {
                Self::NotFound(msg)
            }
            CoreError::SessionAlreadyExists(msg) => Self::Conflict(msg),
            CoreError::WorkspaceConflict { conflicts } => Self::Conflict(format!(
                "workspace conflict on host paths: {}",
                conflicts.join(", ")
            )),
            CoreError::Protocol(e) => Self::BadRequest(e.to_string()),
            CoreError::InvalidConfig(msg)
            | CoreError::SecretMissing(msg)
            | CoreError::WorkspaceSecurity(msg) => Self::BadRequest(msg),
            CoreError::TemplateParse { path, reason } => {
                Self::BadRequest(format!("invalid template '{path}': {reason}"))
            }
            CoreError::Backend(_) | CoreError::Io(_) => {
                // Never leak internal backend/OS error details or secret-adjacent traces.
                Self::Internal("sandbox backend request failed".to_owned())
            }
        }
    }
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        match self {
            Self::Config(message) | Self::BadRequest(message) => (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    code: "bad_request".to_owned(),
                    message,
                }),
            )
                .into_response(),
            Self::Unauthorized(message) => (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    code: "unauthorized".to_owned(),
                    message,
                }),
            )
                .into_response(),
            Self::Forbidden { code, message } => (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    code: code.to_owned(),
                    message,
                }),
            )
                .into_response(),
            Self::NotFound(message) => (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    code: "not_found".to_owned(),
                    message,
                }),
            )
                .into_response(),
            Self::Conflict(message) => (
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    code: "conflict".to_owned(),
                    message,
                }),
            )
                .into_response(),
            Self::RateLimited { retry_after_secs } => {
                let mut res = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(ErrorResponse {
                        code: "rate_limited".to_owned(),
                        message: "too many requests; retry later".to_owned(),
                    }),
                )
                    .into_response();
                if let Ok(val) = axum::http::HeaderValue::from_str(&retry_after_secs.to_string()) {
                    res.headers_mut()
                        .insert(axum::http::header::RETRY_AFTER, val);
                }
                res
            }
            Self::Internal(message) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    code: "internal_error".to_owned(),
                    message,
                }),
            )
                .into_response(),
        }
    }
}
