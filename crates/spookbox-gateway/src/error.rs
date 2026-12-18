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
            CoreError::Backend(detail) => {
                // Log sanitized detail server-side for operator diagnostics without leaking
                // internal backend/OS traces over HTTP responses.
                let safe_detail = sanitize_log_detail(&detail);
                tracing::error!(
                    error_kind = "backend",
                    detail = %safe_detail,
                    "sandbox backend request failed"
                );
                Self::Internal("sandbox backend request failed".to_owned())
            }
            CoreError::Io(err) => {
                let safe_detail = sanitize_log_detail(&err.to_string());
                tracing::error!(
                    error_kind = "io",
                    io_kind = ?err.kind(),
                    detail = %safe_detail,
                    "gateway I/O failure"
                );
                Self::Internal("sandbox backend request failed".to_owned())
            }
        }
    }
}

const MAX_LOG_DETAIL_CHARS: usize = 512;

/// Strips control characters and bounds length so backend error details logged
/// server-side cannot inject forged log lines or terminal escape sequences.
fn sanitize_log_detail(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_LOG_DETAIL_CHARS));
    let mut truncated = false;
    for (count, ch) in raw.chars().enumerate() {
        if count >= MAX_LOG_DETAIL_CHARS {
            truncated = true;
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    if truncated {
        out.push_str("...[truncated]");
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_log_detail_strips_control_chars_and_bounds_length() {
        let injected = "line1\nforged\r\x1b[31mred";
        assert_eq!(sanitize_log_detail(injected), "line1 forged  [31mred");

        let huge = "a".repeat(MAX_LOG_DETAIL_CHARS + 64);
        let sanitized = sanitize_log_detail(&huge);
        assert!(sanitized.ends_with("...[truncated]"));
        assert_eq!(
            sanitized.chars().count(),
            MAX_LOG_DETAIL_CHARS + "...[truncated]".len()
        );
    }

    #[test]
    fn backend_error_http_message_remains_sanitized() {
        let gw: GatewayError =
            CoreError::Backend("detailed internal runtime failure".to_owned()).into();
        match gw {
            GatewayError::Internal(msg) => {
                assert_eq!(msg, "sandbox backend request failed");
            }
            other => panic!("expected Internal error, got {other:?}"),
        }
    }
}
