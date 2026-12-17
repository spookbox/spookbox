//! ANSSI security headers, strict `Host`/`Origin`/`Sec-Fetch-Site` middleware,
//! and bounded per-IP rate limiting (`[WEB R13–R18, R21, R23, R38]`).

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, HOST, ORIGIN, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS, X_XSS_PROTECTION,
};
use axum::http::{HeaderName, HeaderValue, Method};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use spookbox_core::AuditEventKind;

use crate::GatewayState;
use crate::error::GatewayError;

/// Strict ANSSI-aligned Content-Security-Policy applied to every gateway response.
pub const STRICT_ANSSI_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const PERMISSIONS_POLICY_VALUE: &str =
    "camera=(), microphone=(), geolocation=(), payment=(), usb=()";
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_RATE_KEYS: usize = 8_192;

/// Endpoint rate-limit bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateBucket {
    /// `POST /api/v1/auth/exchange`
    AuthExchange,
    /// `POST /api/v1/sessions`
    SessionCreate,
    /// General `/api/v1/*` requests
    ApiGeneral,
}

#[derive(Debug, Clone, Copy)]
struct WindowEntry {
    window_start: Instant,
    count: u32,
}

/// Bounded in-memory fixed-window rate limiter keyed by `(client_ip, bucket)`.
#[derive(Debug)]
pub struct RateLimiter {
    auth_per_min: u32,
    create_per_min: u32,
    api_per_min: u32,
    entries: Mutex<HashMap<(IpAddr, RateBucket), WindowEntry>>,
}

impl RateLimiter {
    /// Creates a new per-IP rate limiter.
    #[must_use]
    pub fn new(auth_per_min: u32, create_per_min: u32, api_per_min: u32) -> Self {
        Self {
            auth_per_min,
            create_per_min,
            api_per_min,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Consumes one request token for `(ip, bucket)` or returns `GatewayError::RateLimited`.
    pub fn check(&self, ip: IpAddr, bucket: RateBucket) -> Result<(), GatewayError> {
        let limit = match bucket {
            RateBucket::AuthExchange => self.auth_per_min,
            RateBucket::SessionCreate => self.create_per_min,
            RateBucket::ApiGeneral => self.api_per_min,
        };
        if limit == 0 {
            return Ok(());
        }

        let now = Instant::now();
        let Ok(mut guard) = self.entries.lock() else {
            return Ok(());
        };

        if guard.len() >= MAX_TRACKED_RATE_KEYS {
            guard.retain(|_, v| now.duration_since(v.window_start) < RATE_LIMIT_WINDOW);
            if guard.len() >= MAX_TRACKED_RATE_KEYS {
                // Fail closed under extreme table saturation rather than allocating unboundedly.
                return Err(GatewayError::RateLimited {
                    retry_after_secs: 60,
                });
            }
        }

        let entry = guard.entry((ip, bucket)).or_insert(WindowEntry {
            window_start: now,
            count: 0,
        });

        let elapsed = now.duration_since(entry.window_start);
        if elapsed >= RATE_LIMIT_WINDOW {
            entry.window_start = now;
            entry.count = 1;
            return Ok(());
        }

        if entry.count >= limit {
            let remaining = RATE_LIMIT_WINDOW.saturating_sub(elapsed).as_secs().max(1);
            return Err(GatewayError::RateLimited {
                retry_after_secs: remaining,
            });
        }

        entry.count = entry.count.saturating_add(1);
        Ok(())
    }
}

/// Extracts the caller IP for rate limiting, respecting `X-Forwarded-For` ONLY when `trust_proxy` is enabled.
#[must_use]
pub fn extract_client_ip(req: &Request, trust_proxy: bool) -> IpAddr {
    if trust_proxy
        && let Some(xff) = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
    {
        // Take the rightmost valid IP appended by the immediate trusted reverse proxy.
        for candidate in xff.rsplit(',') {
            if let Ok(ip) = candidate.trim().parse::<IpAddr>() {
                return ip;
            }
        }
    }
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |ci| ci.0.ip())
}

/// Middleware enforcing ANSSI security response headers, strict `Host`/`Origin` allowlists,
/// `Sec-Fetch-Site: cross-site` rejection on `/api/*`, and per-IP rate limiting.
pub async fn security_middleware(
    State(state): State<GatewayState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    let is_api = path.starts_with("/api/");

    // 1. Enforce strict Host header allowlist on every request (prevents DNS rebinding).
    let host_ok = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| state.allowlist.is_host_allowed(h));
    if !host_ok {
        let mut meta = BTreeMap::new();
        meta.insert("reason".to_owned(), "host_not_allowed".to_owned());
        meta.insert("path".to_owned(), path.clone());
        state.hub.audit().log(
            AuditEventKind::AuthFailure,
            "anonymous",
            None,
            "denied",
            meta,
        );
        let mut res = GatewayError::Forbidden {
            code: "forbidden_host",
            message: "request Host header is not allowlisted".to_owned(),
        }
        .into_response();
        apply_security_headers(&mut res, is_api);
        return res;
    }

    // 2. Enforce strict Origin allowlist whenever an Origin header is supplied.
    if let Some(origin_val) = req.headers().get(ORIGIN) {
        let origin_ok = origin_val
            .to_str()
            .ok()
            .is_some_and(|o| state.allowlist.is_origin_allowed(o));
        if !origin_ok {
            let mut meta = BTreeMap::new();
            meta.insert("reason".to_owned(), "origin_not_allowed".to_owned());
            meta.insert("path".to_owned(), path.clone());
            state.hub.audit().log(
                AuditEventKind::AuthFailure,
                "anonymous",
                None,
                "denied",
                meta,
            );
            let mut res = GatewayError::Forbidden {
                code: "forbidden_origin",
                message: "request Origin header is not allowlisted".to_owned(),
            }
            .into_response();
            apply_security_headers(&mut res, is_api);
            return res;
        }
    }

    // 3. Reject cross-site browser fetches targeting /api/* (defense-in-depth alongside CSRF/Origin).
    if is_api
        && let Some(fetch_site) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
        && fetch_site.eq_ignore_ascii_case("cross-site")
    {
        let mut meta = BTreeMap::new();
        meta.insert("reason".to_owned(), "cross_site_fetch".to_owned());
        meta.insert("path".to_owned(), path.clone());
        state.hub.audit().log(
            AuditEventKind::AuthFailure,
            "anonymous",
            None,
            "denied",
            meta,
        );
        let mut res = GatewayError::Forbidden {
            code: "forbidden_origin",
            message: "cross-site API request rejected".to_owned(),
        }
        .into_response();
        apply_security_headers(&mut res, true);
        return res;
    }

    // 4. Per-IP rate limiting on API routes.
    if is_api {
        let client_ip = extract_client_ip(&req, state.config.trust_proxy);
        let specific_bucket = if method == Method::POST && path == "/api/v1/auth/exchange" {
            Some(RateBucket::AuthExchange)
        } else if method == Method::POST && path == "/api/v1/sessions" {
            Some(RateBucket::SessionCreate)
        } else {
            None
        };

        if let Some(bucket) = specific_bucket
            && let Err(err) = state.rate_limiter.check(client_ip, bucket)
        {
            let mut res = err.into_response();
            apply_security_headers(&mut res, true);
            return res;
        }

        if path != "/api/v1/health"
            && let Err(err) = state.rate_limiter.check(client_ip, RateBucket::ApiGeneral)
        {
            let mut res = err.into_response();
            apply_security_headers(&mut res, true);
            return res;
        }
    }

    let mut response = next.run(req).await;
    apply_security_headers(&mut response, is_api);
    response
}

/// Applies strict ANSSI security response headers to every HTTP response.
pub fn apply_security_headers(response: &mut Response, is_api: bool) {
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_ANSSI_CSP),
    );
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_XSS_PROTECTION, HeaderValue::from_static("0"));
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY_VALUE),
    );
    if is_api {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}
