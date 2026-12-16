//! Authentication provider trait and Phase 1 single-tenant implementation.
//!
//! Enforces ANSSI web session guidelines (`[WEB R23, R24, R26–R33]`):
//! - 256-bit CSPRNG (`SysRng`) single-use `#token=` exchange.
//! - 256-bit session cookie + 128-bit CSRF token.
//! - Constant-time comparison (`subtle::ConstantTimeEq`) on SHA-256 digests so
//!   neither token length nor prefix leaks via timing side-channels.
//! - Phase 2 OIDC (`OidcAuthProvider`) plugs into the same [`AuthProvider`] trait.

use std::collections::BTreeMap;
use std::sync::RwLock;

use async_trait::async_trait;
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::CoreError;
use crate::secrets::SecretValue;

/// Authenticated caller identity used for audit attribution and IDOR checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Stable unique principal identifier (session `owner_id`).
    pub id: String,
    /// Human-readable display label.
    pub display_name: String,
}

/// Credentials returned after redeeming a single-use `#token=`.
#[derive(Debug, Clone)]
pub struct IssuedSessionToken {
    /// 256-bit hex session cookie value (must be sent in `HttpOnly; SameSite=Strict`).
    pub session_cookie: SecretValue,
    /// 128-bit hex CSRF token required on state-changing HTTP requests.
    pub csrf_token: SecretValue,
    /// Authenticated principal bound to this browser session.
    pub principal: Principal,
}

/// Authentication provider abstraction (Phase 1 single-tenant; Phase 2 OIDC).
#[async_trait]
pub trait AuthProvider: Send + Sync {
    /// Redeems a single-use `#token=` once and issues a browser session cookie + CSRF token.
    async fn exchange_one_time_token(&self, token: &str) -> Result<IssuedSessionToken, CoreError>;

    /// Authenticates a browser session cookie and returns `(Principal, expected_csrf_token)`.
    async fn authenticate_cookie(
        &self,
        cookie: &str,
    ) -> Result<(Principal, SecretValue), CoreError>;

    /// Authenticates a CLI `Authorization: Bearer <token>` credential.
    async fn authenticate_bearer(&self, bearer: &str) -> Result<Principal, CoreError>;

    /// Authenticates a reverse-proxy identity header when `--trust-proxy` is enabled.
    async fn authenticate_trusted_proxy_user(&self, subject: &str) -> Result<Principal, CoreError>;

    /// Constant-time verification of a presented CSRF token against the session's expected token.
    fn verify_csrf(&self, expected: &SecretValue, presented: &str) -> bool {
        constant_time_str_eq(expected.expose(), presented)
    }

    /// Revokes an active browser session cookie on logout (ANSSI `[WEB R31]`).
    async fn revoke_session_cookie(&self, _cookie: &str) -> Result<(), CoreError> {
        Ok(())
    }
}

struct ActiveCookieSession {
    cookie_digest: [u8; 32],
    csrf_token: SecretValue,
    principal: Principal,
}

/// Phase 1 single-tenant authentication provider.
pub struct SingleTenantAuthProvider {
    owner: Principal,
    bearer_digest: Option<[u8; 32]>,
    trust_proxy: bool,
    one_time_tokens: RwLock<Vec<[u8; 32]>>,
    cookie_sessions: RwLock<BTreeMap<String, ActiveCookieSession>>,
}

impl std::fmt::Debug for SingleTenantAuthProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleTenantAuthProvider")
            .field("owner", &self.owner)
            .field("has_bearer", &self.bearer_digest.is_some())
            .field("trust_proxy", &self.trust_proxy)
            .finish()
    }
}

impl SingleTenantAuthProvider {
    /// Creates a single-tenant auth provider for `owner` with an optional CLI bearer token.
    #[must_use]
    pub fn new(owner: Principal, bearer_token: Option<&SecretValue>, trust_proxy: bool) -> Self {
        let bearer_digest = bearer_token.map(|t| sha256_bytes(t.expose().as_bytes()));
        Self {
            owner,
            bearer_digest,
            trust_proxy,
            one_time_tokens: RwLock::new(Vec::new()),
            cookie_sessions: RwLock::new(BTreeMap::new()),
        }
    }

    /// Generates and registers a new 256-bit single-use `#token=` for loopback or bootstrap login.
    pub fn issue_one_time_token(&self) -> Result<SecretValue, CoreError> {
        let token = generate_hex_secret(32)?;
        let digest = sha256_bytes(token.expose().as_bytes());
        let mut guard = self
            .one_time_tokens
            .write()
            .map_err(|_| CoreError::Backend("auth one-time token lock poisoned".to_owned()))?;
        guard.push(digest);
        Ok(token)
    }

    /// Revokes an active browser session cookie.
    pub fn revoke_cookie(&self, cookie: &str) -> Result<(), CoreError> {
        let digest_hex = hex::encode(sha256_bytes(cookie.as_bytes()));
        let mut guard = self
            .cookie_sessions
            .write()
            .map_err(|_| CoreError::Backend("auth cookie session lock poisoned".to_owned()))?;
        guard.remove(&digest_hex);
        Ok(())
    }
}

#[async_trait]
impl AuthProvider for SingleTenantAuthProvider {
    async fn exchange_one_time_token(&self, token: &str) -> Result<IssuedSessionToken, CoreError> {
        if token.is_empty() {
            return Err(CoreError::Unauthorized(
                "missing one-time exchange token".to_owned(),
            ));
        }
        let presented = sha256_bytes(token.as_bytes());

        // Scan every pending digest in constant time and atomically consume the match.
        let matched = {
            let mut guard = self
                .one_time_tokens
                .write()
                .map_err(|_| CoreError::Backend("auth one-time token lock poisoned".to_owned()))?;
            let mut found_idx: Option<usize> = None;
            for (idx, stored) in guard.iter().enumerate() {
                if bool::from(stored.ct_eq(&presented)) {
                    found_idx = Some(idx);
                }
            }
            if let Some(idx) = found_idx {
                guard.swap_remove(idx);
                true
            } else {
                false
            }
        };

        if !matched {
            return Err(CoreError::Unauthorized(
                "invalid or already-redeemed exchange token".to_owned(),
            ));
        }

        let session_cookie = generate_hex_secret(32)?;
        let csrf_token = generate_hex_secret(16)?;
        let cookie_digest = sha256_bytes(session_cookie.expose().as_bytes());
        let lookup_key = hex::encode(cookie_digest);

        let mut sessions = self
            .cookie_sessions
            .write()
            .map_err(|_| CoreError::Backend("auth cookie session lock poisoned".to_owned()))?;
        sessions.insert(
            lookup_key,
            ActiveCookieSession {
                cookie_digest,
                csrf_token: csrf_token.clone(),
                principal: self.owner.clone(),
            },
        );

        Ok(IssuedSessionToken {
            session_cookie,
            csrf_token,
            principal: self.owner.clone(),
        })
    }

    async fn authenticate_cookie(
        &self,
        cookie: &str,
    ) -> Result<(Principal, SecretValue), CoreError> {
        if cookie.is_empty() {
            return Err(CoreError::Unauthorized("missing session cookie".to_owned()));
        }
        let presented = sha256_bytes(cookie.as_bytes());
        let lookup_key = hex::encode(presented);

        let guard = self
            .cookie_sessions
            .read()
            .map_err(|_| CoreError::Backend("auth cookie session lock poisoned".to_owned()))?;
        let Some(entry) = guard.get(&lookup_key) else {
            return Err(CoreError::Unauthorized(
                "unknown or expired session cookie".to_owned(),
            ));
        };
        if !bool::from(entry.cookie_digest.ct_eq(&presented)) {
            return Err(CoreError::Unauthorized("invalid session cookie".to_owned()));
        }
        Ok((entry.principal.clone(), entry.csrf_token.clone()))
    }

    async fn authenticate_bearer(&self, bearer: &str) -> Result<Principal, CoreError> {
        let Some(expected) = self.bearer_digest else {
            return Err(CoreError::Unauthorized(
                "bearer authentication is not configured".to_owned(),
            ));
        };
        if bearer.is_empty() {
            return Err(CoreError::Unauthorized("missing bearer token".to_owned()));
        }
        let presented = sha256_bytes(bearer.as_bytes());
        if bool::from(expected.ct_eq(&presented)) {
            Ok(self.owner.clone())
        } else {
            Err(CoreError::Unauthorized("invalid bearer token".to_owned()))
        }
    }

    async fn authenticate_trusted_proxy_user(&self, subject: &str) -> Result<Principal, CoreError> {
        if !self.trust_proxy {
            return Err(CoreError::Unauthorized(
                "trusted reverse-proxy authentication is disabled".to_owned(),
            ));
        }
        let clean = subject.trim();
        if clean.is_empty() || clean.len() > 128 || clean.chars().any(char::is_control) {
            return Err(CoreError::Unauthorized(
                "invalid proxy identity header".to_owned(),
            ));
        }
        Ok(Principal {
            id: clean.to_owned(),
            display_name: clean.to_owned(),
        })
    }

    async fn revoke_session_cookie(&self, cookie: &str) -> Result<(), CoreError> {
        self.revoke_cookie(cookie)
    }
}

/// Generates `byte_len` cryptographically random bytes from the OS CSPRNG and
/// encodes them as lowercase hex inside a zeroized [`SecretValue`].
pub fn generate_hex_secret(byte_len: usize) -> Result<SecretValue, CoreError> {
    let mut raw = vec![0u8; byte_len];
    SysRng
        .try_fill_bytes(&mut raw)
        .map_err(|err| CoreError::Backend(format!("OS CSPRNG failure: {err}")))?;
    let encoded = hex::encode(&raw);
    raw.zeroize();
    Ok(SecretValue::new(encoded))
}

/// Constant-time string comparison via SHA-256 digests so string length does not leak.
#[must_use]
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = sha256_bytes(a.as_bytes());
    let db = sha256_bytes(b.as_bytes());
    bool::from(da.ct_eq(&db))
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_time_token_exchanges_once_and_rejects_replay() {
        let bearer = SecretValue::new("bearer-cli-token-secret-256bit");
        let auth = SingleTenantAuthProvider::new(
            Principal {
                id: "local-user".to_owned(),
                display_name: "Local User".to_owned(),
            },
            Some(&bearer),
            false,
        );

        let ott = match auth.issue_one_time_token() {
            Ok(t) => t,
            Err(err) => panic!("failed to issue one-time token: {err}"),
        };
        assert_eq!(ott.expose().len(), 64); // 256-bit hex

        let issued = match auth.exchange_one_time_token(ott.expose()).await {
            Ok(s) => s,
            Err(err) => panic!("first exchange should succeed: {err}"),
        };
        assert_eq!(issued.session_cookie.expose().len(), 64); // 256-bit hex
        assert_eq!(issued.csrf_token.expose().len(), 32); // 128-bit hex

        // Replay must fail closed.
        assert!(matches!(
            auth.exchange_one_time_token(ott.expose()).await,
            Err(CoreError::Unauthorized(_))
        ));

        // Cookie authentication and CSRF verification succeed.
        let (principal, expected_csrf) = match auth
            .authenticate_cookie(issued.session_cookie.expose())
            .await
        {
            Ok(v) => v,
            Err(err) => panic!("cookie auth should succeed: {err}"),
        };
        assert_eq!(principal.id, "local-user");
        assert!(auth.verify_csrf(&expected_csrf, issued.csrf_token.expose()));
        assert!(!auth.verify_csrf(&expected_csrf, "wrong-csrf"));

        // Bearer works; trusted proxy stays disabled.
        assert!(auth.authenticate_bearer(bearer.expose()).await.is_ok());
        assert!(auth.authenticate_bearer("wrong").await.is_err());
        assert!(auth.authenticate_trusted_proxy_user("alice").await.is_err());
    }
}
