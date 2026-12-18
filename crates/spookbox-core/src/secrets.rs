//! Zeroized secret wrappers and host-side `SecretStore` trait.
//!
//! Secret values are held exclusively in host/gateway memory wrapped in
//! [`SecretValue`] (`Zeroize` + `ZeroizeOnDrop`), redacted from `Debug`,
//! never logged, never persisted to disk, and injected only via
//! `microsandbox` native TLS proxy substitution (`SecretBuilder`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;

use async_trait::async_trait;
use spookbox_protocol::SecretMappingSpec;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CoreError;

/// Memory-only secret string scrubbed automatically on drop (`[RUST R23, R27]`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretValue {
    inner: String,
}

impl SecretValue {
    /// Wraps a sensitive string so its heap bytes are zeroized on drop.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    /// Borrows the raw secret value strictly for passing into a constant-time
    /// comparator or `microsandbox` `SecretBuilder`.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.inner
    }

    /// Returns `true` when the underlying secret string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns a cloned `Zeroizing<String>` copy that scrubs itself on drop.
    #[must_use]
    pub fn to_zeroizing(&self) -> Zeroizing<String> {
        Zeroizing::new(self.inner.clone())
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// A validated secret mapping paired with its resolved host-side value.
#[derive(Clone)]
pub struct ResolvedSecret {
    /// Declarative host-scoping and header-substitution metadata.
    pub spec: SecretMappingSpec,
    /// Sensitive host-side value scrubbed on drop.
    pub value: SecretValue,
}

impl fmt::Debug for ResolvedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSecret")
            .field("name", &self.spec.name)
            .field("env_var", &self.spec.env_var)
            .field("allowed_hosts", &self.spec.allowed_hosts)
            .field("header_fields", &self.spec.header_fields)
            .field("violation_action", &self.spec.violation_action)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Extension point for resolving host-side credentials (Phase 1 env/ephemeral;
/// Phase 2 encrypted per-user secret vault).
#[async_trait]
pub trait SecretStore: Send + Sync {
    /// Resolves a secret by `(owner_id, name)` if present.
    async fn get(&self, owner_id: &str, name: &str) -> Result<Option<SecretValue>, CoreError>;

    /// Stores a memory-only ephemeral secret (for example forwarded by CLI `--secret NAME`).
    async fn put_ephemeral(
        &self,
        owner_id: &str,
        name: &str,
        value: SecretValue,
    ) -> Result<(), CoreError>;

    /// Removes and zeroizes all ephemeral secrets owned by `owner_id`.
    async fn clear_ephemeral(&self, owner_id: &str) -> Result<(), CoreError>;
}

/// Phase 1 single-tenant secret store backed by:
/// 1. Memory-only ephemeral secrets forwarded by the CLI (`zeroize` on drop/clear).
/// 2. Optional explicit host environment variable lookup (disabled by default
///    unless an explicit allowlist mapping or `allow_host_env` is enabled).
#[derive(Debug)]
pub struct EnvAndEphemeralSecretStore {
    ephemeral: RwLock<BTreeMap<(String, String), SecretValue>>,
    env_bindings: BTreeMap<String, String>,
    allow_direct_host_env: bool,
}

impl Default for EnvAndEphemeralSecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl EnvAndEphemeralSecretStore {
    /// Creates an empty memory-only store that does NOT implicitly read arbitrary host env vars.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ephemeral: RwLock::new(BTreeMap::new()),
            env_bindings: BTreeMap::new(),
            allow_direct_host_env: false,
        }
    }

    /// Creates a store allowing lookup from explicitly mapped host environment variables.
    #[must_use]
    pub fn with_env_bindings(env_bindings: BTreeMap<String, String>) -> Self {
        Self {
            ephemeral: RwLock::new(BTreeMap::new()),
            env_bindings,
            allow_direct_host_env: false,
        }
    }

    /// Enables direct host environment lookup for logical secret names (uppercased)
    /// when not found in ephemeral memory or explicit bindings.
    #[must_use]
    pub const fn with_direct_host_env(mut self, enabled: bool) -> Self {
        self.allow_direct_host_env = enabled;
        self
    }

    /// Inserts an explicit `logical_name -> HOST_ENV_VAR` binding.
    pub fn bind_env(&mut self, logical_name: impl Into<String>, host_env_var: impl Into<String>) {
        self.env_bindings
            .insert(logical_name.into(), host_env_var.into());
    }
}

#[async_trait]
impl SecretStore for EnvAndEphemeralSecretStore {
    async fn get(&self, owner_id: &str, name: &str) -> Result<Option<SecretValue>, CoreError> {
        {
            let guard = self.ephemeral.read().map_err(|_| {
                CoreError::Backend("ephemeral secret store lock poisoned".to_owned())
            })?;
            if let Some(val) = guard.get(&(owner_id.to_owned(), name.to_owned())) {
                return Ok(Some(val.clone()));
            }
        }

        if let Some(host_var) = self.env_bindings.get(name)
            && let Ok(val) = std::env::var(host_var)
            && !val.is_empty()
        {
            return Ok(Some(SecretValue::new(val)));
        }

        if self.allow_direct_host_env {
            let candidate = name.to_ascii_uppercase();
            if let Ok(val) = std::env::var(&candidate)
                && !val.is_empty()
            {
                return Ok(Some(SecretValue::new(val)));
            }
        }

        Ok(None)
    }

    async fn put_ephemeral(
        &self,
        owner_id: &str,
        name: &str,
        value: SecretValue,
    ) -> Result<(), CoreError> {
        if value.is_empty() {
            return Err(CoreError::InvalidConfig(format!(
                "ephemeral secret '{name}' must not be empty"
            )));
        }
        let mut guard = self
            .ephemeral
            .write()
            .map_err(|_| CoreError::Backend("ephemeral secret store lock poisoned".to_owned()))?;
        guard.insert((owner_id.to_owned(), name.to_owned()), value);
        Ok(())
    }

    async fn clear_ephemeral(&self, owner_id: &str) -> Result<(), CoreError> {
        let mut guard = self
            .ephemeral
            .write()
            .map_err(|_| CoreError::Backend("ephemeral secret store lock poisoned".to_owned()))?;
        guard.retain(|(owner, _), _| owner != owner_id);
        Ok(())
    }
}

/// Request-scoped secret overlay combining caller-supplied ephemeral secrets
/// (for example CLI `--secret NAME`) with a fallback [`SecretStore`].
///
/// The overlay applies strictly to `owner_id`, never writes to disk or shared
/// state, and automatically zeroizes all secret bytes when dropped.
pub struct OverlaySecretStore<'a> {
    owner_id: &'a str,
    ephemeral: BTreeMap<String, SecretValue>,
    fallback: &'a dyn SecretStore,
}

impl<'a> OverlaySecretStore<'a> {
    /// Creates a request-scoped secret overlay for `owner_id`.
    #[must_use]
    pub fn new(
        owner_id: &'a str,
        ephemeral: BTreeMap<String, SecretValue>,
        fallback: &'a dyn SecretStore,
    ) -> Self {
        Self {
            owner_id,
            ephemeral,
            fallback,
        }
    }
}

#[async_trait]
impl SecretStore for OverlaySecretStore<'_> {
    async fn get(&self, owner_id: &str, name: &str) -> Result<Option<SecretValue>, CoreError> {
        if owner_id == self.owner_id {
            if let Some(val) = self.ephemeral.get(name) {
                return Ok(Some(val.clone()));
            }
            if let Some((_, val)) = self
                .ephemeral
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
            {
                return Ok(Some(val.clone()));
            }
        }
        self.fallback.get(owner_id, name).await
    }

    async fn put_ephemeral(
        &self,
        _owner_id: &str,
        _name: &str,
        _value: SecretValue,
    ) -> Result<(), CoreError> {
        Err(CoreError::Forbidden(
            "request-scoped secret overlay is read-only".to_owned(),
        ))
    }

    async fn clear_ephemeral(&self, _owner_id: &str) -> Result<(), CoreError> {
        Ok(())
    }
}

/// Resolves declarative [`SecretMappingSpec`] entries against a [`SecretStore`]
/// without leaking any raw values in error messages.
pub async fn resolve_secret_mappings(
    store: &dyn SecretStore,
    owner_id: &str,
    mappings: &[SecretMappingSpec],
) -> Result<Vec<ResolvedSecret>, CoreError> {
    let mut resolved = Vec::with_capacity(mappings.len());
    for spec in mappings {
        spec.validate()?;
        let found = match store.get(owner_id, &spec.name).await? {
            Some(v) => Some(v),
            None => store.get(owner_id, &spec.env_var).await?,
        };
        match found {
            Some(value) => resolved.push(ResolvedSecret {
                spec: spec.clone(),
                value,
            }),
            None if spec.required => {
                return Err(CoreError::SecretMissing(spec.name.clone()));
            }
            None => {}
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use spookbox_protocol::SecretViolationPolicy;

    use super::*;

    #[test]
    fn secret_value_debug_redacts_raw_value() {
        let raw = "sk-live-super-sensitive-value-12345";
        let secret = SecretValue::new(raw);
        let debug_str = format!("{secret:?}");
        assert!(!debug_str.contains(raw));
        assert!(debug_str.contains("REDACTED"));

        let resolved = ResolvedSecret {
            spec: SecretMappingSpec {
                name: "openai".to_owned(),
                env_var: "OPENAI_API_KEY".to_owned(),
                allowed_hosts: vec!["api.openai.com".to_owned()],
                header_fields: vec!["authorization".to_owned()],
                required: true,
                violation_action: SecretViolationPolicy::BlockAndLog,
            },
            value: secret,
        };
        let resolved_debug = format!("{resolved:?}");
        assert!(!resolved_debug.contains(raw));
        assert!(resolved_debug.contains("REDACTED"));
    }

    #[tokio::test]
    async fn ephemeral_store_isolates_owners_and_enforces_required_mappings() {
        let store = EnvAndEphemeralSecretStore::new();
        let put = store
            .put_ephemeral("alice", "openai", SecretValue::new("sk-alice-123"))
            .await;
        assert!(put.is_ok());

        let mapping = SecretMappingSpec {
            name: "openai".to_owned(),
            env_var: "OPENAI_API_KEY".to_owned(),
            allowed_hosts: vec!["api.openai.com".to_owned()],
            header_fields: vec!["authorization".to_owned()],
            required: true,
            violation_action: SecretViolationPolicy::BlockAndLog,
        };

        let alice_res =
            match resolve_secret_mappings(&store, "alice", std::slice::from_ref(&mapping)).await {
                Ok(items) => items,
                Err(err) => panic!("expected alice secret resolution to succeed: {err}"),
            };
        assert_eq!(alice_res.len(), 1);
        assert_eq!(
            alice_res.first().map(|s| s.value.expose()),
            Some("sk-alice-123")
        );

        // Bob cannot read Alice's ephemeral secret.
        let bob_res = resolve_secret_mappings(&store, "bob", std::slice::from_ref(&mapping)).await;
        assert!(matches!(bob_res, Err(CoreError::SecretMissing(name)) if name == "openai"));

        // Clearing Alice's ephemeral secrets removes and zeroizes them.
        assert!(store.clear_ephemeral("alice").await.is_ok());
        assert!(
            resolve_secret_mappings(&store, "alice", &[mapping])
                .await
                .is_err()
        );
    }
}
