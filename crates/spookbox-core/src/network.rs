//! Native `microsandbox` `NetworkPolicy` and `SecretBuilder` translation.
//!
//! Spookbox delegates 100% of guest egress enforcement and TLS secret
//! substitution to `microsandbox 0.8.4+` (zero custom Rust MITM proxy).
//!
//! Security defaults:
//! - Default egress mode is [`NetMode::Allowlist`] (default-deny except DNS
//!   to the sandbox gateway plus explicitly declared hostnames, with explicit
//!   defense-in-depth denies for RFC1918, loopback, link-local, metadata
//!   `169.254.169.254`, multicast, and non-DNS host traffic).
//! - Opt-in [`NetMode::Public`] allows public internet egress while still
//!   blocking private, loopback, link-local, metadata, multicast, and host ranges.
//! - Default secret violation action is [`SecretViolationAction::BlockAndLog`],
//!   mitigating upstream `microsandbox` `#2311` DNS TTL expiry false positives
//!   under `block-and-terminate`.

use microsandbox::{NetworkPolicy, NetworkProfile, SecretViolationAction, sandbox::SandboxBuilder};
use spookbox_protocol::{NetMode, SecretViolationPolicy, validate_host_pattern};

use crate::error::CoreError;
use crate::secrets::ResolvedSecret;

/// Validated egress network policy inputs for a sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressConfig {
    /// Selected egress mode (`allowlist` by default).
    pub mode: NetMode,
    /// Hostnames or single-level wildcards (`*.example.com`) permitted in `allowlist` mode.
    pub allow_hosts: Vec<String>,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            mode: NetMode::Allowlist,
            allow_hosts: Vec::new(),
        }
    }
}

impl EgressConfig {
    /// Validates every configured host pattern against strict DNS allowlist rules.
    pub fn validate(&self) -> Result<(), CoreError> {
        for host in &self.allow_hosts {
            validate_host_pattern(host)?;
        }
        Ok(())
    }
}

/// Maps Spookbox's [`SecretViolationPolicy`] to `microsandbox`'s native [`SecretViolationAction`].
#[must_use]
pub const fn map_violation_action(policy: SecretViolationPolicy) -> SecretViolationAction {
    match policy {
        SecretViolationPolicy::BlockAndLog => SecretViolationAction::BlockAndLog,
        SecretViolationPolicy::Block => SecretViolationAction::Block,
        SecretViolationPolicy::BlockAndTerminate => SecretViolationAction::BlockAndTerminate,
    }
}

/// Builds a native `microsandbox` [`NetworkPolicy`] from an [`EgressConfig`].
pub fn build_network_policy(config: &EgressConfig) -> Result<NetworkPolicy, CoreError> {
    config.validate()?;
    match config.mode {
        NetMode::None => Ok(NetworkPolicy::none()),
        NetMode::Public => Ok(NetworkPolicy::from_profiles([NetworkProfile::Public])),
        NetMode::Allowlist => {
            let mut builder = NetworkPolicy::builder()
                .default_deny()
                // Allow sandbox DNS (UDP/TCP 53 to the sandbox gateway) first.
                .egress(|e| e.udp().tcp().port(53).allow_host())
                // Explicitly deny non-public address ranges before domain rules
                // as defense in depth against SSRF and DNS rebinding.
                .egress(|e| {
                    e.deny_private()
                        .deny_loopback()
                        .deny_link_local()
                        .deny_meta()
                        .deny_multicast()
                        .deny_host()
                });

            if !config.allow_hosts.is_empty() {
                let hosts = config.allow_hosts.clone();
                builder = builder.egress(|e| {
                    for host in &hosts {
                        if let Some(suffix) = host.strip_prefix("*.") {
                            let _ = e.allow().domain_suffix(suffix);
                        } else {
                            let _ = e.allow().domain(host);
                        }
                    }
                    e
                });
            }

            builder
                .build()
                .map_err(|err| CoreError::InvalidConfig(format!("invalid network policy: {err}")))
        }
    }
}

/// Applies native `microsandbox` egress policy and proxy-substituted secrets to
/// a [`SandboxBuilder`] without exposing plaintext values to the guest.
pub fn configure_sandbox_network(
    mut builder: SandboxBuilder,
    egress: &EgressConfig,
    secrets: &[ResolvedSecret],
) -> Result<SandboxBuilder, CoreError> {
    if egress.mode == NetMode::None {
        if !secrets.is_empty() {
            return Err(CoreError::InvalidConfig(
                "cannot attach proxy-substituted secrets when net_mode is 'none'".to_owned(),
            ));
        }
        return Ok(builder.disable_network());
    }

    // Ensure every host referenced by a secret mapping is also reachable in allowlist mode.
    let mut effective_egress = egress.clone();
    if effective_egress.mode == NetMode::Allowlist {
        for secret in secrets {
            for host in &secret.spec.allowed_hosts {
                if !effective_egress
                    .allow_hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(host))
                {
                    effective_egress.allow_hosts.push(host.to_ascii_lowercase());
                }
            }
        }
    }

    let policy = build_network_policy(&effective_egress)?;
    builder = builder
        .network(|net| {
            net.policy(policy)
                .dns(|dns| dns.rebind_protection(true))
                .secret_violation_action(SecretViolationAction::BlockAndLog)
        })
        .secret_violation_action(SecretViolationAction::BlockAndLog);

    for resolved in secrets {
        resolved.spec.validate()?;
        let spec = resolved.spec.clone();
        // Zeroizing copy lives only inside this builder closure and is scrubbed on drop.
        let value = resolved.value.to_zeroizing();
        builder = builder.secret(|mut sb| {
            sb = sb
                .env(&spec.env_var)
                .value(value.as_str())
                .require_tls_identity(true)
                .violation_action(map_violation_action(spec.violation_action));
            for host in &spec.allowed_hosts {
                sb = sb.allow(host);
            }
            if !spec.header_fields.is_empty() {
                sb = sb.substitute_in_header_fields(spec.header_fields.iter().cloned());
            }
            sb
        });
    }

    Ok(builder)
}

#[cfg(test)]
mod tests {
    use microsandbox::NetworkAction;

    use super::*;

    #[test]
    fn allowlist_policy_defaults_to_deny_with_dns_private_denies_and_domains() {
        let cfg = EgressConfig {
            mode: NetMode::Allowlist,
            allow_hosts: vec!["api.openai.com".to_owned(), "*.github.com".to_owned()],
        };
        let policy = match build_network_policy(&cfg) {
            Ok(p) => p,
            Err(err) => panic!("expected valid allowlist policy: {err}"),
        };

        assert_eq!(policy.default_egress, NetworkAction::Deny);
        assert_eq!(policy.default_ingress, NetworkAction::Deny);
        // 1 DNS rule + 6 explicit private/local/meta/multicast/host deny rules + 2 domain allow rules.
        assert_eq!(policy.rules.len(), 9);
    }

    #[test]
    fn public_policy_denies_by_default_and_only_allows_dns_and_public() {
        let cfg = EgressConfig {
            mode: NetMode::Public,
            allow_hosts: Vec::new(),
        };
        let policy = match build_network_policy(&cfg) {
            Ok(p) => p,
            Err(err) => panic!("expected valid public policy: {err}"),
        };

        assert_eq!(policy.default_egress, NetworkAction::Deny);
        assert_eq!(policy.rules.len(), 2);
    }

    #[test]
    fn none_policy_denies_all_traffic() {
        let cfg = EgressConfig {
            mode: NetMode::None,
            allow_hosts: Vec::new(),
        };
        let policy = match build_network_policy(&cfg) {
            Ok(p) => p,
            Err(err) => panic!("expected valid none policy: {err}"),
        };
        assert_eq!(policy.default_egress, NetworkAction::Deny);
        assert_eq!(policy.default_ingress, NetworkAction::Deny);
        assert!(policy.rules.is_empty());
    }

    #[test]
    fn rejects_wildcard_star_host_in_egress_config() {
        let cfg = EgressConfig {
            mode: NetMode::Allowlist,
            allow_hosts: vec!["*".to_owned()],
        };
        assert!(build_network_policy(&cfg).is_err());
    }

    #[test]
    fn violation_policy_defaults_to_block_and_log() {
        assert_eq!(
            map_violation_action(SecretViolationPolicy::default()),
            SecretViolationAction::BlockAndLog
        );
    }
}
