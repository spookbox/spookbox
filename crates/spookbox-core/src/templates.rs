//! Pure-data declarative template loader (TOML and YAML).
//!
//! Zero agent-specific behavior lives in Rust. Every sandbox environment
//! (plain shell or coding agent) is defined strictly as validated data:
//! OCI image, command, working directory, egress hosts, non-sensitive env,
//! and proxy-substituted secret mappings.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use spookbox_protocol::{
    CreateSessionRequest, NetMode, SecretMappingSpec, TemplateSpec, WorkspaceSource,
    validate_host_pattern,
};

use crate::error::CoreError;
use crate::network::EgressConfig;

/// Maximum template file size (256 KiB) to prevent memory exhaustion on hostile inputs.
pub const MAX_TEMPLATE_FILE_BYTES: u64 = 256 * 1024;

/// Parses and validates a declarative [`TemplateSpec`] from TOML text.
pub fn parse_template_toml(src: &str, source_label: &str) -> Result<TemplateSpec, CoreError> {
    let spec: TemplateSpec = toml::from_str(src).map_err(|err| CoreError::TemplateParse {
        path: source_label.to_owned(),
        reason: err.to_string(),
    })?;
    spec.validate()?;
    Ok(spec)
}

/// Parses and validates a declarative [`TemplateSpec`] from YAML text.
pub fn parse_template_yaml(src: &str, source_label: &str) -> Result<TemplateSpec, CoreError> {
    let spec: TemplateSpec =
        serde_saphyr::from_str(src).map_err(|err| CoreError::TemplateParse {
            path: source_label.to_owned(),
            reason: err.to_string(),
        })?;
    spec.validate()?;
    Ok(spec)
}

/// Resolved launch specification combining an optional template with per-request overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLaunchSpec {
    /// Optional source template identifier.
    pub template_id: Option<String>,
    /// Resolved OCI image reference.
    pub image: String,
    /// Resolved guest command and arguments.
    pub command: Vec<String>,
    /// Working directory inside the guest.
    pub workdir: String,
    /// Effective egress policy configuration.
    pub egress: EgressConfig,
    /// Non-sensitive environment variables.
    pub env: BTreeMap<String, String>,
    /// Declarative secret mappings to resolve against `SecretStore`.
    pub secrets: Vec<SecretMappingSpec>,
    /// Workspace source configuration.
    pub workspace: WorkspaceSource,
    /// Optional vCPU count.
    pub cpus: Option<u8>,
    /// Optional memory limit in MiB.
    pub memory_mib: Option<u32>,
    /// Initial terminal width in columns.
    pub cols: u16,
    /// Initial terminal height in rows.
    pub rows: u16,
}

/// In-memory catalog of validated declarative templates loaded from one or more directories.
#[derive(Debug, Clone, Default)]
pub struct TemplateCatalog {
    templates: BTreeMap<String, TemplateSpec>,
}

impl TemplateCatalog {
    /// Creates an empty template catalog.
    #[must_use]
    pub fn new() -> Self {
        Self {
            templates: BTreeMap::new(),
        }
    }

    /// Inserts a validated template, overwriting any previous entry with the same `id`.
    pub fn insert(&mut self, spec: TemplateSpec) -> Result<(), CoreError> {
        spec.validate()?;
        self.templates.insert(spec.id.clone(), spec);
        Ok(())
    }

    /// Loads `.toml`, `.yaml`, and `.yml` templates from `dirs` in priority order.
    ///
    /// Missing directories are skipped cleanly (for example an optional user
    /// override directory). Later directories override templates from earlier
    /// directories by `id`, whereas duplicate `id`s within the *same* directory
    /// return an error so ambiguous configurations fail loudly.
    pub fn load_from_dirs(dirs: &[&Path]) -> Result<Self, CoreError> {
        let mut catalog = Self::new();
        for dir in dirs {
            if !dir.exists() {
                continue;
            }
            let mut entries = Vec::new();
            for entry_res in fs::read_dir(dir)? {
                let entry = entry_res?;
                entries.push(entry.path());
            }
            entries.sort();

            let mut seen_in_dir = BTreeSet::new();
            for path in entries {
                if !path.is_file() {
                    continue;
                }
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase);
                let Some(ext) = ext else {
                    continue;
                };
                if ext != "toml" && ext != "yaml" && ext != "yml" {
                    continue;
                }
                let meta = fs::metadata(&path)?;
                if meta.len() > MAX_TEMPLATE_FILE_BYTES {
                    return Err(CoreError::TemplateParse {
                        path: path.display().to_string(),
                        reason: format!(
                            "template exceeds max size of {MAX_TEMPLATE_FILE_BYTES} bytes"
                        ),
                    });
                }
                let content = fs::read_to_string(&path)?;
                let label = path.display().to_string();
                let spec = if ext == "toml" {
                    parse_template_toml(&content, &label)?
                } else {
                    parse_template_yaml(&content, &label)?
                };
                if !seen_in_dir.insert(spec.id.clone()) {
                    return Err(CoreError::TemplateParse {
                        path: label,
                        reason: format!(
                            "duplicate template id '{}' within directory {}",
                            spec.id,
                            dir.display()
                        ),
                    });
                }
                catalog.templates.insert(spec.id.clone(), spec);
            }
        }
        Ok(catalog)
    }

    /// Looks up a template by ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&TemplateSpec> {
        self.templates.get(id)
    }

    /// Lists all loaded templates in deterministic `id` order.
    #[must_use]
    pub fn list(&self) -> Vec<TemplateSpec> {
        self.templates.values().cloned().collect()
    }

    /// Resolves a [`CreateSessionRequest`] against this catalog, merging
    /// template defaults with validated per-request overrides.
    pub fn resolve_launch_spec(
        &self,
        req: &CreateSessionRequest,
    ) -> Result<ResolvedLaunchSpec, CoreError> {
        req.validate()?;

        let template = match &req.template_id {
            Some(tid) => Some(
                self.get(tid)
                    .ok_or_else(|| CoreError::TemplateNotFound(tid.clone()))?,
            ),
            None => None,
        };

        let image = req
            .image
            .clone()
            .or_else(|| template.map(|t| t.image.clone()))
            .ok_or_else(|| {
                CoreError::InvalidConfig("either template_id or image must be specified".to_owned())
            })?;

        let command = req
            .command
            .clone()
            .or_else(|| template.map(|t| t.command.clone()))
            .unwrap_or_else(|| vec!["/bin/sh".to_owned()]);

        let workdir = template
            .map(|t| t.workdir.clone())
            .unwrap_or_else(|| "/workspace".to_owned());

        let net_mode = req
            .net_mode
            .or_else(|| template.map(|t| t.net_mode))
            .unwrap_or(NetMode::Allowlist);

        let mut allow_hosts = Vec::new();
        if let Some(tpl) = template {
            for host in &tpl.allowed_hosts {
                if !allow_hosts.iter().any(|h| h == host) {
                    allow_hosts.push(host.clone());
                }
            }
        }
        for host in &req.allow_hosts {
            validate_host_pattern(host)?;
            if !allow_hosts.iter().any(|h| h == host) {
                allow_hosts.push(host.clone());
            }
        }

        let mut env = template.map(|t| t.env.clone()).unwrap_or_default();
        for (k, v) in &req.env {
            env.insert(k.clone(), v.clone());
        }

        let secrets = template.map(|t| t.secrets.clone()).unwrap_or_default();

        let egress = EgressConfig {
            mode: net_mode,
            allow_hosts,
        };
        egress.validate()?;

        Ok(ResolvedLaunchSpec {
            template_id: req.template_id.clone(),
            image,
            command,
            workdir,
            egress,
            env,
            secrets,
            workspace: req.workspace.clone(),
            cpus: template.and_then(|t| t.cpus),
            memory_mib: template.and_then(|t| t.memory_mib),
            cols: req.cols.unwrap_or(80),
            rows: req.rows.unwrap_or(24),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn loads_toml_and_yaml_templates_with_user_override_precedence() {
        let base_dir = match TempDir::new() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };
        let user_dir = match TempDir::new() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };

        let base_toml = r#"
id = "shell"
name = "Base Shell"
image = "docker.io/library/debian:bookworm-slim"
command = ["/bin/bash"]
allowed_hosts = ["deb.debian.org"]
"#;
        let base_yaml = r#"
id: agent-demo
name: Agent Demo
image: ghcr.io/example/agent:1.0
command:
  - /usr/local/bin/agent
allowed_hosts:
  - api.openai.com
secrets:
  - name: openai_key
    env_var: OPENAI_API_KEY
    allowed_hosts:
      - api.openai.com
    header_fields:
      - authorization
    required: true
"#;
        let user_override = r#"
id = "shell"
name = "Custom Shell"
image = "docker.io/library/alpine:3.21"
command = ["/bin/sh"]
allowed_hosts = ["dl-cdn.alpinelinux.org"]
"#;

        assert!(fs::write(base_dir.path().join("shell.toml"), base_toml).is_ok());
        assert!(fs::write(base_dir.path().join("agent.yaml"), base_yaml).is_ok());
        assert!(fs::write(user_dir.path().join("shell.toml"), user_override).is_ok());

        let catalog = match TemplateCatalog::load_from_dirs(&[base_dir.path(), user_dir.path()]) {
            Ok(c) => c,
            Err(err) => panic!("expected template load to succeed: {err}"),
        };

        assert_eq!(catalog.list().len(), 2);
        let shell = match catalog.get("shell") {
            Some(s) => s,
            None => panic!("expected shell template"),
        };
        assert_eq!(shell.name, "Custom Shell");
        assert_eq!(shell.image, "docker.io/library/alpine:3.21");

        let agent = match catalog.get("agent-demo") {
            Some(a) => a,
            None => panic!("expected agent-demo template"),
        };
        assert_eq!(agent.secrets.len(), 1);
    }

    #[test]
    fn rejects_duplicate_template_ids_in_same_directory() {
        let dir = match TempDir::new() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };
        let toml_src = r#"
id = "dup"
name = "First"
image = "debian:bookworm-slim"
command = ["/bin/sh"]
"#;
        assert!(fs::write(dir.path().join("a.toml"), toml_src).is_ok());
        assert!(fs::write(dir.path().join("b.toml"), toml_src).is_ok());

        let res = TemplateCatalog::load_from_dirs(&[dir.path()]);
        assert!(matches!(res, Err(CoreError::TemplateParse { .. })));
    }
}
