//! Single-binary CLI and gateway library for Spookbox.
//!
//! All subcommands (`serve`, `up`/`run`, `attach`, `diff`, `apply`, `ls`, `stop`,
//! `rm`, `templates`) enforce zero plaintext secrets in argv or disk state and
//! speak Spookbox's shared binary `0x00`–`0x05` WebSocket + REST protocol.

pub mod cli;
pub mod client;
pub mod error;
#[cfg(feature = "server")]
pub mod serve;
pub mod state;
pub mod terminal;

use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use spookbox_core::{
    CoreError, SecretValue, TemplateCatalog, WorkspaceLimits, WorkspaceManifest,
    apply_workspace_changes, diff_workspace, pack_sealed_workspace, unpack_sealed_archive,
};
use spookbox_protocol::{CreateSessionRequest, WorkspaceApplyMode, WorkspaceSource};

use crate::cli::{ApplyArgs, AttachArgs, Cli, Command, DiffArgs, TemplatesArgs, UpArgs};
use crate::client::GatewayClient;
use crate::error::CliError;
use crate::state::{LocalSessionState, StateStore};
use crate::terminal::{AttachOutcome, attach_tty, parse_detach_key};

/// Executes a parsed [`Cli`] command and returns the desired process exit code (`0` on success).
pub async fn execute(cli: Cli) -> Result<i32, CliError> {
    let state_store = StateStore::default_location()?;
    execute_with_state_store(cli, &state_store).await
}

/// Executes a parsed [`Cli`] command using an explicit [`StateStore`] (convenient for tests).
pub async fn execute_with_state_store(cli: Cli, state_store: &StateStore) -> Result<i32, CliError> {
    match cli.command {
        Command::Serve(args) => run_serve_command(args).await.map(|()| 0),
        Command::Templates(args) if args.local => run_local_templates(args, cli.json).map(|()| 0),
        other => {
            let bearer = resolve_cli_bearer(cli.token, cli.token_stdin)?;
            let client = GatewayClient::new(&cli.gateway, bearer)?;
            match other {
                Command::Up(args) => run_up(&client, state_store, args, cli.json).await,
                Command::Attach(args) => run_attach(&client, args).await,
                Command::Diff(args) => run_diff(&client, args, cli.json).await.map(|()| 0),
                Command::Apply(args) => run_apply(&client, state_store, args, cli.json)
                    .await
                    .map(|()| 0),
                Command::Ls => run_ls(&client, cli.json).await.map(|()| 0),
                Command::Stop(arg) => {
                    client.stop_session(&arg.session_id).await?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({ "session_id": arg.session_id, "status": "stopped" })
                        );
                    } else {
                        println!("stopped {}", arg.session_id);
                    }
                    Ok(0)
                }
                Command::Rm(arg) => {
                    client.remove_session(&arg.session_id).await?;
                    let _ = state_store.remove(&arg.session_id);
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({ "session_id": arg.session_id, "status": "removed" })
                        );
                    } else {
                        println!("removed {}", arg.session_id);
                    }
                    Ok(0)
                }
                Command::Templates(_) => run_remote_templates(&client, cli.json).await.map(|()| 0),
                Command::Serve(_) => Ok(0),
            }
        }
    }
}

#[cfg(feature = "server")]
async fn run_serve_command(args: crate::cli::ServeArgs) -> Result<(), CliError> {
    crate::serve::run_serve(args).await
}

#[cfg(not(feature = "server"))]
async fn run_serve_command(_args: crate::cli::ServeArgs) -> Result<(), CliError> {
    Err(CliError::FeatureDisabled(
        "spookbox serve requires building with the 'server' Cargo feature".to_owned(),
    ))
}

/// Loads declarative templates from default directories (`/etc/spookbox/templates`,
/// `./templates`, `~/.config/spookbox/templates`) followed by explicit `extra_dirs`
/// (later directories override earlier template IDs cleanly).
pub fn load_template_catalog(extra_dirs: &[PathBuf]) -> Result<TemplateCatalog, CliError> {
    for dir in extra_dirs {
        if !dir.is_dir() {
            return Err(CliError::Usage(format!(
                "templates directory does not exist: {}",
                dir.display()
            )));
        }
    }

    let mut search_dirs = vec![
        PathBuf::from("/etc/spookbox/templates"),
        PathBuf::from("templates"),
    ];
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        search_dirs.push(PathBuf::from(xdg).join("spookbox").join("templates"));
    } else if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        search_dirs.push(
            PathBuf::from(home)
                .join(".config")
                .join("spookbox")
                .join("templates"),
        );
    }
    search_dirs.extend(extra_dirs.iter().cloned());

    let dir_refs: Vec<&Path> = search_dirs.iter().map(PathBuf::as_path).collect();
    Ok(TemplateCatalog::load_from_dirs(&dir_refs)?)
}

fn resolve_cli_bearer(
    token_arg: Option<String>,
    token_stdin: bool,
) -> Result<Option<SecretValue>, CliError> {
    if token_stdin {
        let line = read_single_secret_line("CLI bearer token")?;
        return Ok(Some(line));
    }
    Ok(token_arg
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(SecretValue::new))
}

/// Resolves `--secret NAME` (strictly from host environment, rejecting `KEY=VAL`) and
/// optional `--secret-stdin NAME` into memory-only zeroized [`SecretValue`] entries.
pub fn resolve_forwarded_secrets(
    env_names: &[String],
    stdin_name: Option<&str>,
) -> Result<BTreeMap<String, SecretValue>, CliError> {
    let mut out = BTreeMap::new();
    for raw_name in env_names {
        let name = validate_secret_flag_name(raw_name)?;
        let value = lookup_host_secret_env(&name).ok_or_else(|| {
            CliError::Usage(format!(
                "secret '{name}' not found in host environment (checked '{name}' and '{}')",
                name.to_ascii_uppercase()
            ))
        })?;
        out.insert(name, value);
    }
    if let Some(raw_stdin) = stdin_name {
        let name = validate_secret_flag_name(raw_stdin)?;
        let value = read_single_secret_line(&name)?;
        out.insert(name, value);
    }
    Ok(out)
}

/// Validates a `--secret NAME` / `--secret-stdin NAME` flag, explicitly refusing `NAME=VALUE`
/// so plaintext secret values can never be passed on process argv (`/proc/<pid>/cmdline`).
pub fn validate_secret_flag_name(raw: &str) -> Result<String, CliError> {
    if raw.contains('=') {
        return Err(CliError::Usage(
            "never pass plaintext secret values in --secret (remove '=VALUE'); export the variable in your environment or use --secret-stdin NAME"
                .to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CliError::Usage(format!(
            "invalid secret name '{raw}': expected 1..=64 ASCII alphanumeric, '_', or '-' characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn lookup_host_secret_env(name: &str) -> Option<SecretValue> {
    if let Ok(val) = std::env::var(name)
        && !val.is_empty()
    {
        return Some(SecretValue::new(val));
    }
    let upper = name.to_ascii_uppercase();
    if upper != name
        && let Ok(val) = std::env::var(&upper)
        && !val.is_empty()
    {
        return Some(SecretValue::new(val));
    }
    None
}

fn read_single_secret_line(label: &str) -> Result<SecretValue, CliError> {
    let stdin = std::io::stdin();
    let mut line = String::new();
    let mut handle = stdin.lock();
    handle.read_line(&mut line)?;
    let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
    zeroize::Zeroize::zeroize(&mut line);
    if trimmed.is_empty() {
        return Err(CliError::Usage(format!(
            "expected non-empty secret value on stdin for '{label}'"
        )));
    }
    Ok(SecretValue::new(trimmed))
}

fn parse_env_overrides(raw_pairs: &[String]) -> Result<BTreeMap<String, String>, CliError> {
    let mut map = BTreeMap::new();
    for item in raw_pairs {
        let Some((k, v)) = item.split_once('=') else {
            return Err(CliError::Usage(format!(
                "invalid --env '{item}': expected KEY=VALUE"
            )));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(CliError::Usage(format!(
                "invalid --env '{item}': key must not be empty"
            )));
        }
        map.insert(key.to_owned(), v.to_owned());
    }
    Ok(map)
}

async fn run_up(
    client: &GatewayClient,
    state_store: &StateStore,
    args: UpArgs,
    json_out: bool,
) -> Result<i32, CliError> {
    if args.dir.is_some() && args.git.is_some() {
        return Err(CliError::Usage(
            "cannot specify both a local workspace directory and --git".to_owned(),
        ));
    }

    let detach_key = parse_detach_key(&args.detach_keys)?;
    let forwarded_secrets = resolve_forwarded_secrets(&args.secrets, args.secret_stdin.as_deref())?;
    let env = parse_env_overrides(&args.env_vars)?;

    // Pack the sealed workspace archive BEFORE creating the remote session so local
    // validation fails fast and the gateway defers starting the guest PTY command
    // until workspace extraction completes (`WorkspaceSource::SealedArchive`).
    let prepared_workspace = if let Some(dir) = args.dir {
        let canonical_root = std::fs::canonicalize(&dir).map_err(|err| {
            CliError::Usage(format!(
                "workspace directory '{}' is not accessible: {err}",
                dir.display()
            ))
        })?;
        let packed = pack_sealed_workspace(&canonical_root, &WorkspaceLimits::default())?;
        Some((canonical_root, packed))
    } else {
        None
    };

    let workspace = if let Some(git_url) = args.git {
        WorkspaceSource::GitClone {
            url: git_url,
            git_ref: args.git_ref,
            credential_secret: args.git_secret,
        }
    } else if let Some((_, ref packed)) = prepared_workspace {
        WorkspaceSource::SealedArchive {
            baseline_digest: packed.manifest.baseline_digest.clone(),
        }
    } else {
        WorkspaceSource::Scratch
    };

    let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
    let req = CreateSessionRequest {
        template_id: args.template,
        name: args.name,
        image: args.image,
        command: if args.command.is_empty() {
            None
        } else {
            Some(args.command)
        },
        net_mode: args.net.map(Into::into),
        allow_hosts: args.allow_hosts,
        workspace,
        env,
        cols: Some(cols.max(1)),
        rows: Some(rows.max(1)),
    };
    req.validate()?;

    let mut summary = client.create_session(&req, forwarded_secrets).await?;

    if let Some((host_root, packed)) = prepared_workspace {
        if !packed.skipped_secret_paths.is_empty() && !json_out {
            eprintln!(
                "sealed sync excluded {} secret/sensitive path(s): {}",
                packed.skipped_secret_paths.len(),
                packed.skipped_secret_paths.join(", ")
            );
        }
        if let Err(err) = client
            .upload_workspace(&summary.id, Bytes::from(packed.archive_zst))
            .await
        {
            let _ = client.remove_session(&summary.id).await;
            return Err(err);
        }
        state_store.save(&LocalSessionState {
            session_id: summary.id.clone(),
            host_root,
            baseline_manifest: packed.manifest,
        })?;
        if let Ok(updated) = client.get_session(&summary.id).await {
            summary = updated;
        }
    }

    if args.web {
        let url = client.base_url().as_str();
        if let Err(err) = open_browser_url(url) {
            eprintln!("warning: could not launch browser for {url}: {err}");
        }
    }

    if args.detach {
        if json_out {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            println!("{} ({}) [{}]", summary.id, summary.name, summary.image);
        }
        return Ok(0);
    }

    let ws = client.connect_pty_ws(&summary.id, args.readonly).await?;
    let outcome = attach_tty(ws, args.readonly, detach_key).await?;
    Ok(handle_attach_outcome(&summary.id, outcome))
}

async fn run_attach(client: &GatewayClient, args: AttachArgs) -> Result<i32, CliError> {
    let detach_key = parse_detach_key(&args.detach_keys)?;
    let ws = client
        .connect_pty_ws(&args.session_id, args.readonly)
        .await?;
    let outcome = attach_tty(ws, args.readonly, detach_key).await?;
    Ok(handle_attach_outcome(&args.session_id, outcome))
}

fn handle_attach_outcome(session_id: &str, outcome: AttachOutcome) -> i32 {
    match outcome {
        AttachOutcome::Detached => {
            eprintln!("\r\n[spookbox] detached from {session_id} (sandbox still running)");
            0
        }
        AttachOutcome::Exited { code, signal } => {
            if let Some(sig) = signal {
                eprintln!("\r\n[spookbox] session {session_id} terminated by signal {sig}");
                128 + i32::from(sig)
            } else {
                code.unwrap_or(0)
            }
        }
        AttachOutcome::Disconnected { reason } => {
            eprintln!("\r\n[spookbox] disconnected from {session_id}: {reason}");
            1
        }
    }
}

async fn run_diff(client: &GatewayClient, args: DiffArgs, json_out: bool) -> Result<(), CliError> {
    let diff = client.diff_workspace(&args.session_id).await?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&diff)?);
        return Ok(());
    }
    if diff.entries.is_empty() {
        println!("No workspace changes for {}.", args.session_id);
        return Ok(());
    }
    if !diff.patch.is_empty() {
        print!("{}", diff.patch);
    } else {
        for entry in &diff.entries {
            println!("{:?}: {}", entry.kind, entry.path);
        }
    }
    Ok(())
}

async fn run_apply(
    client: &GatewayClient,
    state_store: &StateStore,
    args: ApplyArgs,
    json_out: bool,
) -> Result<(), CliError> {
    if let Some(patch_dest) = args.patch {
        let diff = client.diff_workspace(&args.session_id).await?;
        if patch_dest.as_os_str() == "-" {
            print!("{}", diff.patch);
        } else {
            std::fs::write(&patch_dest, diff.patch.as_bytes())?;
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "session_id": args.session_id,
                        "patch_path": patch_dest,
                        "changed_files": diff.entries.len(),
                    })
                );
            } else {
                println!(
                    "wrote patch with {} changed file(s) to {}",
                    diff.entries.len(),
                    patch_dest.display()
                );
            }
        }
        return Ok(());
    }

    let saved = state_store.load(&args.session_id)?;
    let host_root = match (&args.dir, &saved) {
        (Some(explicit), _) => explicit.clone(),
        (None, Some(s)) => s.host_root.clone(),
        (None, None) => {
            return Err(CliError::Usage(format!(
                "no saved local workspace directory for '{}'; pass --dir <PATH>",
                args.session_id
            )));
        }
    };

    let baseline = saved
        .as_ref()
        .map(|s| s.baseline_manifest.clone())
        .unwrap_or_else(|| WorkspaceManifest::from_entries(BTreeMap::new()));

    let limits = WorkspaceLimits::default();
    let archive = client.download_workspace(&args.session_id, &limits).await?;
    let guest_files = unpack_sealed_archive(&archive, &limits)?;
    let mode = if args.force {
        WorkspaceApplyMode::Force
    } else {
        WorkspaceApplyMode::Safe
    };

    let empty_baseline_contents = BTreeMap::new();
    let result = match apply_workspace_changes(
        &host_root,
        &baseline,
        &empty_baseline_contents,
        &guest_files,
        mode,
    ) {
        Ok(res) => res,
        Err(CoreError::WorkspaceConflict { conflicts }) => {
            return Err(CliError::WorkspaceConflict { conflicts });
        }
        Err(err) => return Err(CliError::Core(err)),
    };

    if !result.applied && !result.conflicts.is_empty() {
        if json_out {
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        return Err(CliError::WorkspaceConflict {
            conflicts: result.conflicts,
        });
    }

    // Update the saved baseline manifest to match the newly applied workspace so
    // subsequent applies compare against the applied state.
    let updated_manifest = WorkspaceManifest::from_entries(
        guest_files
            .iter()
            .map(|(p, f)| {
                (
                    p.clone(),
                    spookbox_core::ManifestEntry {
                        sha256: f.sha256.clone(),
                        size: u64::try_from(f.bytes.len()).unwrap_or(u64::MAX),
                        mode: f.mode,
                    },
                )
            })
            .collect(),
    );
    let _ = state_store.save(&LocalSessionState {
        session_id: args.session_id.clone(),
        host_root: host_root.clone(),
        baseline_manifest: updated_manifest,
    });

    if json_out {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!(
            "applied {} path(s) in {}",
            result.applied_paths.len(),
            host_root.display()
        );
    }
    Ok(())
}

/// Helper computing a local unified diff from downloaded guest files against a baseline manifest.
pub fn compute_local_diff(
    session_id: &str,
    baseline: &WorkspaceManifest,
    baseline_contents: &BTreeMap<String, Vec<u8>>,
    guest_archive_zst: &[u8],
    limits: &WorkspaceLimits,
) -> Result<spookbox_protocol::WorkspaceDiffResponse, CliError> {
    let guest_files = unpack_sealed_archive(guest_archive_zst, limits)?;
    Ok(diff_workspace(
        session_id,
        baseline,
        baseline_contents,
        &guest_files,
    ))
}

async fn run_ls(client: &GatewayClient, json_out: bool) -> Result<(), CliError> {
    let sessions = client.list_sessions().await?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&sessions)?);
        return Ok(());
    }
    if sessions.is_empty() {
        println!("No active sessions.");
        return Ok(());
    }
    println!(
        "{:<38} {:<18} {:<10} {:<8} IMAGE",
        "ID", "NAME", "STATUS", "PEERS"
    );
    for s in sessions {
        let peers = format!("{}W/{}R", s.active_writers, s.observers);
        println!(
            "{:<38} {:<18} {:<10?} {:<8} {}",
            s.id, s.name, s.status, peers, s.image
        );
    }
    Ok(())
}

async fn run_remote_templates(client: &GatewayClient, json_out: bool) -> Result<(), CliError> {
    let templates = client.list_templates().await?;
    print_templates(&templates, json_out)
}

fn run_local_templates(args: TemplatesArgs, json_out: bool) -> Result<(), CliError> {
    let catalog = load_template_catalog(&args.templates_dir)?;
    print_templates(&catalog.list(), json_out)
}

fn print_templates(
    templates: &[spookbox_protocol::TemplateSpec],
    json_out: bool,
) -> Result<(), CliError> {
    if json_out {
        println!("{}", serde_json::to_string_pretty(templates)?);
        return Ok(());
    }
    if templates.is_empty() {
        println!("No templates available.");
        return Ok(());
    }
    println!("{:<16} {:<12} {:<36} DESCRIPTION", "ID", "NET", "IMAGE");
    for tpl in templates {
        println!(
            "{:<16} {:<12?} {:<36} {}",
            tpl.id, tpl.net_mode, tpl.image, tpl.description
        );
    }
    Ok(())
}

/// Best-effort OS browser opener for `--open` / `--web`.
pub fn open_browser_url(url: &str) -> Result<(), CliError> {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", "", url]);
        c
    };

    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    Ok(())
}

/// Checks whether a local path exists and is a readable file (helper for tests/diagnostics).
#[must_use]
pub fn is_readable_dir(path: &Path) -> bool {
    path.is_dir()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_flag_rejects_inline_plaintext_values() {
        assert!(validate_secret_flag_name("ANTHROPIC_API_KEY=sk-nope").is_err());
        assert!(validate_secret_flag_name("foo=bar").is_err());
        assert!(validate_secret_flag_name("").is_err());
        assert!(validate_secret_flag_name("../bad").is_err());
        assert_eq!(
            validate_secret_flag_name("anthropic_api_key")
                .ok()
                .as_deref(),
            Some("anthropic_api_key")
        );
    }
}
