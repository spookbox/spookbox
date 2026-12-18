#![cfg(feature = "server")]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use clap::Parser;
use spookbox_cli::cli::Cli;
use spookbox_cli::client::GatewayClient;
use spookbox_cli::error::CliError;
use spookbox_cli::execute_with_state_store;
use spookbox_cli::state::StateStore;
use spookbox_cli::terminal::{AttachOutcome, attach_stream};
use spookbox_core::{
    AuditLogger, EnvAndEphemeralSecretStore, FakeBackend, MemoryAuditSink, Principal, SecretValue,
    SessionHub, SessionHubConfig, SingleTenantAuthProvider, TemplateCatalog, WorkspaceLimits,
    pack_sealed_workspace, unpack_sealed_archive,
};
use spookbox_gateway::{GatewayBackendKind, GatewayConfig, GatewayServer};
use spookbox_protocol::{
    CreateSessionRequest, NetMode, SecretViolationPolicy, SessionStatus, WorkspaceSource,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::sync::{mpsc, oneshot};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TEST_BEARER: &str = "spookbox-test-bearer-for-e2e-suite";

struct TestHarness {
    base_url: String,
    backend: Arc<FakeBackend>,
    audit_sink: Arc<MemoryAuditSink>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: tokio::task::JoinHandle<()>,
}

impl TestHarness {
    async fn start(catalog: TemplateCatalog) -> Result<Self, Box<dyn std::error::Error>> {
        let backend = Arc::new(FakeBackend::new().with_echo_stdin(false));
        let audit_sink = Arc::new(MemoryAuditSink::new());
        let audit = AuditLogger::new(audit_sink.clone());
        let secrets = Arc::new(EnvAndEphemeralSecretStore::new());
        let hub = Arc::new(SessionHub::new(
            backend.clone(),
            catalog,
            secrets,
            audit,
            SessionHubConfig::default(),
        ));

        let bearer_secret = SecretValue::new(TEST_BEARER);
        let auth = Arc::new(SingleTenantAuthProvider::new(
            Principal {
                id: "e2e-owner".to_owned(),
                display_name: "E2E Owner".to_owned(),
            },
            Some(&bearer_secret),
            false,
        ));

        let config = GatewayConfig {
            backend: GatewayBackendKind::Fake,
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            ..GatewayConfig::default()
        };
        let server = GatewayServer::bind(config, hub, auth).await?;
        let addr = server.local_addr();
        let base_url = format!("http://{addr}");

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let _ = server
                .serve_until(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok(Self {
            base_url,
            backend,
            audit_sink,
            shutdown_tx: Some(shutdown_tx),
            server_task,
        })
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.server_task.await;
    }
}

fn repo_templates_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("templates")
}

fn load_repo_templates() -> Result<TemplateCatalog, Box<dyn std::error::Error>> {
    let dir = repo_templates_dir();
    let dirs: [&Path; 1] = [dir.as_path()];
    Ok(TemplateCatalog::load_from_dirs(&dirs)?)
}

#[test]
fn starter_templates_directory_loads_and_validates() -> TestResult {
    let catalog = load_repo_templates()?;
    let templates = catalog.list();
    let ids: Vec<&str> = templates.iter().map(|t| t.id.as_str()).collect();

    for expected in ["shell", "opencode", "claude-code", "codex", "pi"] {
        assert!(
            ids.contains(&expected),
            "missing starter template '{expected}'; loaded: {ids:?}"
        );
    }

    for tpl in &templates {
        tpl.validate()?;
        assert_eq!(
            tpl.net_mode,
            NetMode::Allowlist,
            "starter template '{}' must default to allowlist egress",
            tpl.id
        );
        for secret in &tpl.secrets {
            assert_eq!(
                secret.violation_action,
                SecretViolationPolicy::BlockAndLog,
                "secret '{}' in template '{}' must default to block_and_log",
                secret.name,
                tpl.id
            );
            assert!(
                !secret.header_fields.is_empty(),
                "secret '{}' in template '{}' must restrict header_fields",
                secret.name,
                tpl.id
            );
        }
    }

    let Some(shell_tpl) = catalog.get("shell") else {
        return Err("missing starter shell template".into());
    };
    assert_eq!(
        shell_tpl.image, "spookbox-shell:local",
        "shell template must point at the sync-capable BYO image (images/shell.Containerfile)"
    );

    Ok(())
}

#[tokio::test]
async fn cli_up_diff_apply_conflict_fail_closed_and_patch_flow() -> TestResult {
    let catalog = load_repo_templates()?;
    let harness = TestHarness::start(catalog).await?;

    let state_tmp = tempfile::tempdir()?;
    let state_store = StateStore::new(state_tmp.path().to_path_buf());

    let host_ws = tempfile::tempdir()?;
    let src_dir = host_ws.path().join("src");
    std::fs::create_dir_all(&src_dir)?;
    std::fs::create_dir_all(host_ws.path().join(".aws"))?;

    std::fs::write(
        src_dir.join("main.rs"),
        b"fn main() {\n    println!(\"v1\");\n}\n",
    )?;
    std::fs::write(host_ws.path().join("README.md"), b"# Project\n")?;
    std::fs::write(host_ws.path().join(".env.example"), b"EXAMPLE=1\n")?;
    // Default-deny secret files that MUST NEVER leave the host.
    std::fs::write(
        host_ws.path().join(".env"),
        b"LOCAL_ONLY=secret-stay-host\n",
    )?;
    std::fs::write(host_ws.path().join("private.key"), b"dummy-key-material\n")?;
    std::fs::write(
        host_ws.path().join(".aws").join("credentials"),
        b"[default]\n",
    )?;

    let ws_arg = host_ws.path().display().to_string();
    let up_cli = Cli::try_parse_from([
        "spookbox",
        "--gateway",
        &harness.base_url,
        "--token",
        TEST_BEARER,
        "up",
        &ws_arg,
        "--template",
        "shell",
        "--detach",
    ])?;
    let up_exit = execute_with_state_store(up_cli, &state_store).await?;
    assert_eq!(up_exit, 0);

    let client = GatewayClient::new(&harness.base_url, Some(SecretValue::new(TEST_BEARER)))?;
    let sessions = client.list_sessions().await?;
    assert_eq!(sessions.len(), 1);
    let Some(session) = sessions.first() else {
        return Err("expected one created session".into());
    };
    assert_eq!(session.status, SessionStatus::Running);
    let sid = session.id.clone();

    // Verify guest workspace extraction completed BEFORE `spawn_pty` launched the command.
    let files_at_spawn = harness
        .backend
        .workspace_files_at_pty_spawn(&sid)
        .await
        .ok_or("expected spawn_pty to have run after workspace upload")?;
    assert!(
        files_at_spawn.iter().any(|p| p == "/workspace/src/main.rs"),
        "expected /workspace/src/main.rs present at spawn_pty time, got: {files_at_spawn:?}"
    );
    assert!(
        files_at_spawn.iter().any(|p| p == "/workspace/README.md"),
        "expected /workspace/README.md present at spawn_pty time, got: {files_at_spawn:?}"
    );
    assert!(
        !files_at_spawn.iter().any(|p| p.ends_with("/.env")),
        "denied .env file must never exist at spawn_pty time"
    );

    // Verify local baseline state excludes denied secret paths.
    let saved = state_store
        .load(&sid)?
        .ok_or("expected saved LocalSessionState after spookbox up")?;
    assert!(saved.baseline_manifest.entries.contains_key("src/main.rs"));
    assert!(saved.baseline_manifest.entries.contains_key(".env.example"));
    assert!(!saved.baseline_manifest.entries.contains_key(".env"));
    assert!(!saved.baseline_manifest.entries.contains_key("private.key"));
    assert!(
        !saved
            .baseline_manifest
            .entries
            .contains_key(".aws/credentials")
    );

    // Verify guest archive received safe files and ZERO denied secret files.
    let initial_archive = client
        .download_workspace(&sid, &WorkspaceLimits::default())
        .await?;
    let initial_guest_files = unpack_sealed_archive(&initial_archive, &WorkspaceLimits::default())?;
    assert!(initial_guest_files.contains_key("src/main.rs"));
    assert!(initial_guest_files.contains_key("README.md"));
    assert!(initial_guest_files.contains_key(".env.example"));
    assert!(!initial_guest_files.contains_key(".env"));
    assert!(!initial_guest_files.contains_key("private.key"));
    assert!(!initial_guest_files.contains_key(".aws/credentials"));

    // Mutate guest files inside the sandbox.
    harness
        .backend
        .write_workspace_file(
            &sid,
            "src/main.rs",
            b"fn main() {\n    println!(\"from guest\");\n}\n".to_vec(),
            0o644,
        )
        .await?;
    harness
        .backend
        .write_workspace_file(&sid, "src/added.txt", b"new guest file\n".to_vec(), 0o644)
        .await?;

    // Verify `diff` reports both changes.
    let diff = client.diff_workspace(&sid).await?;
    assert_eq!(diff.entries.len(), 2);
    assert!(diff.patch.contains("from guest"));
    assert!(diff.patch.contains("new guest file"));

    let diff_cli = Cli::try_parse_from([
        "spookbox",
        "--gateway",
        &harness.base_url,
        "--token",
        TEST_BEARER,
        "diff",
        &sid,
    ])?;
    assert_eq!(execute_with_state_store(diff_cli, &state_store).await?, 0);

    // Edit `src/main.rs` on the host after `up` to induce a host-side conflict.
    std::fs::write(
        src_dir.join("main.rs"),
        b"fn main() {\n    println!(\"concurrent host edit\");\n}\n",
    )?;

    // Safe `spookbox apply` MUST fail closed with WorkspaceConflict (exit code 2)
    // and leave EVERY host file untouched.
    let safe_apply_cli = Cli::try_parse_from([
        "spookbox",
        "--gateway",
        &harness.base_url,
        "--token",
        TEST_BEARER,
        "apply",
        &sid,
    ])?;
    let safe_err = match execute_with_state_store(safe_apply_cli, &state_store).await {
        Ok(_) => return Err("expected Safe apply to fail closed on host conflict".into()),
        Err(err) => err,
    };
    assert_eq!(safe_err.exit_code(), 2);
    match &safe_err {
        CliError::WorkspaceConflict { conflicts } => {
            assert!(
                conflicts.iter().any(|p| p == "src/main.rs"),
                "expected src/main.rs conflict, got {conflicts:?}"
            );
        }
        other => return Err(format!("expected WorkspaceConflict, got {other:?}").into()),
    }
    assert_eq!(
        std::fs::read_to_string(src_dir.join("main.rs"))?,
        "fn main() {\n    println!(\"concurrent host edit\");\n}\n"
    );
    assert!(!src_dir.join("added.txt").exists());

    // `spookbox apply --patch <file>` writes unified diff without modifying host files.
    let patch_file = state_tmp.path().join("changes.patch");
    let patch_arg = patch_file.display().to_string();
    let patch_cli = Cli::try_parse_from([
        "spookbox",
        "--gateway",
        &harness.base_url,
        "--token",
        TEST_BEARER,
        "apply",
        &sid,
        "--patch",
        &patch_arg,
    ])?;
    assert_eq!(execute_with_state_store(patch_cli, &state_store).await?, 0);
    let written_patch = std::fs::read_to_string(&patch_file)?;
    assert!(written_patch.contains("from guest"));
    assert_eq!(
        std::fs::read_to_string(src_dir.join("main.rs"))?,
        "fn main() {\n    println!(\"concurrent host edit\");\n}\n"
    );

    // `spookbox apply --force` overrides host conflict while preserving host-only `.env`.
    let force_cli = Cli::try_parse_from([
        "spookbox",
        "--gateway",
        &harness.base_url,
        "--token",
        TEST_BEARER,
        "apply",
        &sid,
        "--force",
    ])?;
    assert_eq!(execute_with_state_store(force_cli, &state_store).await?, 0);
    assert_eq!(
        std::fs::read_to_string(src_dir.join("main.rs"))?,
        "fn main() {\n    println!(\"from guest\");\n}\n"
    );
    assert_eq!(
        std::fs::read_to_string(src_dir.join("added.txt"))?,
        "new guest file\n"
    );
    assert_eq!(
        std::fs::read_to_string(host_ws.path().join(".env"))?,
        "LOCAL_ONLY=secret-stay-host\n"
    );

    // Stop and remove the session; confirm local state is cleaned up.
    let stop_cli = Cli::try_parse_from([
        "spookbox",
        "--gateway",
        &harness.base_url,
        "--token",
        TEST_BEARER,
        "stop",
        &sid,
    ])?;
    assert_eq!(execute_with_state_store(stop_cli, &state_store).await?, 0);

    let rm_cli = Cli::try_parse_from([
        "spookbox",
        "--gateway",
        &harness.base_url,
        "--token",
        TEST_BEARER,
        "rm",
        &sid,
    ])?;
    assert_eq!(execute_with_state_store(rm_cli, &state_store).await?, 0);
    assert!(client.list_sessions().await?.is_empty());
    assert!(state_store.load(&sid)?.is_none());

    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn cli_simultaneous_active_writer_and_readonly_attach_over_binary_ws() -> TestResult {
    let catalog = load_repo_templates()?;
    let harness = TestHarness::start(catalog).await?;
    let client = GatewayClient::new(&harness.base_url, Some(SecretValue::new(TEST_BEARER)))?;

    let summary = client
        .create_session(
            &CreateSessionRequest {
                template_id: Some("shell".to_owned()),
                name: Some("multi-client".to_owned()),
                image: None,
                command: None,
                net_mode: None,
                allow_hosts: Vec::new(),
                env: BTreeMap::new(),
                workspace: WorkspaceSource::Scratch,
                cols: Some(80),
                rows: Some(24),
            },
            BTreeMap::new(),
        )
        .await?;
    let sid = summary.id.clone();

    let writer_ws = client.connect_pty_ws(&sid, false).await?;
    let ro_ws = client.connect_pty_ws(&sid, true).await?;

    let (mut writer_in_tx, writer_in_rx) = duplex(1024);
    let (writer_out_tx, mut writer_out_rx) = duplex(8192);
    let (writer_resize_tx, writer_resize_rx) = mpsc::channel(16);

    let (mut ro_in_tx, ro_in_rx) = duplex(1024);
    let (ro_out_tx, mut ro_out_rx) = duplex(8192);
    let (ro_resize_tx, ro_resize_rx) = mpsc::channel(16);

    let writer_handle = tokio::spawn(async move {
        attach_stream(
            writer_ws,
            writer_in_rx,
            writer_out_tx,
            (80, 24),
            Some(writer_resize_rx),
            false,
            Some(0x1d),
        )
        .await
    });
    let ro_handle = tokio::spawn(async move {
        attach_stream(
            ro_ws,
            ro_in_rx,
            ro_out_tx,
            (80, 24),
            Some(ro_resize_rx),
            true,
            Some(0x1d),
        )
        .await
    });

    // Wait briefly for both peers to register with the PTY hub.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Active writer sends stdin + resize; readonly client attempts both and must be ignored.
    writer_in_tx.write_all(b"hello-from-writer\n").await?;
    let _ = writer_resize_tx.send((120, 40)).await;

    ro_in_tx.write_all(b"blocked-readonly-input\n").await?;
    let _ = ro_resize_tx.send((66, 22)).await;

    // Poll until backend observes writer input and resize.
    let mut writer_seen = false;
    for _ in 0..40 {
        let inputs = harness.backend.recorded_inputs(&sid).await;
        let resizes = harness.backend.recorded_resizes(&sid).await;
        if inputs.iter().any(|b| b == b"hello-from-writer\n") && resizes.contains(&(120, 40)) {
            writer_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        writer_seen,
        "backend did not receive active writer input/resize"
    );

    let recorded_inputs = harness.backend.recorded_inputs(&sid).await;
    assert!(
        !recorded_inputs
            .iter()
            .any(|b| b == b"blocked-readonly-input\n"),
        "readonly observer input must never reach backend"
    );
    let recorded_resizes = harness.backend.recorded_resizes(&sid).await;
    assert!(
        !recorded_resizes.contains(&(66, 22)),
        "readonly observer resize must never reach backend"
    );

    // Push PTY output with a cross-chunk OSC 52 clipboard-read query (`ESC ] 52 ; c ; ? BEL`).
    harness
        .backend
        .push_pty_output(&sid, Bytes::from_static(b"BEFORE\x1b]52;c;"))
        .await?;
    harness
        .backend
        .push_pty_output(&sid, Bytes::from_static(b"?\x07AFTER\n"))
        .await?;

    // Detach active writer via Ctrl-] (`0x1d`) while session remains alive.
    tokio::time::sleep(Duration::from_millis(60)).await;
    writer_in_tx.write_all(&[0x1d]).await?;

    let writer_outcome = tokio::time::timeout(Duration::from_secs(5), writer_handle).await???;
    assert_eq!(writer_outcome, AttachOutcome::Detached);

    let mut writer_rendered = Vec::new();
    let _ = writer_out_rx.read_to_end(&mut writer_rendered).await?;
    let writer_text = String::from_utf8_lossy(&writer_rendered);
    assert!(
        writer_text.contains("BEFORE") && writer_text.contains("AFTER"),
        "writer missed normal output: {writer_text:?}"
    );
    assert!(
        !writer_text.contains("]52;c;?"),
        "OSC 52 read query leaked to active writer"
    );

    // Push post-detach output and terminate guest process with exit code 42;
    // readonly observer must receive the post-detach output AND exit code 42.
    harness
        .backend
        .push_pty_output(&sid, Bytes::from_static(b"STILL_ALIVE\n"))
        .await?;
    harness.backend.trigger_exit(&sid, 42).await?;

    let ro_outcome = tokio::time::timeout(Duration::from_secs(5), ro_handle).await???;
    assert_eq!(
        ro_outcome,
        AttachOutcome::Exited {
            code: Some(42),
            signal: None
        }
    );

    let mut ro_rendered = Vec::new();
    let _ = ro_out_rx.read_to_end(&mut ro_rendered).await?;
    let ro_text = String::from_utf8_lossy(&ro_rendered);
    assert!(
        ro_text.contains("BEFORE") && ro_text.contains("AFTER") && ro_text.contains("STILL_ALIVE"),
        "readonly observer missed output: {ro_text:?}"
    );
    assert!(
        !ro_text.contains("]52;c;?"),
        "OSC 52 read query leaked to readonly observer"
    );

    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn cli_ephemeral_secret_forwarding_zero_leaks_in_audit_or_persistence() -> TestResult {
    let catalog = load_repo_templates()?;
    let harness = TestHarness::start(catalog).await?;
    let client = GatewayClient::new(&harness.base_url, Some(SecretValue::new(TEST_BEARER)))?;

    let req = CreateSessionRequest {
        template_id: Some("claude-code".to_owned()),
        name: Some("secret-check".to_owned()),
        image: None,
        command: None,
        net_mode: None,
        allow_hosts: Vec::new(),
        env: BTreeMap::new(),
        workspace: WorkspaceSource::Scratch,
        cols: Some(80),
        rows: Some(24),
    };

    // Missing required secret (`anthropic_api_key`) MUST fail closed.
    assert!(
        client.create_session(&req, BTreeMap::new()).await.is_err(),
        "claude-code template must fail closed when anthropic_api_key is absent"
    );

    // Forwarding via request-scoped ephemeral_secrets (matched case-insensitively from env name)
    // MUST succeed and pass the resolved secret solely to the sandbox spec.
    let secret_sentinel = "spookbox-ephemeral-secret-sentinel-value";
    let mut ephemeral = BTreeMap::new();
    ephemeral.insert(
        "ANTHROPIC_API_KEY".to_owned(),
        SecretValue::new(secret_sentinel),
    );

    let summary = client.create_session(&req, ephemeral).await?;
    let spec = harness
        .backend
        .sandbox_spec(&summary.id)
        .await
        .ok_or("expected recorded sandbox spec")?;
    assert_eq!(spec.secrets.len(), 1);
    let Some(resolved) = spec.secrets.first() else {
        return Err("expected one resolved secret".into());
    };
    assert_eq!(resolved.spec.name, "anthropic_api_key");
    assert_eq!(resolved.spec.allowed_hosts, vec!["api.anthropic.com"]);
    assert_eq!(resolved.value.expose(), secret_sentinel);

    // Ephemeral secret MUST NOT persist across subsequent requests.
    assert!(
        client.create_session(&req, BTreeMap::new()).await.is_err(),
        "ephemeral secret must be scrubbed immediately after session creation"
    );

    // Zero occurrences of the secret sentinel or bearer token may appear in audit logs.
    for line in harness.audit_sink.json_lines() {
        assert!(
            !line.contains(secret_sentinel),
            "secret leaked into audit log: {line}"
        );
        assert!(
            !line.contains(TEST_BEARER),
            "bearer token leaked into audit log: {line}"
        );
    }

    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn cli_serve_binary_starts_exposes_health_and_loopback_login_url() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_spookbox");
    let templates_dir = repo_templates_dir();

    let mut child = ProcessCommand::new(bin)
        .args([
            "serve",
            "--backend",
            "fake",
            "--listen",
            "127.0.0.1:0",
            "--templates-dir",
        ])
        .arg(&templates_dir)
        .env("SPOOKBOX_AUTH_TOKEN", TEST_BEARER)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    let Some(stderr) = child.stderr.take() else {
        let _ = child.kill();
        return Err("failed to capture child stderr".into());
    };

    // Read startup banner lines on a blocking thread so we can extract the dynamically bound URL.
    let startup_info = tokio::task::spawn_blocking(move || -> Result<(String, String), String> {
        let reader = BufReader::new(stderr);
        let mut origin = None;
        let mut login_url = None;
        for line_res in reader.lines() {
            let line = line_res.map_err(|e| e.to_string())?;
            if let Some(rest) = line.split("listening on ").nth(1)
                && let Some(url) = rest.split_whitespace().next()
            {
                origin = Some(url.to_owned());
            }
            if let Some(rest) = line.split("browser sign-in (single-use): ").nth(1) {
                login_url = Some(rest.trim().to_owned());
            }
            if origin.is_some() && login_url.is_some() {
                break;
            }
        }
        match (origin, login_url) {
            (Some(o), Some(l)) => Ok((o, l)),
            _ => Err("gateway exited before printing origin and loopback login URL".to_owned()),
        }
    });

    let (origin, login_url) =
        match tokio::time::timeout(Duration::from_secs(10), startup_info).await {
            Ok(Ok(Ok(pair))) => pair,
            other => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("spookbox serve failed to start cleanly: {other:?}").into());
            }
        };

    assert!(
        login_url.starts_with(&format!("{origin}/#token=")),
        "unexpected loopback login URL: {login_url}"
    );

    let client = GatewayClient::new(&origin, Some(SecretValue::new(TEST_BEARER)))?;
    let health = client.health().await?;
    assert_eq!(health.status, "ok");
    assert_eq!(health.backend, "fake");

    let templates = client.list_templates().await?;
    assert!(
        templates.iter().any(|t| t.id == "shell"),
        "expected starter shell template from --templates-dir"
    );

    let _ = child.kill();
    let _ = child.wait();
    Ok(())
}

#[tokio::test]
async fn sealed_archive_session_defers_pty_until_matching_upload() -> TestResult {
    let catalog = load_repo_templates()?;
    let harness = TestHarness::start(catalog).await?;
    let client = GatewayClient::new(&harness.base_url, Some(SecretValue::new(TEST_BEARER)))?;

    let ws_a = tempfile::tempdir()?;
    std::fs::write(ws_a.path().join("run.sh"), b"#!/bin/sh\necho ready\n")?;
    let packed_a = pack_sealed_workspace(ws_a.path(), &WorkspaceLimits::default())?;

    let ws_b = tempfile::tempdir()?;
    std::fs::write(ws_b.path().join("run.sh"), b"#!/bin/sh\necho wrong\n")?;
    let packed_b = pack_sealed_workspace(ws_b.path(), &WorkspaceLimits::default())?;

    let created = client
        .create_session(
            &CreateSessionRequest {
                template_id: Some("shell".to_owned()),
                name: Some("deferred-start".to_owned()),
                image: None,
                command: Some(vec!["/bin/sh".to_owned(), "run.sh".to_owned()]),
                net_mode: None,
                allow_hosts: Vec::new(),
                env: BTreeMap::new(),
                workspace: WorkspaceSource::SealedArchive {
                    baseline_digest: packed_a.manifest.baseline_digest.clone(),
                },
                cols: Some(80),
                rows: Some(24),
            },
            BTreeMap::new(),
        )
        .await?;

    assert_eq!(created.status, SessionStatus::Starting);
    assert!(
        harness
            .backend
            .workspace_files_at_pty_spawn(&created.id)
            .await
            .is_none(),
        "PTY command must NOT start before sealed workspace archive is uploaded"
    );

    // Mismatched archive digest MUST be rejected without starting the PTY.
    assert!(
        client
            .upload_workspace(&created.id, Bytes::from(packed_b.archive_zst))
            .await
            .is_err(),
        "mismatched sealed archive digest must fail closed"
    );
    assert!(
        harness
            .backend
            .workspace_files_at_pty_spawn(&created.id)
            .await
            .is_none(),
        "PTY command must still not start after rejected upload"
    );

    // Uploading the matching archive extracts `/workspace/run.sh` and starts the PTY.
    let _ = client
        .upload_workspace(&created.id, Bytes::from(packed_a.archive_zst))
        .await?;
    let updated = client.get_session(&created.id).await?;
    assert_eq!(updated.status, SessionStatus::Running);
    let files_at_spawn = harness
        .backend
        .workspace_files_at_pty_spawn(&created.id)
        .await
        .ok_or("expected spawn_pty to run once matching archive was uploaded")?;
    assert!(
        files_at_spawn.iter().any(|p| p == "/workspace/run.sh"),
        "expected /workspace/run.sh present before spawn_pty: {files_at_spawn:?}"
    );

    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn cli_attach_binary_exits_promptly_on_guest_exit_with_idle_open_stdin() -> TestResult {
    let catalog = load_repo_templates()?;
    let harness = TestHarness::start(catalog).await?;
    let client = GatewayClient::new(&harness.base_url, Some(SecretValue::new(TEST_BEARER)))?;

    let summary = client
        .create_session(
            &CreateSessionRequest {
                template_id: Some("shell".to_owned()),
                name: Some("idle-stdin-exit".to_owned()),
                image: None,
                command: None,
                net_mode: None,
                allow_hosts: Vec::new(),
                env: BTreeMap::new(),
                workspace: WorkspaceSource::Scratch,
                cols: Some(80),
                rows: Some(24),
            },
            BTreeMap::new(),
        )
        .await?;
    let sid = summary.id.clone();

    let bin = env!("CARGO_BIN_EXE_spookbox");
    let mut child = ProcessCommand::new(bin)
        .args(["--gateway", &harness.base_url, "attach", &sid])
        .env("SPOOKBOX_AUTH_TOKEN", TEST_BEARER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // Keep child stdin open and completely idle (never written to and never closed)
    // to prove Tokio runtime shutdown does not hang waiting on a blocking stdin read.
    let _idle_stdin = child
        .stdin
        .take()
        .ok_or("failed to keep child stdin open")?;

    let mut attached = false;
    for _ in 0..80 {
        if let Ok(s) = client.get_session(&sid).await
            && s.active_writers == 1
        {
            attached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(attached, "spookbox attach child never attached to session");

    harness
        .backend
        .push_pty_output(&sid, Bytes::from_static(b"bye\n"))
        .await?;
    harness.backend.trigger_exit(&sid, 7).await?;

    let wait_task = tokio::task::spawn_blocking(move || child.wait_with_output());
    let output = match tokio::time::timeout(Duration::from_secs(3), wait_task).await {
        Ok(Ok(Ok(out))) => out,
        other => {
            return Err(format!(
                "spookbox attach hung on exit while stdin stayed open and idle: {other:?}"
            )
            .into());
        }
    };

    assert_eq!(
        output.status.code(),
        Some(7),
        "expected spookbox attach to propagate guest exit code 7 (stderr: {})",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("bye"),
        "expected flushed PTY output before exit"
    );

    harness.shutdown().await;
    Ok(())
}
