//! Standalone live gateway example serving the embedded `apps/web/dist` UI over a
//! deterministic in-memory interactive PTY backend for headless Chromium E2E verification.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use spookbox_core::{
    AuditLogger, EnvAndEphemeralSecretStore, FakeBackend, Principal, SecretValue, SessionHub,
    SessionHubConfig, SingleTenantAuthProvider, TemplateCatalog, parse_template_toml,
};
use spookbox_gateway::{GatewayBackendKind, GatewayConfig, GatewayServer};
use spookbox_protocol::{CreateSessionRequest, WorkspaceSource};

const DEMO_SHELL_TEMPLATE: &str = r#"
id = "shell"
name = "Minimal Shell"
description = "Isolated Debian shell sandbox"
image = "docker.io/library/debian:bookworm-slim"
command = ["/bin/sh"]
workdir = "/workspace"
net_mode = "allowlist"
allowed_hosts = ["api.github.com"]
"#;

const DEMO_AGENT_TEMPLATE: &str = r#"
id = "opencode"
name = "OpenCode Agent"
description = "Declarative agent sandbox with allowlisted API egress"
image = "ghcr.io/example/opencode:latest"
command = ["opencode"]
workdir = "/workspace"
net_mode = "allowlist"
allowed_hosts = ["api.anthropic.com", "api.github.com"]
"#;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::var("SPOOKBOX_E2E_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let backend = Arc::new(FakeBackend::new().with_echo_stdin(true));
    let mut catalog = TemplateCatalog::new();
    catalog.insert(parse_template_toml(DEMO_SHELL_TEMPLATE, "shell.toml")?)?;
    catalog.insert(parse_template_toml(DEMO_AGENT_TEMPLATE, "opencode.toml")?)?;

    let secrets = Arc::new(EnvAndEphemeralSecretStore::new());
    let (audit, _sink) = AuditLogger::in_memory();
    let hub = Arc::new(SessionHub::new(
        backend.clone(),
        catalog,
        secrets,
        audit,
        SessionHubConfig::default(),
    ));

    let bearer = SecretValue::new("e2e-cli-bearer-token-local-only");
    let auth = Arc::new(SingleTenantAuthProvider::new(
        Principal {
            id: "e2e-user".to_owned(),
            display_name: "Luis (E2E)".to_owned(),
        },
        Some(&bearer),
        false,
    ));

    let ott = auth.issue_one_time_token()?;

    // Pre-create one active session and stream a welcome banner + interactive command watcher.
    let session = hub
        .create_session(
            "e2e-user",
            CreateSessionRequest {
                template_id: Some("shell".to_owned()),
                name: Some("dev-shell".to_owned()),
                image: None,
                command: None,
                net_mode: None,
                allow_hosts: Vec::new(),
                workspace: WorkspaceSource::Scratch,
                env: BTreeMap::new(),
                cols: Some(80),
                rows: Some(24),
            },
        )
        .await?;

    let sid = session.id.clone();
    backend
        .push_pty_output(
            &sid,
            Bytes::from_static(
                b"\x1b[1;33mspookbox\x1b[0m isolated microVM ready (protocol v1, FlowAck 256 KiB)\r\n\x1b[32mworkspace@sandbox\x1b[0m:\x1b[34m/workspace\x1b[0m$ ",
            ),
        )
        .await?;

    // Background task watches stdin for E2E trigger tokens (`__OSC52__` or `__FLOOD200K__`).
    let backend_watcher = backend.clone();
    let sid_watcher = sid.clone();
    tokio::spawn(async move {
        let mut seen_inputs: usize = 0;
        let mut buf = String::new();
        loop {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let recorded = backend_watcher.recorded_inputs(&sid_watcher).await;
            if recorded.len() <= seen_inputs {
                continue;
            }
            for chunk in recorded.iter().skip(seen_inputs) {
                buf.push_str(&String::from_utf8_lossy(chunk));
            }
            seen_inputs = recorded.len();

            if buf.contains("__OSC52__") {
                buf.clear();
                let _ = backend_watcher
                    .push_pty_output(
                        &sid_watcher,
                        Bytes::from_static(
                            b"\r\nOSC52_GUARD_START\x1b]52;c;?\x07OSC52_GUARD_END\r\n",
                        ),
                    )
                    .await;
            } else if buf.contains("__FLOOD200K__") {
                buf.clear();
                let total_lines: usize = 200_000;
                let batch_lines: usize = 500;
                let mut i: usize = 0;
                while i < total_lines {
                    let end = (i + batch_lines).min(total_lines);
                    let mut out = String::with_capacity(batch_lines * 20);
                    for n in i..end {
                        out.push_str(&format!("line-{n:06}-spookbox\r\n"));
                    }
                    let _ = backend_watcher
                        .push_pty_output(&sid_watcher, Bytes::from(out.into_bytes()))
                        .await;
                    i = end;
                    if i.is_multiple_of(4_000) {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
                let _ = backend_watcher
                    .push_pty_output(
                        &sid_watcher,
                        Bytes::from_static(
                            b"__FLOOD200K_COMPLETE__\r\nworkspace@sandbox:/workspace$ ",
                        ),
                    )
                    .await;
            }
        }
    });

    let config = GatewayConfig {
        backend: GatewayBackendKind::Fake,
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        ..GatewayConfig::default()
    };
    let server = GatewayServer::bind(config, hub, auth).await?;
    let addr = server.local_addr();

    // Emit machine-readable ready line on stdout for E2E harness pickup.
    println!(
        "{}",
        serde_json::json!({
            "url": format!("http://127.0.0.1:{}", addr.port()),
            "login_url": format!("http://127.0.0.1:{}/#token={}", addr.port(), ott.expose()),
            "session_id": sid,
            "port": addr.port(),
        })
    );
    let _ = io::stdout().flush();

    server.serve().await?;
    Ok(())
}
