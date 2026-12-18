//! `spookbox serve` — 12-factor `axum` HTTP/WS gateway runner.

use std::fs::OpenOptions;
use std::net::SocketAddr;
use std::sync::Arc;

use spookbox_core::{
    AuditLogger, EnvAndEphemeralSecretStore, FakeBackend, Principal, SandboxBackend, SecretValue,
    SessionHub, SessionHubConfig, SingleTenantAuthProvider, WriterAuditSink, generate_hex_secret,
};
use spookbox_gateway::{GatewayBackendKind, GatewayConfig, GatewayServer};

use crate::cli::{BackendArg, ServeArgs};
use crate::error::CliError;
use crate::{load_template_catalog, open_browser_url};

/// Initializes structured stderr tracing for `spookbox serve` (honoring `RUST_LOG`).
fn init_serve_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new("spookbox_gateway=info,spookbox_core=info,warn")
    });
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(true)
        .compact()
        .try_init();
}

/// Builds and runs the 12-factor Spookbox HTTP/WS gateway until `SIGINT` / `SIGTERM`.
pub async fn run_serve(args: ServeArgs) -> Result<(), CliError> {
    init_serve_tracing();

    let listen_addr: SocketAddr = args.listen.parse().map_err(|err| {
        CliError::Usage(format!("invalid --listen address '{}': {err}", args.listen))
    })?;

    let (backend, backend_kind): (Arc<dyn SandboxBackend>, GatewayBackendKind) =
        build_backend(&args)?;

    let catalog = load_template_catalog(&args.templates_dir)?;
    let template_count = catalog.list().len();

    let secrets = Arc::new(
        EnvAndEphemeralSecretStore::new().with_direct_host_env(args.allow_host_env_secrets),
    );

    let audit = build_audit_logger(args.audit_log.as_deref())?;
    let hub = Arc::new(SessionHub::new(
        backend,
        catalog,
        secrets,
        audit,
        SessionHubConfig::default(),
    ));

    let bearer_from_env = std::env::var(&args.bearer_token_env)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(SecretValue::new);

    let (bearer, generated_ephemeral_bearer) = match bearer_from_env {
        Some(secret) => (Some(secret), false),
        None if !args.trust_proxy && listen_addr.ip().is_loopback() => {
            (Some(generate_hex_secret(32)?), true)
        }
        None => (None, false),
    };

    let auth = Arc::new(SingleTenantAuthProvider::new(
        Principal {
            id: args.principal_id.clone(),
            display_name: args.display_name.clone(),
        },
        bearer.as_ref(),
        args.trust_proxy,
    ));

    let config = GatewayConfig {
        backend: backend_kind,
        listen_addr,
        public_origin: args.public_origin.clone(),
        trust_proxy: args.trust_proxy,
        proxy_user_header: args.proxy_user_header.clone(),
        web_dir: args.web_dir.clone(),
        ..GatewayConfig::default()
    };

    let server = GatewayServer::bind(config, hub, auth.clone()).await?;
    let bound = server.local_addr();
    let display_origin = args
        .public_origin
        .as_deref()
        .map(|o| o.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| format!("http://{bound}"));

    eprintln!(
        "spookbox gateway v{} listening on {} (backend: {}, templates: {})",
        env!("CARGO_PKG_VERSION"),
        display_origin,
        backend_kind,
        template_count
    );

    if args.trust_proxy {
        eprintln!(
            "auth mode: trusted reverse proxy header '{}'",
            args.proxy_user_header
        );
    } else if listen_addr.ip().is_loopback() || args.print_login_url || args.open {
        let ott = auth.issue_one_time_token()?;
        let login_url = format!("{display_origin}/#token={}", ott.expose());
        eprintln!("browser sign-in (single-use): {login_url}");
        if generated_ephemeral_bearer {
            eprintln!(
                "CLI auth: set {} before startup for a fixed bearer token (an ephemeral loopback bearer was generated for this process)",
                args.bearer_token_env
            );
        }
        if args.open
            && let Err(err) = open_browser_url(&login_url)
        {
            eprintln!("warning: could not launch browser automatically: {err}");
        }
    } else {
        eprintln!(
            "auth mode: bearer/cookie (non-loopback; configure {}, --trust-proxy, or --print-login-url)",
            args.bearer_token_env
        );
    }

    server.serve().await?;
    Ok(())
}

fn build_backend(
    args: &ServeArgs,
) -> Result<(Arc<dyn SandboxBackend>, GatewayBackendKind), CliError> {
    match args.backend {
        BackendArg::Local => build_local_backend(args),
        BackendArg::Cloud => build_cloud_backend(args),
        BackendArg::Fake => Ok((
            Arc::new(FakeBackend::new().with_echo_stdin(true)),
            GatewayBackendKind::Fake,
        )),
    }
}

#[cfg(feature = "local")]
fn build_local_backend(
    args: &ServeArgs,
) -> Result<(Arc<dyn SandboxBackend>, GatewayBackendKind), CliError> {
    let backend = spookbox_core::MicrosandboxBackend::local(args.microsandbox_home.clone())?;
    Ok((Arc::new(backend), GatewayBackendKind::Local))
}

#[cfg(not(feature = "local"))]
fn build_local_backend(
    _args: &ServeArgs,
) -> Result<(Arc<dyn SandboxBackend>, GatewayBackendKind), CliError> {
    Err(CliError::FeatureDisabled(
        "local microVM backend requires building spookbox with the 'local' Cargo feature"
            .to_owned(),
    ))
}

#[cfg(feature = "cloud")]
fn build_cloud_backend(
    args: &ServeArgs,
) -> Result<(Arc<dyn SandboxBackend>, GatewayBackendKind), CliError> {
    let api_key = std::env::var("MSB_API_KEY")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(SecretValue::new);
    let backend =
        spookbox_core::MicrosandboxBackend::cloud(args.cloud_api_url.clone(), api_key.as_ref())?;
    Ok((Arc::new(backend), GatewayBackendKind::Cloud))
}

#[cfg(not(feature = "cloud"))]
fn build_cloud_backend(
    _args: &ServeArgs,
) -> Result<(Arc<dyn SandboxBackend>, GatewayBackendKind), CliError> {
    Err(CliError::FeatureDisabled(
        "cloud microsandbox backend requires building spookbox with the 'cloud' Cargo feature"
            .to_owned(),
    ))
}

fn build_audit_logger(path: Option<&std::path::Path>) -> Result<AuditLogger, CliError> {
    if let Some(log_path) = path {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)?;
        Ok(AuditLogger::new(Arc::new(WriterAuditSink::new(file))))
    } else {
        Ok(AuditLogger::new(Arc::new(WriterAuditSink::new(
            std::io::stderr(),
        ))))
    }
}
