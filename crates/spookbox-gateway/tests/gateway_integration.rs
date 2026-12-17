//! Comprehensive security, auth/CSRF/IDOR, workspace, and multi-client 200k-line WS flood
//! integration tests for `spookbox-gateway`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, ORIGIN,
    REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS, X_XSS_PROTECTION,
};
use axum::http::{Method, Request, StatusCode};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use spookbox_core::{
    AuditLogger, EnvAndEphemeralSecretStore, FakeBackend, MemoryAuditSink, Principal, SecretValue,
    SessionHub, SessionHubConfig, SingleTenantAuthProvider, TemplateCatalog, UnpackedFile,
    WorkspaceLimits, pack_in_memory_archive, parse_template_toml,
};
use spookbox_gateway::{
    CSRF_HEADER_NAME, GatewayBackendKind, GatewayConfig, GatewayServer, STRICT_ANSSI_CSP,
    build_router,
};
use spookbox_protocol::{
    AuthExchangeResponse, ControlMessage, CreateSessionRequest, Frame, HealthResponse,
    ReceiverFlowControl, SessionSummary, WorkspaceDiffResponse, WorkspaceSource,
    WorkspaceUploadResponse,
};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tower::ServiceExt;

const TEST_TEMPLATE_TOML: &str = r#"
id = "shell"
name = "Minimal Shell"
description = "Test shell sandbox"
image = "docker.io/library/debian:bookworm-slim"
command = ["/bin/sh"]
workdir = "/workspace"
net_mode = "allowlist"
allowed_hosts = ["api.github.com"]
"#;

struct TestHarness {
    backend: Arc<FakeBackend>,
    hub: Arc<SessionHub>,
    auth: Arc<SingleTenantAuthProvider>,
    audit_sink: Arc<MemoryAuditSink>,
    bearer: SecretValue,
}

fn build_harness(trust_proxy: bool, hub_config: SessionHubConfig) -> TestHarness {
    let backend = Arc::new(FakeBackend::new().with_echo_stdin(true));
    let mut catalog = TemplateCatalog::new();
    let tpl = match parse_template_toml(TEST_TEMPLATE_TOML, "shell.toml") {
        Ok(t) => t,
        Err(err) => panic!("failed to parse test template: {err}"),
    };
    assert!(catalog.insert(tpl).is_ok());
    let secrets = Arc::new(EnvAndEphemeralSecretStore::new());
    let (audit, audit_sink) = AuditLogger::in_memory();
    let hub = Arc::new(SessionHub::new(
        backend.clone(),
        catalog,
        secrets,
        audit,
        hub_config,
    ));
    let bearer = SecretValue::new("cli-bearer-secret-token-do-not-log-998877");
    let auth = Arc::new(SingleTenantAuthProvider::new(
        Principal {
            id: "alice".to_owned(),
            display_name: "Alice".to_owned(),
        },
        Some(&bearer),
        trust_proxy,
    ));
    TestHarness {
        backend,
        hub,
        auth,
        audit_sink,
        bearer,
    }
}

async fn read_body_bytes(res: axum::response::Response) -> Vec<u8> {
    match res.into_body().collect().await {
        Ok(c) => c.to_bytes().to_vec(),
        Err(err) => panic!("failed to collect response body: {err}"),
    }
}

fn extract_cookie_pair(set_cookie_header: &str) -> String {
    set_cookie_header
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_owned()
}

#[tokio::test]
async fn enforces_strict_anssi_headers_host_origin_auth_csrf_logout_and_web_dir() {
    let h = build_harness(false, SessionHubConfig::default());
    let web_dir = match TempDir::new() {
        Ok(d) => d,
        Err(err) => panic!("tempdir failed: {err}"),
    };
    assert!(std::fs::create_dir_all(web_dir.path().join("wasm")).is_ok());
    assert!(
        std::fs::write(
            web_dir.path().join("index.html"),
            "<!doctype html><h1>ok</h1>"
        )
        .is_ok()
    );
    assert!(
        std::fs::write(
            web_dir.path().join("wasm/ghostty-vt.wasm"),
            b"\0asm\x01\0\0\0"
        )
        .is_ok()
    );
    assert!(
        std::fs::write(
            web_dir.path().join("wasm/spookbox-protocol.wasm"),
            b"\0asm\x01\0\0\0"
        )
        .is_ok()
    );

    let bound = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
    let config = GatewayConfig {
        backend: GatewayBackendKind::Fake,
        listen_addr: bound,
        public_origin: Some("https://spookbox.example.test".to_owned()),
        web_dir: Some(web_dir.path().to_path_buf()),
        auth_rate_limit_per_min: 100,
        create_rate_limit_per_min: 100,
        api_rate_limit_per_min: 500,
        ..GatewayConfig::default()
    };
    let app = match build_router(config, bound, h.hub.clone(), h.auth.clone()) {
        Ok(r) => r,
        Err(err) => panic!("build_router failed: {err}"),
    };

    // 1. Rogue Host header rejected with 403 + ANSSI headers still attached.
    let rogue_host_req = match Request::builder()
        .uri("/api/v1/health")
        .header(HOST, "evil.attacker.test")
        .body(Body::empty())
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let rogue_host_res = match app.clone().oneshot(rogue_host_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(rogue_host_res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        rogue_host_res
            .headers()
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(STRICT_ANSSI_CSP)
    );
    assert_eq!(
        rogue_host_res
            .headers()
            .get(X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        rogue_host_res
            .headers()
            .get(REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        rogue_host_res
            .headers()
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        rogue_host_res
            .headers()
            .get(X_XSS_PROTECTION)
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );

    // 2. Rogue Origin and Sec-Fetch-Site: cross-site rejected with 403.
    let rogue_origin_req = match Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/exchange")
        .header(HOST, "spookbox.example.test")
        .header(ORIGIN, "https://evil.attacker.test")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"token":"abc"}"#))
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let rogue_origin_res = match app.clone().oneshot(rogue_origin_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(rogue_origin_res.status(), StatusCode::FORBIDDEN);

    let cross_site_req = match Request::builder()
        .uri("/api/v1/sessions")
        .header(HOST, "spookbox.example.test")
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let cross_site_res = match app.clone().oneshot(cross_site_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(cross_site_res.status(), StatusCode::FORBIDDEN);

    // 3. Valid Host serves health + HTML + both .wasm files with application/wasm and strict CSP.
    let health_req = match Request::builder()
        .uri("/api/v1/health")
        .header(HOST, "spookbox.example.test")
        .body(Body::empty())
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let health_res = match app.clone().oneshot(health_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(health_res.status(), StatusCode::OK);
    assert_eq!(
        health_res
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let health_json: HealthResponse =
        match serde_json::from_slice(&read_body_bytes(health_res).await) {
            Ok(v) => v,
            Err(err) => panic!("invalid health json: {err}"),
        };
    assert_eq!(health_json.status, "ok");
    assert_eq!(health_json.backend, "fake");

    for wasm_path in ["/wasm/ghostty-vt.wasm", "/wasm/spookbox-protocol.wasm"] {
        let req = match Request::builder()
            .uri(wasm_path)
            .header(HOST, "spookbox.example.test")
            .body(Body::empty())
        {
            Ok(r) => r,
            Err(err) => panic!("request build failed: {err}"),
        };
        let res = match app.clone().oneshot(req).await {
            Ok(r) => r,
            Err(err) => panic!("oneshot failed: {err}"),
        };
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/wasm")
        );
        assert_eq!(
            res.headers()
                .get(CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(STRICT_ANSSI_CSP)
        );
    }

    // 4. Unauthenticated /api/v1/sessions -> 401.
    let unauth_req = match Request::builder()
        .uri("/api/v1/sessions")
        .header(HOST, "spookbox.example.test")
        .body(Body::empty())
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let unauth_res = match app.clone().oneshot(unauth_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(unauth_res.status(), StatusCode::UNAUTHORIZED);

    // 5. Single-use #token= exchange sets HttpOnly; SameSite=Strict; Path=/; Secure (no Domain=),
    //    and replaying the same token fails with 401.
    let ott = match h.auth.issue_one_time_token() {
        Ok(t) => t,
        Err(err) => panic!("issue_one_time_token failed: {err}"),
    };
    let exchange_body = format!(r#"{{"token":"{}"}}"#, ott.expose());
    let exchange_req = match Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/exchange")
        .header(HOST, "spookbox.example.test")
        .header(ORIGIN, "https://spookbox.example.test")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(exchange_body.clone()))
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let exchange_res = match app.clone().oneshot(exchange_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(exchange_res.status(), StatusCode::OK);
    let set_cookie = exchange_res
        .headers()
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Path=/"));
    assert!(set_cookie.contains("Secure"));
    assert!(!set_cookie.contains("Domain="));

    let cookie_pair = extract_cookie_pair(&set_cookie);
    let auth_body: AuthExchangeResponse =
        match serde_json::from_slice(&read_body_bytes(exchange_res).await) {
            Ok(v) => v,
            Err(err) => panic!("invalid auth exchange json: {err}"),
        };
    assert_eq!(auth_body.principal_id, "alice");
    assert_eq!(auth_body.csrf_token.len(), 32);

    // Replay must fail with 401.
    let replay_req = match Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/exchange")
        .header(HOST, "spookbox.example.test")
        .header(ORIGIN, "https://spookbox.example.test")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(exchange_body))
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let replay_res = match app.clone().oneshot(replay_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(replay_res.status(), StatusCode::UNAUTHORIZED);

    // 6. Cookie-authenticated POST without CSRF header fails with 403; valid CSRF succeeds with 201.
    let create_payload = r#"{"template_id":"shell","name":"sess-csrf"}"#;
    let missing_csrf_req = match Request::builder()
        .method(Method::POST)
        .uri("/api/v1/sessions")
        .header(HOST, "spookbox.example.test")
        .header(ORIGIN, "https://spookbox.example.test")
        .header(COOKIE, &cookie_pair)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(create_payload))
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let missing_csrf_res = match app.clone().oneshot(missing_csrf_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(missing_csrf_res.status(), StatusCode::FORBIDDEN);

    let ok_create_req = match Request::builder()
        .method(Method::POST)
        .uri("/api/v1/sessions")
        .header(HOST, "spookbox.example.test")
        .header(ORIGIN, "https://spookbox.example.test")
        .header(COOKIE, &cookie_pair)
        .header(CSRF_HEADER_NAME, &auth_body.csrf_token)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(create_payload))
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let ok_create_res = match app.clone().oneshot(ok_create_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(ok_create_res.status(), StatusCode::CREATED);

    // 7. Logout revokes cookie server-side so subsequent /api/v1/auth/me returns 401.
    let logout_req = match Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/logout")
        .header(HOST, "spookbox.example.test")
        .header(ORIGIN, "https://spookbox.example.test")
        .header(COOKIE, &cookie_pair)
        .header(CSRF_HEADER_NAME, &auth_body.csrf_token)
        .body(Body::empty())
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let logout_res = match app.clone().oneshot(logout_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(logout_res.status(), StatusCode::NO_CONTENT);

    let after_logout_req = match Request::builder()
        .uri("/api/v1/auth/me")
        .header(HOST, "spookbox.example.test")
        .header(COOKIE, &cookie_pair)
        .body(Body::empty())
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let after_logout_res = match app.clone().oneshot(after_logout_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(after_logout_res.status(), StatusCode::UNAUTHORIZED);

    // 8. Verify ZERO tokens or cookie secrets leaked into AuditLogger.
    let audit_dump = h.audit_sink.json_lines().join("\n");
    assert!(!audit_dump.contains(ott.expose()));
    assert!(!audit_dump.contains(&auth_body.csrf_token));
    assert!(!audit_dump.contains(&cookie_pair));
    assert!(!audit_dump.contains(h.bearer.expose()));
}

#[tokio::test]
async fn enforces_idor_across_http_and_ws_and_rate_limiting() {
    let h = build_harness(true, SessionHubConfig::default());

    let bound = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let config = GatewayConfig {
        backend: GatewayBackendKind::Fake,
        listen_addr: bound,
        trust_proxy: true,
        auth_rate_limit_per_min: 2,
        create_rate_limit_per_min: 50,
        api_rate_limit_per_min: 200,
        ..GatewayConfig::default()
    };
    let server = match GatewayServer::bind(config, h.hub.clone(), h.auth.clone()).await {
        Ok(s) => s,
        Err(err) => panic!("bind failed: {err}"),
    };
    let addr = server.local_addr();
    let host_header = format!("127.0.0.1:{}", addr.port());
    let origin_header = format!("http://{host_header}");

    let (tx_shutdown, rx_shutdown) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        let _ = server
            .serve_until(async move {
                let _ = rx_shutdown.await;
            })
            .await;
    });

    // Create a session owned by `alice` directly via hub.
    let alice_session = match h
        .hub
        .create_session(
            "alice",
            CreateSessionRequest {
                template_id: Some("shell".to_owned()),
                name: Some("alice-only".to_owned()),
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
        .await
    {
        Ok(s) => s,
        Err(err) => panic!("create_session failed: {err}"),
    };

    // Bob (authenticated via trusted proxy header) attempts HTTP GET + DELETE + WS attach on Alice's session -> 403!
    let router = match build_router(
        GatewayConfig {
            backend: GatewayBackendKind::Fake,
            listen_addr: addr,
            trust_proxy: true,
            auth_rate_limit_per_min: 2,
            ..GatewayConfig::default()
        },
        addr,
        h.hub.clone(),
        h.auth.clone(),
    ) {
        Ok(r) => r,
        Err(err) => panic!("build_router failed: {err}"),
    };

    for (method, path) in [
        (
            Method::GET,
            format!("/api/v1/sessions/{}", alice_session.id),
        ),
        (
            Method::POST,
            format!("/api/v1/sessions/{}/stop", alice_session.id),
        ),
        (
            Method::DELETE,
            format!("/api/v1/sessions/{}", alice_session.id),
        ),
        (
            Method::GET,
            format!("/api/v1/sessions/{}/workspace/diff", alice_session.id),
        ),
    ] {
        let req = match Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, &host_header)
            .header(ORIGIN, &origin_header)
            .header("x-forwarded-user", "bob")
            .body(Body::empty())
        {
            Ok(r) => r,
            Err(err) => panic!("request build failed: {err}"),
        };
        let res = match router.clone().oneshot(req).await {
            Ok(r) => r,
            Err(err) => panic!("oneshot failed: {err}"),
        };
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    // Bob attempts WS upgrade against Alice's session over real TCP -> HTTP 403 before upgrade!
    let ws_url = format!(
        "ws://{host_header}/api/v1/sessions/{}/pty",
        alice_session.id
    );
    let mut bob_ws_req = match ws_url.as_str().into_client_request() {
        Ok(r) => r,
        Err(err) => panic!("ws request failed: {err}"),
    };
    if let Ok(v) = origin_header.parse() {
        bob_ws_req.headers_mut().insert(ORIGIN, v);
    }
    if let Ok(v) = "bob".parse() {
        bob_ws_req.headers_mut().insert("x-forwarded-user", v);
    }
    let bob_ws_res = connect_async(bob_ws_req).await;
    match bob_ws_res {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
        other => panic!("expected HTTP 403 IDOR rejection on WS, got: {other:?}"),
    }

    // Alice attempts WS upgrade via cookie WITHOUT Origin header -> HTTP 403 (CSWSH defense)!
    let ott = match h.auth.issue_one_time_token() {
        Ok(t) => t,
        Err(err) => panic!("issue_one_time_token failed: {err}"),
    };
    let issued =
        match spookbox_core::AuthProvider::exchange_one_time_token(h.auth.as_ref(), ott.expose())
            .await
        {
            Ok(i) => i,
            Err(err) => panic!("exchange failed: {err}"),
        };
    let mut no_origin_ws_req = match ws_url.as_str().into_client_request() {
        Ok(r) => r,
        Err(err) => panic!("ws request failed: {err}"),
    };
    if let Ok(v) = format!("spookbox_session={}", issued.session_cookie.expose()).parse() {
        no_origin_ws_req.headers_mut().insert(COOKIE, v);
    }
    match connect_async(no_origin_ws_req).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
        other => panic!("expected HTTP 403 missing-Origin CSWSH rejection, got: {other:?}"),
    }

    // Rate limit on POST /api/v1/auth/exchange (limit = 2/min): 3rd request returns 429.
    for attempt in 0..3 {
        let req = match Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/exchange")
            .header(HOST, &host_header)
            .header(ORIGIN, &origin_header)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"token":"invalid-token"}"#))
        {
            Ok(r) => r,
            Err(err) => panic!("request build failed: {err}"),
        };
        let res = match router.clone().oneshot(req).await {
            Ok(r) => r,
            Err(err) => panic!("oneshot failed: {err}"),
        };
        if attempt < 2 {
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(res.headers().get("retry-after").is_some());
        }
    }

    let _ = tx_shutdown.send(());
    let _ = srv_handle.await;
}

#[tokio::test]
async fn handles_200k_line_ws_flood_with_backpressure_slow_eviction_readonly_and_zero_pty_logs() {
    let h = build_harness(
        false,
        SessionHubConfig {
            flow_window_bytes: 256 * 1024,
            client_max_pending_bytes: 512 * 1024,
            client_channel_capacity: 64,
            replay_capacity_bytes: 256 * 1024,
        },
    );

    let config = GatewayConfig {
        backend: GatewayBackendKind::Fake,
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ..GatewayConfig::default()
    };
    let server = match GatewayServer::bind(config, h.hub.clone(), h.auth.clone()).await {
        Ok(s) => s,
        Err(err) => panic!("bind failed: {err}"),
    };
    let addr = server.local_addr();
    let host_header = format!("127.0.0.1:{}", addr.port());

    let (tx_shutdown, rx_shutdown) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        let _ = server
            .serve_until(async move {
                let _ = rx_shutdown.await;
            })
            .await;
    });

    let session = match h
        .hub
        .create_session(
            "alice",
            CreateSessionRequest {
                template_id: Some("shell".to_owned()),
                name: Some("flood-session".to_owned()),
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
        .await
    {
        Ok(s) => s,
        Err(err) => panic!("create_session failed: {err}"),
    };

    let bearer_header = format!("Bearer {}", h.bearer.expose());
    let connect_ws = |ro: bool| {
        let url = format!(
            "ws://{host_header}/api/v1/sessions/{}/pty?ro={}",
            session.id,
            if ro { "1" } else { "0" }
        );
        let auth_val = bearer_header.clone();
        async move {
            let mut req = match url.as_str().into_client_request() {
                Ok(r) => r,
                Err(err) => panic!("ws client request failed: {err}"),
            };
            if let Ok(v) = auth_val.parse() {
                req.headers_mut().insert(AUTHORIZATION, v);
            }
            match connect_async(req).await {
                Ok((stream, _)) => stream,
                Err(err) => panic!("ws connect failed: {err}"),
            }
        }
    };

    let (mut fast_tx, mut fast_rx) = connect_ws(false).await.split();
    let (_slow_tx, mut slow_rx) = connect_ws(false).await.split();
    let (mut ro_tx, mut ro_rx) = connect_ws(true).await.split();

    // Observer sends stdin and resize -> MUST be rejected with Control::Error and NEVER reach backend.
    let ro_input = match Frame::Input(b"forbidden-ro-input\n".to_vec()).encode() {
        Ok(b) => b,
        Err(err) => panic!("encode failed: {err}"),
    };
    assert!(
        ro_tx
            .send(WsMessage::Binary(Bytes::from(ro_input)))
            .await
            .is_ok()
    );

    let mut saw_ro_error = false;
    let ro_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < ro_deadline {
        match tokio::time::timeout(Duration::from_millis(200), ro_rx.next()).await {
            Ok(Some(Ok(WsMessage::Binary(raw)))) => {
                if let Ok(Frame::Control(ControlMessage::Error { code, .. })) = Frame::decode(&raw)
                    && code == "input_rejected"
                {
                    saw_ro_error = true;
                    break;
                }
            }
            _ => break,
        }
    }
    assert!(
        saw_ro_error,
        "read-only observer must receive input_rejected control error"
    );
    assert!(h.backend.recorded_inputs(&session.id).await.is_empty());

    // Active writer sends Resize + Input -> reaches FakeBackend.
    let resize_frame = match (Frame::Resize {
        cols: 132,
        rows: 42,
    })
    .encode()
    {
        Ok(b) => b,
        Err(err) => panic!("encode resize failed: {err}"),
    };
    assert!(
        fast_tx
            .send(WsMessage::Binary(Bytes::from(resize_frame)))
            .await
            .is_ok()
    );
    let input_frame = match Frame::Input(b"SENSITIVE_PTY_CANARY_42\n".to_vec()).encode() {
        Ok(b) => b,
        Err(err) => panic!("encode input failed: {err}"),
    };
    assert!(
        fast_tx
            .send(WsMessage::Binary(Bytes::from(input_frame)))
            .await
            .is_ok()
    );

    // Inject split OSC 52 clipboard read query + 200,000 lines (~3.6 MB) in chunks.
    let total_lines: usize = 200_000;
    let lines_per_chunk: usize = 500;
    let mut expected_flood_bytes: usize = 0;

    let backend_for_flood = h.backend.clone();
    let sid_for_flood = session.id.clone();
    let flood_task = tokio::spawn(async move {
        // Split OSC 52 read query across 2 chunks (must be stripped before reaching clients).
        let _ = backend_for_flood
            .push_pty_output(&sid_for_flood, Bytes::from_static(b"OSC_PRE\x1b]52;c;"))
            .await;
        let _ = backend_for_flood
            .push_pty_output(&sid_for_flood, Bytes::from_static(b"?\x07OSC_POST\n"))
            .await;

        let mut sent_bytes: usize = 0;
        let mut line_no: usize = 0;
        while line_no < total_lines {
            let end = (line_no + lines_per_chunk).min(total_lines);
            let mut batch = String::with_capacity(lines_per_chunk * 20);
            for i in line_no..end {
                batch.push_str(&format!("line-{i:06}-spookbox\n"));
            }
            sent_bytes = sent_bytes.saturating_add(batch.len());
            let _ = backend_for_flood
                .push_pty_output(&sid_for_flood, Bytes::from(batch.into_bytes()))
                .await;
            line_no = end;
            if line_no.is_multiple_of(5_000) {
                tokio::task::yield_now().await;
            }
        }
        let _ = backend_for_flood
            .push_pty_output(&sid_for_flood, Bytes::from_static(b"__FLOOD_DONE__\n"))
            .await;
        sent_bytes
    });

    // Fast client drains frames and sends FlowAck credits; slow client never acks and gets evicted.
    let mut recv_flow = ReceiverFlowControl::with_defaults();
    let mut fast_received = Vec::new();
    let mut flow_acks_sent: u64 = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for 200k-line flood completion"
        );
        match tokio::time::timeout(remaining, fast_rx.next()).await {
            Ok(Some(Ok(WsMessage::Binary(raw)))) => {
                if let Ok(Frame::Output(chunk)) = Frame::decode(&raw) {
                    fast_received.extend_from_slice(&chunk);
                    let chunk_len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
                    if let Some(grant) = recv_flow.on_received(chunk_len) {
                        let ack_bytes = match (Frame::FlowAck { bytes: grant }).encode() {
                            Ok(b) => b,
                            Err(err) => panic!("encode ack failed: {err}"),
                        };
                        assert!(
                            fast_tx
                                .send(WsMessage::Binary(Bytes::from(ack_bytes)))
                                .await
                                .is_ok()
                        );
                        flow_acks_sent = flow_acks_sent.saturating_add(1);
                    }
                    if fast_received.ends_with(b"__FLOOD_DONE__\n") {
                        break;
                    }
                }
            }
            Ok(Some(Ok(_))) => {}
            other => panic!("fast client stream terminated unexpectedly during flood: {other:?}"),
        }
    }

    if let Ok(bytes) = flood_task.await {
        expected_flood_bytes = bytes;
    }

    let fast_text = String::from_utf8_lossy(&fast_received);
    assert!(
        expected_flood_bytes >= 3_500_000,
        "expected >= 3.5 MB flood, got {expected_flood_bytes}"
    );
    assert!(
        fast_received.len() >= expected_flood_bytes,
        "fast client received {} < {expected_flood_bytes}",
        fast_received.len()
    );
    assert!(
        flow_acks_sent >= 10,
        "expected multiple FlowAck grants during 3.6MB flood, got {flow_acks_sent}"
    );
    assert!(fast_text.contains("OSC_PREOSC_POST\n"));
    assert!(!fast_text.contains("\x1b]52;c;?"));
    assert!(fast_text.contains("line-000000-spookbox\n"));
    assert!(fast_text.contains("line-199999-spookbox\n"));

    // Slow client must have been evicted with ResyncRequired (and audit logged ClientEvicted).
    let mut slow_saw_resync_or_close = false;
    let slow_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < slow_deadline {
        match tokio::time::timeout(Duration::from_millis(300), slow_rx.next()).await {
            Ok(Some(Ok(WsMessage::Binary(raw)))) => {
                if let Ok(Frame::Control(ControlMessage::ResyncRequired { .. })) =
                    Frame::decode(&raw)
                {
                    slow_saw_resync_or_close = true;
                    break;
                }
            }
            Ok(Some(Ok(WsMessage::Close(_))) | None) => {
                slow_saw_resync_or_close = true;
                break;
            }
            _ => {}
        }
    }
    assert!(
        slow_saw_resync_or_close,
        "slow client must be evicted on flood"
    );

    // Verify backpressure pause_count > 0 across the 200k-line flood.
    let total_pauses = match h.hub.session_flow_pauses("alice", &session.id).await {
        Ok(p) => p,
        Err(err) => panic!("session_flow_pauses failed: {err}"),
    };
    assert!(
        total_pauses > 0,
        "expected FlowAck backpressure pause_count > 0 during 200k-line flood"
    );

    // Verify Resize & Input reached backend.
    assert!(
        h.backend
            .recorded_resizes(&session.id)
            .await
            .contains(&(132, 42))
    );
    assert!(
        h.backend
            .recorded_inputs(&session.id)
            .await
            .iter()
            .any(|b| b == b"SENSITIVE_PTY_CANARY_42\n")
    );

    // Verify ZERO PTY bytes or bearer token leaked into audit log, and ClientEvicted was recorded.
    let audit_lines = h.audit_sink.json_lines().join("\n");
    assert!(!audit_lines.contains("SENSITIVE_PTY_CANARY_42"));
    assert!(!audit_lines.contains("line-000000-spookbox"));
    assert!(!audit_lines.contains(h.bearer.expose()));
    assert!(audit_lines.contains("client_evicted"));

    let _ = tx_shutdown.send(());
    let _ = srv_handle.await;
}

#[tokio::test]
async fn serves_real_embedded_web_dist_and_wasm_assets_under_strict_csp() {
    let h = build_harness(false, SessionHubConfig::default());
    let bound = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
    let config = GatewayConfig {
        backend: GatewayBackendKind::Fake,
        listen_addr: bound,
        web_dir: None, // Explicitly exercise rust-embed embedded apps/web/dist!
        ..GatewayConfig::default()
    };
    let app = match build_router(config, bound, h.hub.clone(), h.auth.clone()) {
        Ok(r) => r,
        Err(err) => panic!("build_router failed: {err}"),
    };

    let root_req = match Request::builder()
        .uri("/")
        .header(HOST, "127.0.0.1:8080")
        .body(Body::empty())
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let root_res = match app.clone().oneshot(root_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(root_res.status(), StatusCode::OK);
    assert_eq!(
        root_res
            .headers()
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(STRICT_ANSSI_CSP)
    );
    let html = String::from_utf8_lossy(&read_body_bytes(root_res).await).into_owned();
    assert!(html.contains("Spookbox"));
    assert!(html.contains("data-restty-native-scrollbar"));

    for wasm_path in ["/wasm/ghostty-vt.wasm", "/wasm/spookbox-protocol.wasm"] {
        let req = match Request::builder()
            .uri(wasm_path)
            .header(HOST, "127.0.0.1:8080")
            .body(Body::empty())
        {
            Ok(r) => r,
            Err(err) => panic!("request build failed: {err}"),
        };
        let res = match app.clone().oneshot(req).await {
            Ok(r) => r,
            Err(err) => panic!("oneshot failed: {err}"),
        };
        assert_eq!(res.status(), StatusCode::OK, "missing embedded {wasm_path}");
        assert_eq!(
            res.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/wasm")
        );
        let bytes = read_body_bytes(res).await;
        assert!(
            bytes.starts_with(b"\0asm\x01\0\0\0"),
            "{wasm_path} did not start with valid WebAssembly magic header"
        );
    }

    let font_req = match Request::builder()
        .uri("/fonts/jetbrains-mono-400.woff2")
        .header(HOST, "127.0.0.1:8080")
        .body(Body::empty())
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let font_res = match app.clone().oneshot(font_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(font_res.status(), StatusCode::OK);
    assert_eq!(
        font_res
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("font/woff2")
    );
}

#[tokio::test]
async fn sealed_workspace_upload_diff_and_download_rejects_secrets_and_tracks_changes() {
    let h = build_harness(false, SessionHubConfig::default());
    let bound = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
    let config = GatewayConfig {
        backend: GatewayBackendKind::Fake,
        listen_addr: bound,
        ..GatewayConfig::default()
    };
    let app = match build_router(config, bound, h.hub.clone(), h.auth.clone()) {
        Ok(r) => r,
        Err(err) => panic!("build_router failed: {err}"),
    };

    let bearer_val = format!("Bearer {}", h.bearer.expose());
    let host_val = "127.0.0.1:8080";

    // Create session via Bearer token.
    let create_req = match Request::builder()
        .method(Method::POST)
        .uri("/api/v1/sessions")
        .header(HOST, host_val)
        .header(AUTHORIZATION, &bearer_val)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"template_id":"shell","name":"ws-sync"}"#))
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let create_res = match app.clone().oneshot(create_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(create_res.status(), StatusCode::CREATED);
    let created: SessionSummary = match serde_json::from_slice(&read_body_bytes(create_res).await) {
        Ok(v) => v,
        Err(err) => panic!("invalid summary json: {err}"),
    };

    // Upload valid archive.
    let mut files = BTreeMap::new();
    files.insert(
        "README.md".to_owned(),
        UnpackedFile::from_bytes(b"hello baseline\n".to_vec(), 0o644),
    );
    let archive = match pack_in_memory_archive(&files, &WorkspaceLimits::default()) {
        Ok(a) => a,
        Err(err) => panic!("pack failed: {err}"),
    };

    let upload_req = match Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/v1/sessions/{}/workspace", created.id))
        .header(HOST, host_val)
        .header(AUTHORIZATION, &bearer_val)
        .header(CONTENT_TYPE, "application/zstd")
        .body(Body::from(archive))
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let upload_res = match app.clone().oneshot(upload_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(upload_res.status(), StatusCode::OK);
    let uploaded: WorkspaceUploadResponse =
        match serde_json::from_slice(&read_body_bytes(upload_res).await) {
            Ok(v) => v,
            Err(err) => panic!("invalid upload json: {err}"),
        };
    assert_eq!(uploaded.file_count, 1);

    // Mutate file inside sandbox and request diff + download.
    assert!(
        h.backend
            .write_workspace_file(&created.id, "README.md", b"hello updated\n".to_vec(), 0o644)
            .await
            .is_ok()
    );
    assert!(
        h.backend
            .write_workspace_file(&created.id, "src/new.txt", b"brand new\n".to_vec(), 0o755)
            .await
            .is_ok()
    );

    let diff_req = match Request::builder()
        .uri(format!("/api/v1/sessions/{}/workspace/diff", created.id))
        .header(HOST, host_val)
        .header(AUTHORIZATION, &bearer_val)
        .body(Body::empty())
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let diff_res = match app.clone().oneshot(diff_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(diff_res.status(), StatusCode::OK);
    let diff: WorkspaceDiffResponse = match serde_json::from_slice(&read_body_bytes(diff_res).await)
    {
        Ok(v) => v,
        Err(err) => panic!("invalid diff json: {err}"),
    };
    assert_eq!(diff.entries.len(), 2);
    assert!(diff.patch.contains("+hello updated"));
    assert!(diff.patch.contains("+++ b/src/new.txt"));

    let download_req = match Request::builder()
        .uri(format!("/api/v1/sessions/{}/workspace", created.id))
        .header(HOST, host_val)
        .header(AUTHORIZATION, &bearer_val)
        .body(Body::empty())
    {
        Ok(r) => r,
        Err(err) => panic!("request build failed: {err}"),
    };
    let download_res = match app.clone().oneshot(download_req).await {
        Ok(r) => r,
        Err(err) => panic!("oneshot failed: {err}"),
    };
    assert_eq!(download_res.status(), StatusCode::OK);
    assert_eq!(
        download_res
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/zstd")
    );
    assert_eq!(
        download_res
            .headers()
            .get("x-spookbox-baseline-digest")
            .and_then(|v| v.to_str().ok()),
        Some(uploaded.baseline_digest.as_str())
    );
}

#[tokio::test]
async fn drains_terminal_output_and_exit_when_late_flow_ack_arrives_after_exit() {
    let h = build_harness(false, SessionHubConfig::default());
    let server = match GatewayServer::bind(
        GatewayConfig {
            backend: GatewayBackendKind::Fake,
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            ..GatewayConfig::default()
        },
        h.hub.clone(),
        h.auth.clone(),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => panic!("bind failed: {err}"),
    };
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        let _ = server
            .serve_until(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let created = match h
        .hub
        .create_session(
            "alice",
            CreateSessionRequest {
                template_id: Some("shell".to_owned()),
                name: Some("exit-drain-ws".to_owned()),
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
        .await
    {
        Ok(s) => s,
        Err(err) => panic!("create session failed: {err}"),
    };

    let ws_url = format!("ws://{addr}/api/v1/sessions/{}/pty?ro=0", created.id);
    let mut ws_req = match ws_url.into_client_request() {
        Ok(r) => r,
        Err(err) => panic!("ws request failed: {err}"),
    };
    ws_req.headers_mut().insert(
        AUTHORIZATION,
        match axum::http::HeaderValue::from_str(&format!("Bearer {}", h.bearer.expose())) {
            Ok(v) => v,
            Err(err) => panic!("auth header failed: {err}"),
        },
    );
    let (mut ws, _) = match tokio_tungstenite::connect_async(ws_req).await {
        Ok(pair) => pair,
        Err(err) => panic!("ws connect failed: {err}"),
    };

    // Wait for initial Ready frame before triggering output + exit.
    let first = match tokio::time::timeout(Duration::from_secs(3), ws.next()).await {
        Ok(Some(Ok(WsMessage::Binary(raw)))) => match Frame::decode(&raw) {
            Ok(f) => f,
            Err(err) => panic!("frame decode failed: {err}"),
        },
        other => panic!("expected Ready binary frame, got {other:?}"),
    };
    assert!(matches!(
        first,
        Frame::Control(ControlMessage::Ready { .. })
    ));

    // Push final output immediately followed by process exit so the hub queues both
    // frames and removes the client attachment before the client's in-flight FlowAck arrives.
    assert!(
        h.backend
            .push_pty_output(&created.id, Bytes::from_static(b"FINAL_GOODBYE_OUTPUT\r\n"))
            .await
            .is_ok()
    );
    assert!(h.backend.trigger_exit(&created.id, 0).await.is_ok());

    // Give the hub task a brief beat to enqueue Exit and drop the client entry.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Send a valid late in-flight FlowAck BEFORE draining the outbound frames from the socket.
    let late_ack = match (Frame::FlowAck { bytes: 1024 }).encode() {
        Ok(b) => b,
        Err(err) => panic!("encode FlowAck failed: {err}"),
    };
    assert!(
        ws.send(WsMessage::Binary(Bytes::from(late_ack)))
            .await
            .is_ok()
    );

    // Verify ALL final output and ControlMessage::Exit(0) still arrive intact without truncation.
    let mut collected_output = Vec::new();
    let mut saw_exit_zero = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), ws.next()).await {
            Ok(Some(Ok(WsMessage::Binary(raw)))) => match Frame::decode(&raw) {
                Ok(Frame::Output(chunk)) => collected_output.extend_from_slice(&chunk),
                Ok(Frame::Control(ControlMessage::Exit { code: Some(0), .. })) => {
                    saw_exit_zero = true;
                    break;
                }
                Ok(Frame::Control(ControlMessage::Error { code, message })) => {
                    panic!("unexpected control error on late FlowAck: {code}: {message}");
                }
                Ok(_) => {}
                Err(err) => panic!("frame decode failed: {err}"),
            },
            Ok(Some(Ok(WsMessage::Close(_))) | None) => break,
            Ok(Some(Err(err))) => panic!("ws read failed: {err}"),
            Ok(Some(Ok(_))) => {}
            Err(_) => break,
        }
    }

    assert!(
        String::from_utf8_lossy(&collected_output).contains("FINAL_GOODBYE_OUTPUT"),
        "expected final output before close, got {:?}",
        String::from_utf8_lossy(&collected_output)
    );
    assert!(
        saw_exit_zero,
        "expected ControlMessage::Exit(0) to drain cleanly despite late FlowAck"
    );

    let _ = shutdown_tx.send(());
    let _ = srv_handle.await;
}
