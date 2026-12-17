//! Typed HTTP (`reqwest` + `rustls`) and binary WebSocket (`tokio-tungstenite`)
//! client for communicating with a Spookbox gateway.

use std::collections::BTreeMap;
use std::sync::Once;
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, ORIGIN};
use reqwest::StatusCode;
use serde::Serialize;
use spookbox_core::{SecretValue, WorkspaceLimits};
use spookbox_protocol::{
    CreateSessionRequest, ErrorResponse, HealthResponse, SessionSummary, TemplateSpec,
    WorkspaceDiffResponse, WorkspaceUploadResponse,
};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CliError;
use crate::state::validate_session_id;

/// Type alias for an active binary PTY WebSocket connection.
pub type PtyWebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

static RUSTLS_INIT: Once = Once::new();

fn ensure_rustls_provider() {
    RUSTLS_INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
struct OutgoingSecret(String);

#[derive(Serialize)]
struct CreateSessionWirePayload<'a> {
    #[serde(flatten)]
    request: &'a CreateSessionRequest,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    ephemeral_secrets: BTreeMap<String, OutgoingSecret>,
}

/// Authenticated REST & binary WebSocket client for `spookbox-gateway`.
#[derive(Clone)]
pub struct GatewayClient {
    base_url: Url,
    origin_header: String,
    http: reqwest::Client,
    bearer: Option<SecretValue>,
}

impl std::fmt::Debug for GatewayClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayClient")
            .field("base_url", &self.base_url.as_str())
            .field("has_bearer", &self.bearer.is_some())
            .finish()
    }
}

impl GatewayClient {
    /// Constructs a validated gateway client for `raw_base_url`.
    pub fn new(raw_base_url: &str, bearer: Option<SecretValue>) -> Result<Self, CliError> {
        ensure_rustls_provider();
        let parsed = Url::parse(raw_base_url.trim()).map_err(|err| {
            CliError::Usage(format!("invalid --gateway URL '{raw_base_url}': {err}"))
        })?;
        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(CliError::Usage(
                "--gateway URL scheme must be 'http' or 'https'".to_owned(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(CliError::Usage(
                "--gateway URL must not embed credentials".to_owned(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| CliError::Usage("--gateway URL must include a host".to_owned()))?;
        let origin_header = match parsed.port() {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        };

        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| CliError::Transport(format!("HTTP client init failed: {err}")))?;

        Ok(Self {
            base_url: parsed,
            origin_header,
            http,
            bearer,
        })
    }

    /// Returns the normalized HTTP/HTTPS base URL of the target gateway.
    #[must_use]
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    fn endpoint(&self, path: &str) -> Result<Url, CliError> {
        let mut url = self.base_url.clone();
        let base_path = url.path().trim_end_matches('/');
        let full_path = format!("{base_path}{path}");
        url.set_path(&full_path);
        url.set_query(None);
        url.set_fragment(None);
        Ok(url)
    }

    fn attach_auth(
        &self,
        mut req: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, CliError> {
        req = req.header(ACCEPT, "application/json");
        if let Some(token) = &self.bearer {
            let header_val =
                HeaderValue::from_str(&format!("Bearer {}", token.expose())).map_err(|_| {
                    CliError::Usage(
                        "CLI bearer token contains invalid header characters".to_owned(),
                    )
                })?;
            req = req.header(AUTHORIZATION, header_val);
        }
        Ok(req)
    }

    async fn decode_json_response<T: serde::de::DeserializeOwned>(
        res: reqwest::Response,
    ) -> Result<T, CliError> {
        let status = res.status();
        let body = res.bytes().await.map_err(|err| {
            CliError::Transport(format!("failed reading gateway response: {err}"))
        })?;
        if !status.is_success() {
            return Err(parse_api_error(status, &body));
        }
        serde_json::from_slice(&body).map_err(CliError::Json)
    }

    async fn check_empty_response(res: reqwest::Response) -> Result<(), CliError> {
        let status = res.status();
        if status.is_success() {
            return Ok(());
        }
        let body = res.bytes().await.map_err(|err| {
            CliError::Transport(format!("failed reading gateway response: {err}"))
        })?;
        Err(parse_api_error(status, &body))
    }

    /// `GET /api/v1/health`.
    pub async fn health(&self) -> Result<HealthResponse, CliError> {
        let url = self.endpoint("/api/v1/health")?;
        let req = self.attach_auth(self.http.get(url))?;
        let res = req
            .send()
            .await
            .map_err(|err| CliError::Transport(format!("health check failed: {err}")))?;
        Self::decode_json_response(res).await
    }

    /// `GET /api/v1/templates`.
    pub async fn list_templates(&self) -> Result<Vec<TemplateSpec>, CliError> {
        let url = self.endpoint("/api/v1/templates")?;
        let req = self.attach_auth(self.http.get(url))?;
        let res = req
            .send()
            .await
            .map_err(|err| CliError::Transport(format!("template list request failed: {err}")))?;
        Self::decode_json_response(res).await
    }

    /// `GET /api/v1/sessions`.
    pub async fn list_sessions(&self) -> Result<Vec<SessionSummary>, CliError> {
        let url = self.endpoint("/api/v1/sessions")?;
        let req = self.attach_auth(self.http.get(url))?;
        let res = req
            .send()
            .await
            .map_err(|err| CliError::Transport(format!("session list request failed: {err}")))?;
        Self::decode_json_response(res).await
    }

    /// `GET /api/v1/sessions/{id}`.
    pub async fn get_session(&self, session_id: &str) -> Result<SessionSummary, CliError> {
        validate_session_id(session_id)?;
        let url = self.endpoint(&format!("/api/v1/sessions/{session_id}"))?;
        let req = self.attach_auth(self.http.get(url))?;
        let res = req
            .send()
            .await
            .map_err(|err| CliError::Transport(format!("get session request failed: {err}")))?;
        Self::decode_json_response(res).await
    }

    /// `POST /api/v1/sessions` with optional zeroized request-scoped ephemeral secrets.
    pub async fn create_session(
        &self,
        request: &CreateSessionRequest,
        ephemeral_secrets: BTreeMap<String, SecretValue>,
    ) -> Result<SessionSummary, CliError> {
        let url = self.endpoint("/api/v1/sessions")?;
        let mut wire_secrets = BTreeMap::new();
        for (name, val) in ephemeral_secrets {
            wire_secrets.insert(name, OutgoingSecret(val.expose().to_owned()));
        }
        let payload = CreateSessionWirePayload {
            request,
            ephemeral_secrets: wire_secrets,
        };
        let req = self.attach_auth(self.http.post(url))?.json(&payload);
        let res = req
            .send()
            .await
            .map_err(|err| CliError::Transport(format!("create session request failed: {err}")))?;
        Self::decode_json_response(res).await
    }

    /// `POST /api/v1/sessions/{id}/stop`.
    pub async fn stop_session(&self, session_id: &str) -> Result<(), CliError> {
        validate_session_id(session_id)?;
        let url = self.endpoint(&format!("/api/v1/sessions/{session_id}/stop"))?;
        let req = self.attach_auth(self.http.post(url))?;
        let res = req
            .send()
            .await
            .map_err(|err| CliError::Transport(format!("stop session request failed: {err}")))?;
        Self::check_empty_response(res).await
    }

    /// `DELETE /api/v1/sessions/{id}`.
    pub async fn remove_session(&self, session_id: &str) -> Result<(), CliError> {
        validate_session_id(session_id)?;
        let url = self.endpoint(&format!("/api/v1/sessions/{session_id}"))?;
        let req = self.attach_auth(self.http.delete(url))?;
        let res = req
            .send()
            .await
            .map_err(|err| CliError::Transport(format!("remove session request failed: {err}")))?;
        Self::check_empty_response(res).await
    }

    /// `PUT /api/v1/sessions/{id}/workspace` uploading a sealed `tar.zst` archive.
    pub async fn upload_workspace(
        &self,
        session_id: &str,
        archive_zst: Bytes,
    ) -> Result<WorkspaceUploadResponse, CliError> {
        validate_session_id(session_id)?;
        let url = self.endpoint(&format!("/api/v1/sessions/{session_id}/workspace"))?;
        let req = self
            .attach_auth(self.http.put(url))?
            .header(CONTENT_TYPE, "application/zstd")
            .body(archive_zst);
        let res = req
            .send()
            .await
            .map_err(|err| CliError::Transport(format!("workspace upload failed: {err}")))?;
        Self::decode_json_response(res).await
    }

    /// `GET /api/v1/sessions/{id}/workspace/diff`.
    pub async fn diff_workspace(
        &self,
        session_id: &str,
    ) -> Result<WorkspaceDiffResponse, CliError> {
        validate_session_id(session_id)?;
        let url = self.endpoint(&format!("/api/v1/sessions/{session_id}/workspace/diff"))?;
        let req = self.attach_auth(self.http.get(url))?;
        let res = req
            .send()
            .await
            .map_err(|err| CliError::Transport(format!("workspace diff request failed: {err}")))?;
        Self::decode_json_response(res).await
    }

    /// `GET /api/v1/sessions/{id}/workspace` with a strict bounded transfer cap.
    pub async fn download_workspace(
        &self,
        session_id: &str,
        limits: &WorkspaceLimits,
    ) -> Result<Vec<u8>, CliError> {
        validate_session_id(session_id)?;
        let url = self.endpoint(&format!("/api/v1/sessions/{session_id}/workspace"))?;
        let req = self.attach_auth(self.http.get(url))?;
        let mut res = req
            .send()
            .await
            .map_err(|err| CliError::Transport(format!("workspace download failed: {err}")))?;

        let status = res.status();
        if !status.is_success() {
            let body = res.bytes().await.unwrap_or_default();
            return Err(parse_api_error(status, &body));
        }

        let max_bytes = limits.max_archive_transfer_bytes();
        if let Some(declared_len) = res.content_length()
            && declared_len > max_bytes
        {
            return Err(CliError::Transport(format!(
                "workspace download exceeds transfer limit ({declared_len} > {max_bytes} bytes)"
            )));
        }

        let mut out = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(|err| {
            CliError::Transport(format!("workspace download stream failed: {err}"))
        })? {
            let next_len = u64::try_from(out.len())
                .unwrap_or(u64::MAX)
                .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            if next_len > max_bytes {
                return Err(CliError::Transport(format!(
                    "workspace download exceeded transfer limit of {max_bytes} bytes"
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// Opens an authenticated binary `0x00`–`0x05` PTY WebSocket stream to `session_id`.
    pub async fn connect_pty_ws(
        &self,
        session_id: &str,
        read_only: bool,
    ) -> Result<PtyWebSocket, CliError> {
        validate_session_id(session_id)?;
        let mut ws_url = self.endpoint(&format!("/api/v1/sessions/{session_id}/pty"))?;
        let ws_scheme = if ws_url.scheme() == "https" {
            "wss"
        } else {
            "ws"
        };
        ws_url
            .set_scheme(ws_scheme)
            .map_err(|()| CliError::Usage("failed to construct ws/wss URL".to_owned()))?;
        ws_url.set_query(Some(if read_only { "ro=1" } else { "ro=0" }));

        let mut req = ws_url
            .as_str()
            .into_client_request()
            .map_err(|err| CliError::Transport(format!("WS request build failed: {err}")))?;
        if let Some(token) = &self.bearer {
            let header_val =
                HeaderValue::from_str(&format!("Bearer {}", token.expose())).map_err(|_| {
                    CliError::Usage(
                        "CLI bearer token contains invalid header characters".to_owned(),
                    )
                })?;
            req.headers_mut().insert(AUTHORIZATION, header_val);
        }
        if let Ok(origin_val) = HeaderValue::from_str(&self.origin_header) {
            req.headers_mut().insert(ORIGIN, origin_val);
        }

        let (stream, _resp) = connect_async(req)
            .await
            .map_err(|err| CliError::Transport(format!("PTY WebSocket connect failed: {err}")))?;
        Ok(stream)
    }
}

fn parse_api_error(status: StatusCode, body: &[u8]) -> CliError {
    if let Ok(parsed) = serde_json::from_slice::<ErrorResponse>(body) {
        return CliError::Api {
            status: status.as_u16(),
            code: parsed.code,
            message: parsed.message,
        };
    }
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    CliError::Api {
        status: status.as_u16(),
        code: "http_error".to_owned(),
        message: if trimmed.is_empty() {
            status
                .canonical_reason()
                .unwrap_or("request failed")
                .to_owned()
        } else {
            trimmed.chars().take(256).collect()
        },
    }
}
