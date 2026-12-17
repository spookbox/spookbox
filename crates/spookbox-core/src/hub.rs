//! Multi-client PTY session hub with per-client `FlowAck` backpressure,
//! slow-client eviction, last-active-writer resize, `--readonly` observers,
//! reconnect replay + `SIGWINCH` redraw nudge, and IDOR ownership enforcement.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use jiff::Timestamp;
use spookbox_protocol::{
    ControlMessage, CreateSessionRequest, DEFAULT_FLOW_WINDOW_BYTES, Frame, MAX_DATA_PAYLOAD_BYTES,
    NetMode, Osc52Filter, PROTOCOL_VERSION, ProtocolError, PtySignal, SenderFlowControl,
    SessionStatus, SessionSummary, WorkspaceDiffResponse, WorkspaceSource,
};
use tokio::sync::{Mutex, RwLock, mpsc};
use uuid::Uuid;

use crate::audit::{AuditEventKind, AuditLogger};
use crate::backend::{
    CreateSandboxSpec, PtyControl, SandboxBackend, SandboxPtyEvent, extract_git_https_host,
    init_git_clone_workspace, prepare_git_clone_secret_mapping,
};
use crate::error::CoreError;
use crate::replay::{DEFAULT_REPLAY_CAPACITY_BYTES, RingBufferReplay, TerminalReplay};
use crate::secrets::{SecretStore, resolve_secret_mappings};
use crate::templates::TemplateCatalog;
use crate::workspace::{
    ManifestEntry, WorkspaceLimits, WorkspaceManifest, diff_workspace, pack_in_memory_archive,
    unpack_sealed_archive,
};

/// Default maximum buffered outbound bytes per attached client before eviction (8 MiB).
/// Allows healthy live browser clients to absorb large bursts (e.g., 200k-line ~4 MiB floods)
/// under 256 KiB `FlowAck` pacing while still evicting genuinely stalled consumers cleanly.
pub const DEFAULT_CLIENT_MAX_PENDING_BYTES: usize = 8 * 1024 * 1024;

/// Default outbound frame channel depth per attached client.
pub const DEFAULT_CLIENT_CHANNEL_CAPACITY: usize = 256;

/// Configuration knobs for [`SessionHub`].
#[derive(Debug, Clone)]
pub struct SessionHubConfig {
    /// Per-client `FlowAck` credit window (defaults to 256 KiB).
    pub flow_window_bytes: u32,
    /// Per-client buffered output ceiling while paused before clean eviction.
    pub client_max_pending_bytes: usize,
    /// Per-client outbound channel capacity.
    pub client_channel_capacity: usize,
    /// Scrollback replay ring buffer capacity per session (defaults to 512 KiB).
    pub replay_capacity_bytes: usize,
}

impl Default for SessionHubConfig {
    fn default() -> Self {
        Self {
            flow_window_bytes: DEFAULT_FLOW_WINDOW_BYTES,
            client_max_pending_bytes: DEFAULT_CLIENT_MAX_PENDING_BYTES,
            client_channel_capacity: DEFAULT_CLIENT_CHANNEL_CAPACITY,
            replay_capacity_bytes: DEFAULT_REPLAY_CAPACITY_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrainOutcome {
    /// All deliverable bytes/frames sent (or paused waiting for `FlowAck` credits).
    Idle,
    /// Outbound channel is temporarily full; wake up when a channel slot opens.
    WaitChannel,
    /// Queued terminal `Exit`/`Error` control frame has been delivered; drop sender cleanly.
    TerminalDelivered,
    /// Client receiver was closed.
    Disconnected,
}

struct AttachedClient {
    read_only: bool,
    flow: SenderFlowControl,
    /// Coalesced raw output bytes awaiting `FlowAck` credits or channel capacity.
    pending_bytes: VecDeque<u8>,
    /// Terminal lifecycle notification (`Exit` or `Error`) delivered once pending output drains.
    pending_terminal: Option<ControlMessage>,
    /// Guards against spawning duplicate channel-readiness drain waiters for this client.
    drain_scheduled: bool,
    tx: mpsc::Sender<Frame>,
}

impl AttachedClient {
    fn new(read_only: bool, flow_window_bytes: u32, tx: mpsc::Sender<Frame>) -> Self {
        let flow = SenderFlowControl::new(flow_window_bytes)
            .unwrap_or_else(|_| SenderFlowControl::with_default_window());
        Self {
            read_only,
            flow,
            pending_bytes: VecDeque::new(),
            pending_terminal: None,
            drain_scheduled: false,
            tx,
        }
    }

    /// Enqueues `chunk` for delivery, coalescing small chunks and enforcing `max_pending_bytes`.
    ///
    /// Returns `Ok(DrainOutcome)` if delivered or buffered cleanly, or `Err(reason)` when the
    /// client must be evicted (disconnected or slow consumer exceeding buffer cap).
    fn enqueue_output(
        &mut self,
        chunk: &[u8],
        max_pending_bytes: usize,
    ) -> Result<DrainOutcome, String> {
        if chunk.is_empty() {
            return Ok(DrainOutcome::Idle);
        }
        if self.tx.is_closed() {
            return Err("client receiver disconnected".to_owned());
        }

        self.pending_bytes.extend(chunk.iter().copied());
        let outcome = self.drain_available();
        if outcome == DrainOutcome::Disconnected {
            return Err("client receiver disconnected".to_owned());
        }

        if self.pending_bytes.len() > max_pending_bytes {
            return Err(format!(
                "slow client exceeded pending buffer limit ({} > {max_pending_bytes} bytes)",
                self.pending_bytes.len()
            ));
        }
        Ok(outcome)
    }

    /// Applies a `FlowAck` credit grant and drains coalesced buffered output (and any
    /// queued terminal notification once all buffered output has been flushed).
    fn apply_ack(&mut self, acked_bytes: u32) -> Result<DrainOutcome, CoreError> {
        let _ = self.flow.apply_ack(acked_bytes)?;
        Ok(self.drain_available())
    }

    /// Queues a terminal lifecycle frame (`Exit` or `Error`) for guaranteed delivery
    /// once all buffered output has drained.
    fn queue_terminal(&mut self, msg: ControlMessage) -> DrainOutcome {
        self.pending_terminal = Some(msg);
        self.drain_available()
    }

    /// Sends as many coalesced buffered bytes as available `FlowAck` credits and channel
    /// capacity allow, followed by any queued terminal lifecycle control frame.
    ///
    /// Reserves a channel slot via `try_reserve()` BEFORE deducting credits so a full
    /// channel never leaks credit accounting.
    fn drain_available(&mut self) -> DrainOutcome {
        while !self.pending_bytes.is_empty() {
            let max_grant = self.pending_bytes.len().min(MAX_DATA_PAYLOAD_BYTES);
            if self.flow.available_credits() == 0 {
                // Record pause transition if not yet paused, without consuming credits.
                let _ = self.flow.take_credits(max_grant);
                return DrainOutcome::Idle;
            }

            let permit = match self.tx.try_reserve() {
                Ok(permit) => permit,
                Err(mpsc::error::TrySendError::Full(())) => {
                    return DrainOutcome::WaitChannel;
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return DrainOutcome::Disconnected;
                }
            };

            let granted = self.flow.take_credits(max_grant);
            if granted == 0 {
                drop(permit);
                return DrainOutcome::Idle;
            }

            let payload: Vec<u8> = self.pending_bytes.drain(..granted).collect();
            permit.send(Frame::Output(payload));
        }

        if self.pending_terminal.is_some() {
            match self.tx.try_reserve() {
                Ok(permit) => {
                    if let Some(msg) = self.pending_terminal.take() {
                        permit.send(Frame::Control(msg));
                    }
                    return DrainOutcome::TerminalDelivered;
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    return DrainOutcome::WaitChannel;
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return DrainOutcome::Disconnected;
                }
            }
        }

        DrainOutcome::Idle
    }

    fn try_send_control(&self, msg: ControlMessage) {
        let _ = self.tx.try_send(Frame::Control(msg));
    }
}

/// Spawns a single-flight waiter that resumes draining `client_id` as soon as
/// outbound channel capacity becomes available.
fn schedule_drain_if_needed(
    session: &Arc<Mutex<SessionState>>,
    client_id: Uuid,
    client: &mut AttachedClient,
) {
    if client.drain_scheduled {
        return;
    }
    client.drain_scheduled = true;
    let tx = client.tx.clone();
    let session = session.clone();

    tokio::spawn(async move {
        let permit = match tx.reserve().await {
            Ok(permit) => permit,
            Err(_) => {
                let mut guard = session.lock().await;
                if guard.clients.remove(&client_id).is_some() {
                    guard.broadcast_peer_counts();
                }
                return;
            }
        };

        let mut guard = session.lock().await;
        // Release the reserved permit while holding `session` so no other sender
        // can steal the slot before `drain_available()` claims it.
        drop(permit);

        let outcome = if let Some(client) = guard.clients.get_mut(&client_id) {
            client.drain_scheduled = false;
            client.drain_available()
        } else {
            return;
        };

        match outcome {
            DrainOutcome::WaitChannel => {
                if let Some(client) = guard.clients.get_mut(&client_id) {
                    schedule_drain_if_needed(&session, client_id, client);
                }
            }
            DrainOutcome::TerminalDelivered | DrainOutcome::Disconnected => {
                if guard.clients.remove(&client_id).is_some() {
                    guard.broadcast_peer_counts();
                }
            }
            DrainOutcome::Idle => {}
        }
    });
}

struct PendingPtyLaunch {
    command: Vec<String>,
    env: BTreeMap<String, String>,
    cols: u16,
    rows: u16,
    expected_baseline_digest: String,
}

struct SessionState {
    id: String,
    name: String,
    owner_id: String,
    sandbox_id: String,
    workdir: String,
    template_id: Option<String>,
    image: String,
    net_mode: NetMode,
    status: SessionStatus,
    created_at: String,
    exit_code: Option<i32>,
    terminal_message: Option<ControlMessage>,
    last_dims: (u16, u16),
    pty_control: Option<Arc<dyn PtyControl>>,
    pending_pty: Option<PendingPtyLaunch>,
    replay: Box<dyn TerminalReplay>,
    osc52_filter: Osc52Filter,
    clients: BTreeMap<Uuid, AttachedClient>,
    retired_flow_pauses: u64,
    workspace_lock: Arc<Mutex<()>>,
    baseline_manifest: Option<WorkspaceManifest>,
    baseline_contents: BTreeMap<String, Vec<u8>>,
}

impl SessionState {
    fn summary(&self) -> SessionSummary {
        let (active_writers, observers) = self.peer_counts();
        SessionSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            owner_id: self.owner_id.clone(),
            template_id: self.template_id.clone(),
            image: self.image.clone(),
            net_mode: self.net_mode,
            status: self.status,
            created_at: self.created_at.clone(),
            active_writers,
            observers,
            exit_code: self.exit_code,
        }
    }

    fn peer_counts(&self) -> (u32, u32) {
        let mut writers: u32 = 0;
        let mut observers: u32 = 0;
        for client in self.clients.values() {
            if client.tx.is_closed() {
                continue;
            }
            if client.read_only {
                observers = observers.saturating_add(1);
            } else {
                writers = writers.saturating_add(1);
            }
        }
        (writers, observers)
    }

    fn prune_disconnected(&mut self) -> bool {
        let before = self.clients.len();
        self.clients.retain(|_, client| !client.tx.is_closed());
        self.clients.len() != before
    }

    fn broadcast_peer_counts(&self) {
        let (active_writers, observers) = self.peer_counts();
        let msg = ControlMessage::PeerCount {
            active_writers,
            observers,
        };
        for client in self.clients.values() {
            client.try_send_control(msg.clone());
        }
    }
}

/// Live client attachment handle returned by [`SessionHub::attach`].
pub struct ClientAttachment {
    /// Unique identifier for this client attachment.
    pub client_id: Uuid,
    /// Target session identifier.
    pub session_id: String,
    /// Whether this client is a read-only observer.
    pub read_only: bool,
    /// Outbound wire frames to forward to the browser WS or local CLI terminal.
    pub rx: mpsc::Receiver<Frame>,
    session: Arc<Mutex<SessionState>>,
    audit: AuditLogger,
    actor_id: String,
}

impl ClientAttachment {
    /// Sends stdin bytes from this client to the guest PTY (rejected for `--readonly` observers).
    pub async fn send_input(&self, data: &[u8]) -> Result<(), CoreError> {
        if self.read_only {
            return Err(CoreError::Forbidden(
                "read-only observer cannot write to PTY stdin".to_owned(),
            ));
        }
        let pty = {
            let guard = self.session.lock().await;
            if !guard.clients.contains_key(&self.client_id) {
                return Err(CoreError::Forbidden(
                    "client attachment is closed".to_owned(),
                ));
            }
            guard.pty_control.clone()
        };
        let pty = pty.ok_or_else(|| CoreError::Backend("session PTY is not running".to_owned()))?;
        pty.write_stdin(data).await
    }

    /// Resizes the guest PTY (last-active-writer wins; rejected for `--readonly` observers).
    pub async fn resize(&self, cols: u16, rows: u16) -> Result<(), CoreError> {
        if self.read_only {
            return Err(CoreError::Forbidden(
                "read-only observer cannot resize PTY".to_owned(),
            ));
        }
        if cols == 0 || rows == 0 {
            return Err(CoreError::InvalidConfig(
                "terminal cols and rows must be >= 1".to_owned(),
            ));
        }
        let pty = {
            let mut guard = self.session.lock().await;
            if !guard.clients.contains_key(&self.client_id) {
                return Err(CoreError::Forbidden(
                    "client attachment is closed".to_owned(),
                ));
            }
            guard.last_dims = (cols, rows);
            guard.pty_control.clone()
        };
        let pty = pty.ok_or_else(|| CoreError::Backend("session PTY is not running".to_owned()))?;
        pty.resize(cols, rows).await
    }

    /// Forwards a POSIX signal to the guest PTY (rejected for `--readonly` observers).
    pub async fn send_signal(&self, sig: PtySignal) -> Result<(), CoreError> {
        if self.read_only {
            return Err(CoreError::Forbidden(
                "read-only observer cannot signal guest process".to_owned(),
            ));
        }
        let pty = {
            let guard = self.session.lock().await;
            if !guard.clients.contains_key(&self.client_id) {
                return Err(CoreError::Forbidden(
                    "client attachment is closed".to_owned(),
                ));
            }
            guard.pty_control.clone()
        };
        let pty = pty.ok_or_else(|| CoreError::Backend("session PTY is not running".to_owned()))?;
        pty.signal(sig).await
    }

    /// Processes a `FlowAck` (`0x03`) frame from this client, replenishing credits
    /// and draining any buffered output chunks (and any queued terminal notification).
    pub async fn ack_flow(&self, acked_bytes: u32) -> Result<(), CoreError> {
        let mut guard = self.session.lock().await;
        let outcome = {
            let client = guard
                .clients
                .get_mut(&self.client_id)
                .ok_or_else(|| CoreError::Forbidden("client attachment is closed".to_owned()))?;
            client.apply_ack(acked_bytes)?
        };
        match outcome {
            DrainOutcome::WaitChannel => {
                if let Some(client) = guard.clients.get_mut(&self.client_id) {
                    schedule_drain_if_needed(&self.session, self.client_id, client);
                }
            }
            DrainOutcome::TerminalDelivered | DrainOutcome::Disconnected => {
                if guard.clients.remove(&self.client_id).is_some() {
                    guard.broadcast_peer_counts();
                }
            }
            DrainOutcome::Idle => {}
        }
        Ok(())
    }

    /// Returns the number of times this client hit backpressure pause so far.
    pub async fn pause_count(&self) -> u64 {
        let guard = self.session.lock().await;
        guard
            .clients
            .get(&self.client_id)
            .map_or(0, |c| c.flow.pause_count())
    }

    /// Detaches this client cleanly without stopping the underlying sandbox session.
    pub async fn detach(self) {
        let (_, ctrl) = self.into_split();
        ctrl.detach().await;
    }

    /// Splits this attachment into its outbound frame receiver and concurrent control handle.
    #[must_use]
    pub fn into_split(self) -> (mpsc::Receiver<Frame>, ClientControl) {
        (
            self.rx,
            ClientControl {
                client_id: self.client_id,
                session_id: self.session_id,
                read_only: self.read_only,
                session: self.session,
                audit: self.audit,
                actor_id: self.actor_id,
            },
        )
    }
}

/// Control half of a split [`ClientAttachment`] for concurrent inbound WS/CLI handling.
pub struct ClientControl {
    /// Unique identifier for this client attachment.
    pub client_id: Uuid,
    /// Target session identifier.
    pub session_id: String,
    /// Whether this client is a read-only observer.
    pub read_only: bool,
    session: Arc<Mutex<SessionState>>,
    audit: AuditLogger,
    actor_id: String,
}

impl ClientControl {
    /// Sends stdin bytes from this client to the guest PTY (rejected for `--readonly` observers).
    pub async fn send_input(&self, data: &[u8]) -> Result<(), CoreError> {
        if self.read_only {
            return Err(CoreError::Forbidden(
                "read-only observer cannot write to PTY stdin".to_owned(),
            ));
        }
        let pty = {
            let guard = self.session.lock().await;
            if !guard.clients.contains_key(&self.client_id) {
                return Err(CoreError::Forbidden(
                    "client attachment is closed".to_owned(),
                ));
            }
            guard.pty_control.clone()
        };
        let pty = pty.ok_or_else(|| CoreError::Backend("session PTY is not running".to_owned()))?;
        pty.write_stdin(data).await
    }

    /// Resizes the guest PTY (last-active-writer wins; rejected for `--readonly` observers).
    pub async fn resize(&self, cols: u16, rows: u16) -> Result<(), CoreError> {
        if self.read_only {
            return Err(CoreError::Forbidden(
                "read-only observer cannot resize PTY".to_owned(),
            ));
        }
        if cols == 0 || rows == 0 {
            return Err(CoreError::InvalidConfig(
                "terminal cols and rows must be >= 1".to_owned(),
            ));
        }
        let pty = {
            let mut guard = self.session.lock().await;
            if !guard.clients.contains_key(&self.client_id) {
                return Err(CoreError::Forbidden(
                    "client attachment is closed".to_owned(),
                ));
            }
            guard.last_dims = (cols, rows);
            guard.pty_control.clone()
        };
        let pty = pty.ok_or_else(|| CoreError::Backend("session PTY is not running".to_owned()))?;
        pty.resize(cols, rows).await
    }

    /// Forwards a POSIX signal to the guest PTY (rejected for `--readonly` observers).
    pub async fn send_signal(&self, sig: PtySignal) -> Result<(), CoreError> {
        if self.read_only {
            return Err(CoreError::Forbidden(
                "read-only observer cannot signal guest process".to_owned(),
            ));
        }
        let pty = {
            let guard = self.session.lock().await;
            if !guard.clients.contains_key(&self.client_id) {
                return Err(CoreError::Forbidden(
                    "client attachment is closed".to_owned(),
                ));
            }
            guard.pty_control.clone()
        };
        let pty = pty.ok_or_else(|| CoreError::Backend("session PTY is not running".to_owned()))?;
        pty.signal(sig).await
    }

    /// Processes a `FlowAck` (`0x03`) frame from this client.
    ///
    /// A valid (`acked_bytes > 0`) acknowledgement arriving after the client entry
    /// was already removed during terminal drain (e.g., after `ControlMessage::Exit`
    /// or `ResyncRequired` was queued) is treated as a harmless no-op so the
    /// transport writer can finish draining all queued frames cleanly.
    pub async fn ack_flow(&self, acked_bytes: u32) -> Result<(), CoreError> {
        if acked_bytes == 0 {
            return Err(CoreError::Protocol(ProtocolError::ZeroFlowAck));
        }
        let mut guard = self.session.lock().await;
        let outcome = {
            let Some(client) = guard.clients.get_mut(&self.client_id) else {
                return Ok(());
            };
            client.apply_ack(acked_bytes)?
        };
        match outcome {
            DrainOutcome::WaitChannel => {
                if let Some(client) = guard.clients.get_mut(&self.client_id) {
                    schedule_drain_if_needed(&self.session, self.client_id, client);
                }
            }
            DrainOutcome::TerminalDelivered | DrainOutcome::Disconnected => {
                if guard.clients.remove(&self.client_id).is_some() {
                    guard.broadcast_peer_counts();
                }
            }
            DrainOutcome::Idle => {}
        }
        Ok(())
    }

    /// Detaches this client cleanly without stopping the underlying sandbox session.
    pub async fn detach(self) {
        {
            let mut guard = self.session.lock().await;
            guard.clients.remove(&self.client_id);
            guard.broadcast_peer_counts();
        }
        let mut meta = BTreeMap::new();
        meta.insert("read_only".to_owned(), self.read_only.to_string());
        self.audit.log(
            AuditEventKind::SessionDetached,
            &self.actor_id,
            Some(&self.session_id),
            "ok",
            meta,
        );
    }
}

/// Central coordinator for detached multi-client sandbox sessions.
pub struct SessionHub {
    backend: Arc<dyn SandboxBackend>,
    templates: Arc<RwLock<TemplateCatalog>>,
    secrets: Arc<dyn SecretStore>,
    audit: AuditLogger,
    config: SessionHubConfig,
    sessions: RwLock<BTreeMap<String, Arc<Mutex<SessionState>>>>,
}

impl std::fmt::Debug for SessionHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionHub")
            .field("backend_kind", &self.backend.kind())
            .field("config", &self.config)
            .finish()
    }
}

impl SessionHub {
    /// Creates a new [`SessionHub`].
    #[must_use]
    pub fn new(
        backend: Arc<dyn SandboxBackend>,
        templates: TemplateCatalog,
        secrets: Arc<dyn SecretStore>,
        audit: AuditLogger,
        config: SessionHubConfig,
    ) -> Self {
        Self {
            backend,
            templates: Arc::new(RwLock::new(templates)),
            secrets,
            audit,
            config,
            sessions: RwLock::new(BTreeMap::new()),
        }
    }

    /// Returns the active backend kind (`"local"`, `"cloud"`, or `"fake"`).
    #[must_use]
    pub fn backend_kind(&self) -> &'static str {
        self.backend.kind()
    }

    /// Returns a handle to the hub's metadata-only audit logger.
    #[must_use]
    pub fn audit(&self) -> &AuditLogger {
        &self.audit
    }

    /// Lists all templates currently loaded in the catalog.
    pub async fn list_templates(&self) -> Vec<spookbox_protocol::TemplateSpec> {
        self.templates.read().await.list()
    }

    /// Creates a detached sandbox session owned by `owner_id`, optionally initializing
    /// a Git-clone workspace using proxy-injected credentials, and spawns its PTY fan-out task.
    pub async fn create_session(
        &self,
        owner_id: &str,
        req: CreateSessionRequest,
    ) -> Result<SessionSummary, CoreError> {
        self.create_session_with_ephemeral_secrets(owner_id, req, BTreeMap::new())
            .await
    }

    /// Creates a detached sandbox session owned by `owner_id`, overlaying request-scoped
    /// zeroized `ephemeral_secrets` (such as CLI `--secret NAME`) strictly for sandbox
    /// creation and dropping/scrubbing them immediately afterward.
    pub async fn create_session_with_ephemeral_secrets(
        &self,
        owner_id: &str,
        req: CreateSessionRequest,
        ephemeral_secrets: BTreeMap<String, crate::secrets::SecretValue>,
    ) -> Result<SessionSummary, CoreError> {
        let mut launch = {
            let catalog = self.templates.read().await;
            catalog.resolve_launch_spec(&req)?
        };

        // If the workspace is a Git clone, require egress, allowlist its host, and bind proxy-injected Git PAT.
        if let WorkspaceSource::GitClone {
            ref url,
            ref credential_secret,
            ..
        } = launch.workspace
        {
            if launch.egress.mode == NetMode::None {
                return Err(CoreError::InvalidConfig(
                    "git_clone workspace requires network egress (net_mode cannot be 'none')"
                        .to_owned(),
                ));
            }
            let git_host = extract_git_https_host(url)?;
            if launch.egress.mode == NetMode::Allowlist
                && !launch
                    .egress
                    .allow_hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&git_host))
            {
                launch.egress.allow_hosts.push(git_host);
            }
            if let Some(secret_name) = credential_secret {
                let git_secret_spec = prepare_git_clone_secret_mapping(url, secret_name)?;
                launch.secrets.push(git_secret_spec);
            }
        }

        let resolved_secrets = {
            let overlay = crate::secrets::OverlaySecretStore::new(
                owner_id,
                ephemeral_secrets,
                self.secrets.as_ref(),
            );
            resolve_secret_mappings(&overlay, owner_id, &launch.secrets).await?
        };

        let session_id = format!("sbx-{}", Uuid::now_v7().simple());
        let name = req.name.clone().unwrap_or_else(|| session_id.clone());

        let create_spec = CreateSandboxSpec {
            sandbox_name: session_id.clone(),
            image: launch.image.clone(),
            workdir: launch.workdir.clone(),
            egress: launch.egress.clone(),
            env: launch.env.clone(),
            secrets: resolved_secrets,
            cpus: launch.cpus,
            memory_mib: launch.memory_mib,
        };

        let sandbox_id = self.backend.create_sandbox(create_spec).await?;

        if matches!(launch.workspace, WorkspaceSource::GitClone { .. })
            && let Err(err) = init_git_clone_workspace(
                self.backend.as_ref(),
                &sandbox_id,
                &launch.workdir,
                &launch.workspace,
            )
            .await
        {
            let _ = self.backend.remove_sandbox(&sandbox_id).await;
            return Err(err);
        }

        let (status, spawned_opt, pending_pty) = if let WorkspaceSource::SealedArchive {
            ref baseline_digest,
        } = launch.workspace
        {
            (
                SessionStatus::Starting,
                None,
                Some(PendingPtyLaunch {
                    command: launch.command,
                    env: launch.env,
                    cols: launch.cols,
                    rows: launch.rows,
                    expected_baseline_digest: baseline_digest.clone(),
                }),
            )
        } else {
            let spawned = match self
                .backend
                .spawn_pty(
                    &sandbox_id,
                    &launch.command,
                    &launch.workdir,
                    &launch.env,
                    launch.cols,
                    launch.rows,
                )
                .await
            {
                Ok(pty) => pty,
                Err(err) => {
                    let _ = self.backend.remove_sandbox(&sandbox_id).await;
                    return Err(err);
                }
            };
            (SessionStatus::Running, Some(spawned), None)
        };

        let (pty_control, pty_events) = match spawned_opt {
            Some(spawned) => (Some(spawned.control), Some(spawned.events)),
            None => (None, None),
        };

        let state = Arc::new(Mutex::new(SessionState {
            id: session_id.clone(),
            name,
            owner_id: owner_id.to_owned(),
            sandbox_id,
            workdir: launch.workdir,
            template_id: launch.template_id,
            image: launch.image,
            net_mode: launch.egress.mode,
            status,
            created_at: Timestamp::now().to_string(),
            exit_code: None,
            terminal_message: None,
            last_dims: (launch.cols, launch.rows),
            pty_control,
            pending_pty,
            replay: Box::new(RingBufferReplay::new(self.config.replay_capacity_bytes)),
            osc52_filter: Osc52Filter::new(),
            clients: BTreeMap::new(),
            retired_flow_pauses: 0,
            workspace_lock: Arc::new(Mutex::new(())),
            baseline_manifest: None,
            baseline_contents: BTreeMap::new(),
        }));

        let summary = {
            let guard = state.lock().await;
            guard.summary()
        };

        {
            let mut guard = self.sessions.write().await;
            guard.insert(session_id.clone(), state.clone());
        }

        if let Some(events) = pty_events {
            spawn_pty_fanout_task(
                state,
                events,
                self.config.client_max_pending_bytes,
                self.audit.clone(),
            );
        }

        let mut meta = BTreeMap::new();
        meta.insert("backend".to_owned(), self.backend.kind().to_owned());
        meta.insert("image".to_owned(), summary.image.clone());
        self.audit.log(
            AuditEventKind::SessionCreated,
            owner_id,
            Some(&session_id),
            "ok",
            meta,
        );

        Ok(summary)
    }

    /// Lists all sessions owned by `owner_id`.
    pub async fn list_sessions(&self, owner_id: &str) -> Vec<SessionSummary> {
        let handles: Vec<Arc<Mutex<SessionState>>> = {
            let guard = self.sessions.read().await;
            guard.values().cloned().collect()
        };
        let mut out = Vec::new();
        for handle in handles {
            let guard = handle.lock().await;
            if guard.owner_id == owner_id {
                out.push(guard.summary());
            }
        }
        out
    }

    /// Returns a session summary after enforcing per-session IDOR ownership.
    pub async fn get_session(
        &self,
        owner_id: &str,
        session_id: &str,
    ) -> Result<SessionSummary, CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let guard = handle.lock().await;
        Ok(guard.summary())
    }

    /// Returns total `FlowAck` backpressure pause transitions observed across active and
    /// retired clients attached to `session_id`.
    pub async fn session_flow_pauses(
        &self,
        owner_id: &str,
        session_id: &str,
    ) -> Result<u64, CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let guard = handle.lock().await;
        let active: u64 = guard
            .clients
            .values()
            .fold(0_u64, |acc, c| acc.saturating_add(c.flow.pause_count()));
        Ok(guard.retired_flow_pauses.saturating_add(active))
    }

    /// Records the sealed workspace baseline manifest and contents for `session_id`.
    pub async fn set_workspace_baseline(
        &self,
        owner_id: &str,
        session_id: &str,
        manifest: WorkspaceManifest,
        contents: BTreeMap<String, Vec<u8>>,
    ) -> Result<(), CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let workspace_lock = {
            let guard = handle.lock().await;
            guard.workspace_lock.clone()
        };
        let _ws_guard = workspace_lock.lock().await;
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        self.commit_workspace_baseline_locked(&handle, owner_id, session_id, manifest, contents)
            .await;
        Ok(())
    }

    async fn commit_workspace_baseline_locked(
        &self,
        handle: &Arc<Mutex<SessionState>>,
        owner_id: &str,
        session_id: &str,
        manifest: WorkspaceManifest,
        contents: BTreeMap<String, Vec<u8>>,
    ) {
        let digest = manifest.baseline_digest.clone();
        let file_count = manifest.entries.len();
        {
            let mut guard = handle.lock().await;
            guard.baseline_manifest = Some(manifest);
            guard.baseline_contents = contents;
        }
        let mut meta = BTreeMap::new();
        meta.insert("baseline_digest".to_owned(), digest);
        meta.insert("file_count".to_owned(), file_count.to_string());
        self.audit.log(
            AuditEventKind::WorkspaceUploaded,
            owner_id,
            Some(session_id),
            "ok",
            meta,
        );
    }

    /// Retrieves the recorded sealed workspace baseline manifest and contents for `session_id`.
    pub async fn get_workspace_baseline(
        &self,
        owner_id: &str,
        session_id: &str,
    ) -> Result<Option<(WorkspaceManifest, BTreeMap<String, Vec<u8>>)>, CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let guard = handle.lock().await;
        Ok(guard
            .baseline_manifest
            .clone()
            .map(|m| (m, guard.baseline_contents.clone())))
    }

    /// Validates, uploads, and records a sealed `tar.zst` workspace archive into `session_id`.
    ///
    /// Rejects path traversal, symlinks, denied secret paths, and decompression-limit violations
    /// BEFORE forwarding bytes to the sandbox backend, and serializes guest replacement plus
    /// baseline recording per session via `workspace_lock` so concurrent uploads never interleave.
    ///
    /// For sessions created with [`WorkspaceSource::SealedArchive`], verifies the uploaded archive's
    /// digest matches the declared baseline and spawns the deferred guest PTY command ONLY AFTER
    /// guest workspace extraction succeeds.
    pub async fn upload_workspace(
        &self,
        owner_id: &str,
        session_id: &str,
        archive_zst: Bytes,
        limits: &WorkspaceLimits,
    ) -> Result<WorkspaceManifest, CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let unpacked = unpack_sealed_archive(&archive_zst, limits)?;
        let sanitized_archive = pack_in_memory_archive(&unpacked, limits)?;

        let mut entries = BTreeMap::new();
        let mut baseline_contents = BTreeMap::new();
        for (path, file) in unpacked {
            let size = u64::try_from(file.bytes.len()).unwrap_or(u64::MAX);
            entries.insert(
                path.clone(),
                ManifestEntry {
                    sha256: file.sha256,
                    size,
                    mode: file.mode,
                },
            );
            baseline_contents.insert(path, file.bytes);
        }
        let manifest = WorkspaceManifest::from_entries(entries);

        let workspace_lock = {
            let guard = handle.lock().await;
            guard.workspace_lock.clone()
        };
        let _ws_guard = workspace_lock.lock().await;

        // Re-verify session membership under `workspace_lock` before touching the guest.
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let (sandbox_id, workdir) = {
            let guard = handle.lock().await;
            if let Some(pending) = &guard.pending_pty
                && pending.expected_baseline_digest != manifest.baseline_digest
            {
                return Err(CoreError::WorkspaceSecurity(
                    "uploaded sealed archive baseline_digest does not match session declaration"
                        .to_owned(),
                ));
            }
            (guard.sandbox_id.clone(), guard.workdir.clone())
        };
        self.backend
            .upload_workspace_archive(&sandbox_id, &workdir, Bytes::from(sanitized_archive))
            .await?;

        self.commit_workspace_baseline_locked(
            &handle,
            owner_id,
            session_id,
            manifest.clone(),
            baseline_contents,
        )
        .await;

        let deferred_launch = {
            let mut guard = handle.lock().await;
            if guard.status == SessionStatus::Starting {
                guard.pending_pty.take()
            } else {
                None
            }
        };

        if let Some(pending) = deferred_launch {
            match self
                .backend
                .spawn_pty(
                    &sandbox_id,
                    &pending.command,
                    &workdir,
                    &pending.env,
                    pending.cols,
                    pending.rows,
                )
                .await
            {
                Ok(spawned) => {
                    let still_active = {
                        let sessions = self.sessions.read().await;
                        sessions.contains_key(session_id)
                    };
                    let mut should_start_fanout = false;
                    {
                        let mut guard = handle.lock().await;
                        if still_active && guard.status == SessionStatus::Starting {
                            guard.status = SessionStatus::Running;
                            guard.pty_control = Some(spawned.control);
                            should_start_fanout = true;
                        }
                    }
                    if should_start_fanout {
                        spawn_pty_fanout_task(
                            handle,
                            spawned.events,
                            self.config.client_max_pending_bytes,
                            self.audit.clone(),
                        );
                    }
                }
                Err(err) => {
                    let mut guard = handle.lock().await;
                    if guard.status == SessionStatus::Starting {
                        guard.status = SessionStatus::Failed;
                    }
                    return Err(err);
                }
            }
        }

        Ok(manifest)
    }

    /// Downloads and re-validates the current guest workspace as a sanitized `tar.zst` archive,
    /// returning `(archive_zst, optional_baseline_digest)`.
    pub async fn download_workspace(
        &self,
        owner_id: &str,
        session_id: &str,
        limits: &WorkspaceLimits,
    ) -> Result<(Vec<u8>, Option<String>), CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let workspace_lock = {
            let guard = handle.lock().await;
            guard.workspace_lock.clone()
        };
        let _ws_guard = workspace_lock.lock().await;

        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let (sandbox_id, workdir, baseline_digest) = {
            let guard = handle.lock().await;
            (
                guard.sandbox_id.clone(),
                guard.workdir.clone(),
                guard
                    .baseline_manifest
                    .as_ref()
                    .map(|m| m.baseline_digest.clone()),
            )
        };
        let raw = self
            .backend
            .download_workspace_archive(&sandbox_id, &workdir, limits.max_archive_transfer_bytes())
            .await?;
        // Re-validate and repack so a compromised guest cannot smuggle symlinks or secret files out.
        let unpacked = unpack_sealed_archive(&raw, limits)?;
        let sanitized = pack_in_memory_archive(&unpacked, limits)?;
        Ok((sanitized, baseline_digest))
    }

    /// Computes a unified diff of the guest workspace against the recorded session baseline.
    pub async fn diff_session_workspace(
        &self,
        owner_id: &str,
        session_id: &str,
        limits: &WorkspaceLimits,
    ) -> Result<WorkspaceDiffResponse, CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let workspace_lock = {
            let guard = handle.lock().await;
            guard.workspace_lock.clone()
        };
        let _ws_guard = workspace_lock.lock().await;

        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let (sandbox_id, workdir, baseline_manifest, baseline_contents) = {
            let guard = handle.lock().await;
            let manifest = guard
                .baseline_manifest
                .clone()
                .unwrap_or_else(|| WorkspaceManifest::from_entries(BTreeMap::new()));
            (
                guard.sandbox_id.clone(),
                guard.workdir.clone(),
                manifest,
                guard.baseline_contents.clone(),
            )
        };
        let raw = self
            .backend
            .download_workspace_archive(&sandbox_id, &workdir, limits.max_archive_transfer_bytes())
            .await?;
        let guest_files = unpack_sealed_archive(&raw, limits)?;
        let diff = diff_workspace(
            session_id,
            &baseline_manifest,
            &baseline_contents,
            &guest_files,
        );
        let mut meta = BTreeMap::new();
        meta.insert("changed_files".to_owned(), diff.entries.len().to_string());
        self.audit.log(
            AuditEventKind::WorkspaceDiffed,
            owner_id,
            Some(session_id),
            "ok",
            meta,
        );
        Ok(diff)
    }

    /// Attaches a new client (browser WS or CLI) to `session_id`, enforcing ownership,
    /// sending `ControlMessage::Ready`, replaying buffered scrollback, and sending a
    /// `SIGWINCH` redraw nudge when replaying non-empty history.
    pub async fn attach(
        &self,
        owner_id: &str,
        session_id: &str,
        read_only: bool,
    ) -> Result<ClientAttachment, CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let client_id = Uuid::new_v4();
        let (tx, rx) = mpsc::channel(self.config.client_channel_capacity);

        let (pty_to_nudge, replay_bytes) = {
            let mut guard = handle.lock().await;
            let _ = guard.prune_disconnected();
            let mut client = AttachedClient::new(read_only, self.config.flow_window_bytes, tx);
            client.try_send_control(ControlMessage::Ready {
                session_id: guard.id.clone(),
                read_only,
                protocol_version: PROTOCOL_VERSION,
                flow_window_bytes: self.config.flow_window_bytes,
            });

            let snap = guard.replay.snapshot();
            let mut outcome = DrainOutcome::Idle;
            if !snap.bytes.is_empty()
                && let Ok(o) =
                    client.enqueue_output(&snap.bytes, self.config.client_max_pending_bytes)
            {
                outcome = o;
            }

            if let Some(terminal_msg) = guard.terminal_message.clone() {
                outcome = client.queue_terminal(terminal_msg);
            }

            let nudge = if snap.request_sigwinch && guard.status == SessionStatus::Running {
                guard.pty_control.clone()
            } else {
                None
            };

            if !matches!(
                outcome,
                DrainOutcome::TerminalDelivered | DrainOutcome::Disconnected
            ) {
                if outcome == DrainOutcome::WaitChannel {
                    schedule_drain_if_needed(&handle, client_id, &mut client);
                }
                guard.clients.insert(client_id, client);
                guard.broadcast_peer_counts();
            }
            (nudge, snap.bytes.len())
        };

        if let Some(pty) = pty_to_nudge {
            // Best-effort SIGWINCH redraw nudge so full-screen TUIs repaint on attach.
            let _ = pty.signal(PtySignal::Sigwinch).await;
        }

        let mut meta = BTreeMap::new();
        meta.insert("read_only".to_owned(), read_only.to_string());
        meta.insert("replay_bytes".to_owned(), replay_bytes.to_string());
        self.audit.log(
            AuditEventKind::SessionAttached,
            owner_id,
            Some(session_id),
            "ok",
            meta,
        );

        Ok(ClientAttachment {
            client_id,
            session_id: session_id.to_owned(),
            read_only,
            rx,
            session: handle,
            audit: self.audit.clone(),
            actor_id: owner_id.to_owned(),
        })
    }

    /// Stops a running sandbox session (enforcing IDOR ownership).
    pub async fn stop_session(&self, owner_id: &str, session_id: &str) -> Result<(), CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let sandbox_id = {
            let guard = handle.lock().await;
            guard.sandbox_id.clone()
        };
        self.backend.stop_sandbox(&sandbox_id).await?;
        {
            let mut guard = handle.lock().await;
            guard.status = SessionStatus::Stopped;
            guard.pty_control = None;
            guard.pending_pty = None;
        }
        self.audit.log(
            AuditEventKind::SessionStopped,
            owner_id,
            Some(session_id),
            "ok",
            BTreeMap::new(),
        );
        Ok(())
    }

    /// Stops and removes a sandbox session from the hub and backend (enforcing IDOR ownership).
    ///
    /// Retains the session record in the hub if backend removal fails so callers can
    /// inspect and retry removal cleanly.
    pub async fn remove_session(&self, owner_id: &str, session_id: &str) -> Result<(), CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let sandbox_id = {
            let guard = handle.lock().await;
            guard.sandbox_id.clone()
        };

        self.backend.remove_sandbox(&sandbox_id).await?;

        {
            let mut guard = handle.lock().await;
            guard.status = SessionStatus::Stopped;
            guard.pty_control = None;
            guard.pending_pty = None;
            guard.clients.clear();
        }
        {
            let mut guard = self.sessions.write().await;
            guard.remove(session_id);
        }
        self.audit.log(
            AuditEventKind::SessionRemoved,
            owner_id,
            Some(session_id),
            "ok",
            BTreeMap::new(),
        );
        Ok(())
    }

    async fn get_authorized_handle(
        &self,
        owner_id: &str,
        session_id: &str,
    ) -> Result<Arc<Mutex<SessionState>>, CoreError> {
        let handle = {
            let guard = self.sessions.read().await;
            guard
                .get(session_id)
                .cloned()
                .ok_or_else(|| CoreError::SessionNotFound(session_id.to_owned()))?
        };
        let session_owner = {
            let guard = handle.lock().await;
            guard.owner_id.clone()
        };
        if session_owner != owner_id {
            return Err(CoreError::Forbidden(format!(
                "principal '{owner_id}' does not own session '{session_id}'"
            )));
        }
        Ok(handle)
    }
}

fn spawn_pty_fanout_task(
    session: Arc<Mutex<SessionState>>,
    mut events: mpsc::Receiver<SandboxPtyEvent>,
    max_pending_bytes: usize,
    audit: AuditLogger,
) {
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                SandboxPtyEvent::Output(raw) => {
                    let evicted = {
                        let mut guard = session.lock().await;
                        let filtered = guard.osc52_filter.filter_chunk(&raw);
                        if filtered.is_empty() {
                            Vec::new()
                        } else {
                            guard.replay.push(&filtered);
                            fanout_chunk(&session, &mut guard, &filtered, max_pending_bytes)
                        }
                    };
                    if !evicted.is_empty() {
                        let (sid, owner) = {
                            let guard = session.lock().await;
                            (guard.id.clone(), guard.owner_id.clone())
                        };
                        for reason in evicted {
                            let mut meta = BTreeMap::new();
                            meta.insert("reason".to_owned(), reason);
                            audit.log(
                                AuditEventKind::ClientEvicted,
                                &owner,
                                Some(&sid),
                                "evicted",
                                meta,
                            );
                        }
                    }
                }
                SandboxPtyEvent::Exited { code, signal } => {
                    let mut guard = session.lock().await;
                    let tail = guard.osc52_filter.flush();
                    if !tail.is_empty() {
                        guard.replay.push(&tail);
                        let _ = fanout_chunk(&session, &mut guard, &tail, max_pending_bytes);
                    }
                    guard.status = SessionStatus::Stopped;
                    guard.exit_code = code;
                    guard.pty_control = None;
                    let terminal_msg = ControlMessage::Exit { code, signal };
                    guard.terminal_message = Some(terminal_msg.clone());
                    deliver_terminal(&session, &mut guard, terminal_msg);
                    break;
                }
                SandboxPtyEvent::Error(msg) => {
                    let mut guard = session.lock().await;
                    guard.status = SessionStatus::Failed;
                    guard.pty_control = None;
                    let terminal_msg = ControlMessage::Error {
                        code: "pty_error".to_owned(),
                        message: msg,
                    };
                    guard.terminal_message = Some(terminal_msg.clone());
                    deliver_terminal(&session, &mut guard, terminal_msg);
                    break;
                }
            }
        }
        // If the backend closed the event channel without an explicit Exited or Error event,
        // flush remaining output and deliver a clean terminal Exit so attached and late clients close.
        let mut guard = session.lock().await;
        if guard.terminal_message.is_none() {
            let tail = guard.osc52_filter.flush();
            if !tail.is_empty() {
                guard.replay.push(&tail);
                let _ = fanout_chunk(&session, &mut guard, &tail, max_pending_bytes);
            }
            if guard.status == SessionStatus::Running {
                guard.status = SessionStatus::Stopped;
            }
            guard.pty_control = None;
            let terminal_msg = ControlMessage::Exit {
                code: guard.exit_code,
                signal: None,
            };
            guard.terminal_message = Some(terminal_msg.clone());
            deliver_terminal(&session, &mut guard, terminal_msg);
        }
    });
}

fn deliver_terminal(
    session: &Arc<Mutex<SessionState>>,
    guard: &mut SessionState,
    msg: ControlMessage,
) {
    let mut to_remove = Vec::new();
    for (&cid, client) in &mut guard.clients {
        match client.queue_terminal(msg.clone()) {
            DrainOutcome::TerminalDelivered | DrainOutcome::Disconnected => {
                to_remove.push(cid);
            }
            DrainOutcome::WaitChannel => {
                schedule_drain_if_needed(session, cid, client);
            }
            DrainOutcome::Idle => {
                // Pending output is paused awaiting `FlowAck`; `ack_flow` will deliver
                // `pending_terminal` and remove the client once output drains.
            }
        }
    }
    for cid in to_remove {
        guard.clients.remove(&cid);
    }
}

fn fanout_chunk(
    session: &Arc<Mutex<SessionState>>,
    guard: &mut SessionState,
    chunk: &[u8],
    max_pending_bytes: usize,
) -> Vec<String> {
    let mut to_evict = Vec::new();
    for (&cid, client) in &mut guard.clients {
        match client.enqueue_output(chunk, max_pending_bytes) {
            Ok(DrainOutcome::WaitChannel) => {
                schedule_drain_if_needed(session, cid, client);
            }
            Ok(
                DrainOutcome::Idle | DrainOutcome::TerminalDelivered | DrainOutcome::Disconnected,
            ) => {}
            Err(reason) => {
                client.try_send_control(ControlMessage::ResyncRequired {
                    reason: reason.clone(),
                });
                to_evict.push((cid, reason));
            }
        }
    }
    let mut reasons = Vec::with_capacity(to_evict.len());
    if !to_evict.is_empty() {
        for (cid, reason) in to_evict {
            if let Some(evicted) = guard.clients.remove(&cid) {
                guard.retired_flow_pauses = guard
                    .retired_flow_pauses
                    .saturating_add(evicted.flow.pause_count());
            }
            reasons.push(reason);
        }
        guard.broadcast_peer_counts();
    }
    reasons
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use spookbox_protocol::TemplateSpec;

    use super::*;
    use crate::backend::FakeBackend;
    use crate::secrets::EnvAndEphemeralSecretStore;

    fn test_catalog() -> TemplateCatalog {
        let mut catalog = TemplateCatalog::new();
        let tpl = TemplateSpec {
            id: "shell".to_owned(),
            name: "Shell".to_owned(),
            description: "Test shell".to_owned(),
            image: "debian:bookworm-slim".to_owned(),
            command: vec!["/bin/sh".to_owned()],
            workdir: "/workspace".to_owned(),
            net_mode: NetMode::Allowlist,
            allowed_hosts: vec!["example.com".to_owned()],
            env: BTreeMap::new(),
            secrets: Vec::new(),
            cpus: None,
            memory_mib: None,
        };
        assert!(catalog.insert(tpl).is_ok());
        catalog
    }

    fn base_req() -> CreateSessionRequest {
        CreateSessionRequest {
            template_id: Some("shell".to_owned()),
            name: Some("demo".to_owned()),
            image: None,
            command: None,
            net_mode: None,
            allow_hosts: Vec::new(),
            workspace: WorkspaceSource::Scratch,
            env: BTreeMap::new(),
            cols: Some(100),
            rows: Some(30),
        }
    }

    #[tokio::test]
    async fn slow_client_eviction_does_not_stall_active_peer_during_flood() {
        let backend = Arc::new(FakeBackend::new());
        let secrets = Arc::new(EnvAndEphemeralSecretStore::new());
        let (audit, audit_sink) = AuditLogger::in_memory();

        let hub = SessionHub::new(
            backend.clone(),
            test_catalog(),
            secrets,
            audit,
            SessionHubConfig {
                flow_window_bytes: 16 * 1024,
                client_max_pending_bytes: 32 * 1024,
                client_channel_capacity: 128,
                replay_capacity_bytes: 64 * 1024,
            },
        );

        let summary = match hub.create_session("alice", base_req()).await {
            Ok(s) => s,
            Err(err) => panic!("create session failed: {err}"),
        };

        let mut fast = match hub.attach("alice", &summary.id, false).await {
            Ok(c) => c,
            Err(err) => panic!("fast attach failed: {err}"),
        };
        let mut slow = match hub.attach("alice", &summary.id, true).await {
            Ok(c) => c,
            Err(err) => panic!("slow attach failed: {err}"),
        };

        // Flood 128 KiB across 64 chunks of 2 KiB while ONLY `fast` drains and acks.
        let total_flood_bytes = 64 * 2048;
        let producer_backend = backend.clone();
        let sid = summary.id.clone();
        let producer = tokio::spawn(async move {
            let chunk = Bytes::from(vec![b'X'; 2048]);
            for _ in 0..64 {
                let _ = producer_backend.push_pty_output(&sid, chunk.clone()).await;
                tokio::task::yield_now().await;
            }
        });

        let mut fast_bytes_received: usize = 0;
        let mut unacked: u32 = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while fast_bytes_received < total_flood_bytes {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = match tokio::time::timeout(remaining, fast.rx.recv()).await {
                Ok(Some(f)) => f,
                Ok(None) => panic!("fast client disconnected prematurely"),
                Err(_) => panic!(
                    "fast client stalled! received {fast_bytes_received}/{total_flood_bytes}"
                ),
            };
            if let Frame::Output(data) = frame {
                fast_bytes_received += data.len();
                unacked = unacked.saturating_add(u32::try_from(data.len()).unwrap_or(0));
                if unacked >= 4096 {
                    assert!(fast.ack_flow(unacked).await.is_ok());
                    unacked = 0;
                }
            }
        }
        assert!(producer.await.is_ok());
        assert_eq!(fast_bytes_received, total_flood_bytes);

        // Slow client (never acked) must have received a ResyncRequired control frame and been evicted.
        let mut saw_resync = false;
        while let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(200), slow.rx.recv()).await
        {
            if matches!(frame, Frame::Control(ControlMessage::ResyncRequired { .. })) {
                saw_resync = true;
                break;
            }
        }
        assert!(saw_resync, "expected slow client to receive ResyncRequired");

        // Eviction was audited without leaking PTY bytes ('XXXX...').
        let records = audit_sink.json_lines();
        assert!(records.iter().any(|l| l.contains("client_evicted")));
        assert!(!records.iter().any(|l| l.contains("XXXXXXXX")));
    }

    #[tokio::test]
    async fn enforces_idor_readonly_observers_osc52_filtering_and_replay_sigwinch() {
        let backend = Arc::new(FakeBackend::new().with_echo_stdin(true));
        let secrets = Arc::new(EnvAndEphemeralSecretStore::new());
        let (audit, _) = AuditLogger::in_memory();

        let hub = SessionHub::new(
            backend.clone(),
            test_catalog(),
            secrets,
            audit,
            SessionHubConfig::default(),
        );

        let summary = match hub.create_session("alice", base_req()).await {
            Ok(s) => s,
            Err(err) => panic!("create failed: {err}"),
        };

        // IDOR: Bob cannot inspect, attach, stop, or remove Alice's session.
        assert!(matches!(
            hub.get_session("bob", &summary.id).await,
            Err(CoreError::Forbidden(_))
        ));
        assert!(matches!(
            hub.attach("bob", &summary.id, false).await,
            Err(CoreError::Forbidden(_))
        ));

        // Emit output containing a split OSC 52 clipboard read query BEFORE attaching.
        assert!(
            backend
                .push_pty_output(&summary.id, Bytes::from_static(b"hello \x1b]52;c;"))
                .await
                .is_ok()
        );
        assert!(
            backend
                .push_pty_output(&summary.id, Bytes::from_static(b"?\x07world"))
                .await
                .is_ok()
        );
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Attach read-only observer: gets filtered replay ("hello world") + triggers SIGWINCH nudge.
        let mut observer = match hub.attach("alice", &summary.id, true).await {
            Ok(c) => c,
            Err(err) => panic!("observer attach failed: {err}"),
        };

        // Observer cannot write stdin, resize, or send signals.
        assert!(matches!(
            observer.send_input(b"ls\n").await,
            Err(CoreError::Forbidden(_))
        ));
        assert!(matches!(
            observer.resize(120, 40).await,
            Err(CoreError::Forbidden(_))
        ));
        assert!(matches!(
            observer.send_signal(PtySignal::Sigint).await,
            Err(CoreError::Forbidden(_))
        ));

        let mut replayed = Vec::new();
        while let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), observer.rx.recv()).await
        {
            if let Frame::Output(bytes) = frame {
                replayed.extend_from_slice(&bytes);
            }
        }
        assert_eq!(replayed, b"hello world");
        assert!(
            backend
                .recorded_signals(&summary.id)
                .await
                .contains(&PtySignal::Sigwinch)
        );

        // Read-write client CAN resize and write stdin.
        let writer = match hub.attach("alice", &summary.id, false).await {
            Ok(c) => c,
            Err(err) => panic!("writer attach failed: {err}"),
        };
        assert!(writer.resize(140, 50).await.is_ok());
        assert!(writer.send_input(b"pwd\n").await.is_ok());
        assert!(
            backend
                .recorded_resizes(&summary.id)
                .await
                .contains(&(140, 50))
        );
        assert_eq!(
            backend.recorded_inputs(&summary.id).await,
            vec![b"pwd\n".to_vec()]
        );

        writer.detach().await;
        observer.detach().await;
        assert!(hub.remove_session("alice", &summary.id).await.is_ok());
    }

    #[tokio::test]
    async fn resumes_pending_output_without_stalling_on_small_channel_and_coalesces_tiny_chunks() {
        let backend = Arc::new(FakeBackend::new());
        let secrets = Arc::new(EnvAndEphemeralSecretStore::new());
        let (audit, _) = AuditLogger::in_memory();

        // Tiny channel capacity (2) + tiny credit window (100 bytes) to exercise both
        // coalescing and async channel-readiness drain resumption.
        let hub = SessionHub::new(
            backend.clone(),
            test_catalog(),
            secrets,
            audit,
            SessionHubConfig {
                flow_window_bytes: 100,
                client_max_pending_bytes: 4096,
                client_channel_capacity: 2,
                replay_capacity_bytes: 4096,
            },
        );

        let summary = match hub.create_session("alice", base_req()).await {
            Ok(s) => s,
            Err(err) => panic!("create failed: {err}"),
        };
        let mut client = match hub.attach("alice", &summary.id, false).await {
            Ok(c) => c,
            Err(err) => panic!("attach failed: {err}"),
        };

        // Drain initial Ready / PeerCount frames first.
        while let Ok(Some(_)) =
            tokio::time::timeout(Duration::from_millis(20), client.rx.recv()).await
        {}

        // Exhaust the 100-byte credit window, then queue 1,000 one-byte chunks while paused.
        assert!(
            backend
                .push_pty_output(&summary.id, Bytes::from(vec![b'A'; 100]))
                .await
                .is_ok()
        );
        for _ in 0..1000 {
            assert!(
                backend
                    .push_pty_output(&summary.id, Bytes::from_static(b"B"))
                    .await
                    .is_ok()
            );
        }

        // Wait briefly for fan-out task to process all 1,000 1-byte chunks.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while received.len() < 1100 {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = match tokio::time::timeout(remaining, client.rx.recv()).await {
                Ok(Some(f)) => f,
                Ok(None) => panic!("client closed prematurely at {} bytes", received.len()),
                Err(_) => panic!("client stalled at {}/1100 bytes", received.len()),
            };
            if let Frame::Output(data) = frame {
                let len = u32::try_from(data.len()).unwrap_or(0);
                received.extend_from_slice(&data);
                if len > 0 {
                    assert!(client.ack_flow(len).await.is_ok());
                }
            }
        }
        assert_eq!(received.len(), 1100);
        assert!(received.starts_with(&[b'A'; 100]));
        assert!(received.ends_with(&[b'B'; 1000]));

        client.detach().await;
    }

    #[tokio::test]
    async fn guarantees_exit_notification_and_clean_close_even_when_channel_is_full() {
        let backend = Arc::new(FakeBackend::new());
        let secrets = Arc::new(EnvAndEphemeralSecretStore::new());
        let (audit, _) = AuditLogger::in_memory();

        // Channel capacity = 1 so Ready immediately fills the outbound channel!
        let hub = SessionHub::new(
            backend.clone(),
            test_catalog(),
            secrets,
            audit,
            SessionHubConfig {
                flow_window_bytes: 4096,
                client_max_pending_bytes: 4096,
                client_channel_capacity: 1,
                replay_capacity_bytes: 4096,
            },
        );

        let summary = match hub.create_session("alice", base_req()).await {
            Ok(s) => s,
            Err(err) => panic!("create failed: {err}"),
        };
        let mut client = match hub.attach("alice", &summary.id, false).await {
            Ok(c) => c,
            Err(err) => panic!("attach failed: {err}"),
        };

        // Without reading Ready (channel is full!), emit output and immediately trigger exit.
        assert!(
            backend
                .push_pty_output(&summary.id, Bytes::from_static(b"final-line\n"))
                .await
                .is_ok()
        );
        assert!(backend.trigger_exit(&summary.id, 42).await.is_ok());
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Now drain the client stream: must observe Output("final-line\n"), Exit(42), and then None!
        let mut saw_output = Vec::new();
        let mut saw_exit = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let saw_eof = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, client.rx.recv()).await {
                Ok(Some(Frame::Output(bytes))) => saw_output.extend_from_slice(&bytes),
                Ok(Some(Frame::Control(ControlMessage::Exit { code, .. }))) => {
                    saw_exit = code;
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    break true;
                }
                Err(_) => panic!("timed out waiting for Exit/EOF after full channel"),
            }
        };

        assert_eq!(saw_output, b"final-line\n");
        assert_eq!(saw_exit, Some(42));
        assert!(saw_eof);
    }

    #[tokio::test]
    async fn retains_session_on_backend_remove_failure_and_succeeds_on_retry() {
        let backend = Arc::new(FakeBackend::new());
        let secrets = Arc::new(EnvAndEphemeralSecretStore::new());
        let (audit, _) = AuditLogger::in_memory();

        let hub = SessionHub::new(
            backend.clone(),
            test_catalog(),
            secrets,
            audit,
            SessionHubConfig::default(),
        );

        let summary = match hub.create_session("alice", base_req()).await {
            Ok(s) => s,
            Err(err) => panic!("create failed: {err}"),
        };

        backend.fail_next_remove().await;
        assert!(matches!(
            hub.remove_session("alice", &summary.id).await,
            Err(CoreError::Backend(_))
        ));

        // Session must remain visible and retryable after transient failure.
        assert!(hub.get_session("alice", &summary.id).await.is_ok());
        assert_eq!(hub.list_sessions("alice").await.len(), 1);

        // Retry succeeds and removes the session cleanly.
        assert!(hub.remove_session("alice", &summary.id).await.is_ok());
        assert!(hub.list_sessions("alice").await.is_empty());
        assert!(matches!(
            hub.get_session("alice", &summary.id).await,
            Err(CoreError::SessionNotFound(_))
        ));
    }

    #[tokio::test]
    async fn replays_terminal_error_and_closes_stream_for_late_attaching_client() {
        let backend = Arc::new(FakeBackend::new());
        let secrets = Arc::new(EnvAndEphemeralSecretStore::new());
        let (audit, _) = AuditLogger::in_memory();

        let hub = SessionHub::new(
            backend.clone(),
            test_catalog(),
            secrets,
            audit,
            SessionHubConfig::default(),
        );

        let summary = match hub.create_session("alice", base_req()).await {
            Ok(s) => s,
            Err(err) => panic!("create failed: {err}"),
        };

        // Emit output and a terminal PTY error BEFORE any client attaches.
        assert!(
            backend
                .push_pty_output(&summary.id, Bytes::from_static(b"booting...\n"))
                .await
                .is_ok()
        );
        assert!(
            backend
                .trigger_error(&summary.id, "spawn failed: ENOENT")
                .await
                .is_ok()
        );
        tokio::time::sleep(Duration::from_millis(40)).await;

        let mut late = match hub.attach("alice", &summary.id, true).await {
            Ok(c) => c,
            Err(err) => panic!("late attach failed: {err}"),
        };

        let mut output = Vec::new();
        let mut saw_error = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let saw_eof = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, late.rx.recv()).await {
                Ok(Some(Frame::Output(bytes))) => output.extend_from_slice(&bytes),
                Ok(Some(Frame::Control(ControlMessage::Error { message, .. }))) => {
                    saw_error = Some(message);
                }
                Ok(Some(_)) => {}
                Ok(None) => break true,
                Err(_) => panic!("late-attaching client hung after terminal PTY error"),
            }
        };

        assert_eq!(output, b"booting...\n");
        assert_eq!(saw_error.as_deref(), Some("spawn failed: ENOENT"));
        assert!(saw_eof);
    }

    #[tokio::test]
    async fn serializes_concurrent_workspace_uploads_and_keeps_baseline_consistent() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use async_trait::async_trait;

        use crate::backend::{CommandResult, SpawnedPty};
        use crate::workspace::UnpackedFile;

        struct DelayedUploadBackend {
            inner: FakeBackend,
            in_flight: AtomicUsize,
            max_concurrent: AtomicUsize,
        }

        #[async_trait]
        impl SandboxBackend for DelayedUploadBackend {
            fn kind(&self) -> &'static str {
                self.inner.kind()
            }

            async fn create_sandbox(&self, spec: CreateSandboxSpec) -> Result<String, CoreError> {
                self.inner.create_sandbox(spec).await
            }

            async fn write_file(
                &self,
                sandbox_id: &str,
                guest_path: &str,
                data: Bytes,
            ) -> Result<(), CoreError> {
                self.inner.write_file(sandbox_id, guest_path, data).await
            }

            async fn read_file(
                &self,
                sandbox_id: &str,
                guest_path: &str,
            ) -> Result<Bytes, CoreError> {
                self.inner.read_file(sandbox_id, guest_path).await
            }

            async fn exec_command(
                &self,
                sandbox_id: &str,
                program: &str,
                args: &[String],
                cwd: &str,
                env: &BTreeMap<String, String>,
            ) -> Result<CommandResult, CoreError> {
                self.inner
                    .exec_command(sandbox_id, program, args, cwd, env)
                    .await
            }

            async fn spawn_pty(
                &self,
                sandbox_id: &str,
                command: &[String],
                workdir: &str,
                env: &BTreeMap<String, String>,
                cols: u16,
                rows: u16,
            ) -> Result<SpawnedPty, CoreError> {
                self.inner
                    .spawn_pty(sandbox_id, command, workdir, env, cols, rows)
                    .await
            }

            async fn upload_workspace_archive(
                &self,
                sandbox_id: &str,
                workdir: &str,
                archive_zst: Bytes,
            ) -> Result<(), CoreError> {
                let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_concurrent.fetch_max(active, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(30)).await;
                let res = self
                    .inner
                    .upload_workspace_archive(sandbox_id, workdir, archive_zst)
                    .await;
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                res
            }

            async fn download_workspace_archive(
                &self,
                sandbox_id: &str,
                workdir: &str,
                max_bytes: u64,
            ) -> Result<Bytes, CoreError> {
                self.inner
                    .download_workspace_archive(sandbox_id, workdir, max_bytes)
                    .await
            }

            async fn stop_sandbox(&self, sandbox_id: &str) -> Result<(), CoreError> {
                self.inner.stop_sandbox(sandbox_id).await
            }

            async fn remove_sandbox(&self, sandbox_id: &str) -> Result<(), CoreError> {
                self.inner.remove_sandbox(sandbox_id).await
            }
        }

        let backend = Arc::new(DelayedUploadBackend {
            inner: FakeBackend::new(),
            in_flight: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
        });
        let (audit, _sink) = AuditLogger::in_memory();
        let hub = Arc::new(SessionHub::new(
            backend.clone(),
            test_catalog(),
            Arc::new(EnvAndEphemeralSecretStore::new()),
            audit,
            SessionHubConfig::default(),
        ));

        let summary = match hub
            .create_session(
                "alice",
                CreateSessionRequest {
                    template_id: Some("shell".to_owned()),
                    name: Some("concurrent-upload".to_owned()),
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
            Err(err) => panic!("create failed: {err}"),
        };

        let limits = WorkspaceLimits::default();
        let mut files_a = BTreeMap::new();
        files_a.insert(
            "only_a.txt".to_owned(),
            UnpackedFile::from_bytes(b"from A\n".to_vec(), 0o644),
        );
        let mut files_b = BTreeMap::new();
        files_b.insert(
            "only_b.txt".to_owned(),
            UnpackedFile::from_bytes(b"from B\n".to_vec(), 0o644),
        );
        let arch_a = match pack_in_memory_archive(&files_a, &limits) {
            Ok(b) => Bytes::from(b),
            Err(err) => panic!("pack A failed: {err}"),
        };
        let arch_b = match pack_in_memory_archive(&files_b, &limits) {
            Ok(b) => Bytes::from(b),
            Err(err) => panic!("pack B failed: {err}"),
        };

        let (res_a, res_b) = tokio::join!(
            hub.upload_workspace("alice", &summary.id, arch_a, &limits),
            hub.upload_workspace("alice", &summary.id, arch_b, &limits),
        );
        assert!(res_a.is_ok());
        assert!(res_b.is_ok());
        assert_eq!(
            backend.max_concurrent.load(Ordering::SeqCst),
            1,
            "concurrent workspace uploads must never overlap inside the guest"
        );

        let diff = match hub
            .diff_session_workspace("alice", &summary.id, &limits)
            .await
        {
            Ok(d) => d,
            Err(err) => panic!("diff failed: {err}"),
        };
        assert!(
            diff.entries.is_empty(),
            "installed guest snapshot must match recorded baseline after concurrent uploads, got {:?}",
            diff.entries
        );
    }
}
