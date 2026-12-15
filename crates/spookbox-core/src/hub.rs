//! Multi-client PTY session hub with per-client `FlowAck` backpressure,
//! slow-client eviction, last-active-writer resize, `--readonly` observers,
//! reconnect replay + `SIGWINCH` redraw nudge, and IDOR ownership enforcement.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use jiff::Timestamp;
use spookbox_protocol::{
    ControlMessage, CreateSessionRequest, DEFAULT_FLOW_WINDOW_BYTES, Frame, MAX_DATA_PAYLOAD_BYTES,
    NetMode, Osc52Filter, PROTOCOL_VERSION, PtySignal, SenderFlowControl, SessionStatus,
    SessionSummary, WorkspaceSource,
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
use crate::workspace::WorkspaceManifest;

/// Default maximum buffered outbound bytes per attached client before eviction (1 MiB).
pub const DEFAULT_CLIENT_MAX_PENDING_BYTES: usize = 1024 * 1024;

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

struct AttachedClient {
    read_only: bool,
    flow: SenderFlowControl,
    pending_chunks: VecDeque<Bytes>,
    pending_bytes: usize,
    tx: mpsc::Sender<Frame>,
}

impl AttachedClient {
    fn new(read_only: bool, flow_window_bytes: u32, tx: mpsc::Sender<Frame>) -> Self {
        let flow = SenderFlowControl::new(flow_window_bytes)
            .unwrap_or_else(|_| SenderFlowControl::with_default_window());
        Self {
            read_only,
            flow,
            pending_chunks: VecDeque::new(),
            pending_bytes: 0,
            tx,
        }
    }

    /// Enqueues `chunk` for delivery, respecting credit limits and `max_pending_bytes`.
    ///
    /// Returns `Ok(())` if delivered or buffered cleanly, or `Err(reason)` when the
    /// client must be evicted (disconnected or slow consumer exceeding buffer cap).
    fn enqueue_output(&mut self, chunk: Bytes, max_pending_bytes: usize) -> Result<(), String> {
        if chunk.is_empty() {
            return Ok(());
        }
        if self.tx.is_closed() {
            return Err("client receiver disconnected".to_owned());
        }

        self.pending_chunks.push_back(chunk);
        self.pending_bytes = self
            .pending_bytes
            .saturating_add(self.pending_chunks.back().map_or(0, Bytes::len));

        self.drain_available(true)?;

        if self.pending_bytes > max_pending_bytes {
            return Err(format!(
                "slow client exceeded pending buffer limit ({} > {max_pending_bytes} bytes)",
                self.pending_bytes
            ));
        }
        Ok(())
    }

    /// Applies a `FlowAck` credit grant and drains buffered output chunks.
    fn apply_ack(&mut self, acked_bytes: u32) -> Result<(), CoreError> {
        let _ = self.flow.apply_ack(acked_bytes)?;
        let _ = self.drain_available(false);
        Ok(())
    }

    /// Sends as many buffered bytes as available `FlowAck` credits and channel capacity allow.
    ///
    /// Reserves a channel slot via `try_reserve()` BEFORE deducting credits so a full
    /// channel never leaks credit accounting.
    fn drain_available(&mut self, evict_on_full: bool) -> Result<(), String> {
        while let Some(front) = self.pending_chunks.pop_front() {
            let chunk_len = front.len();
            let max_grant = chunk_len.min(MAX_DATA_PAYLOAD_BYTES);
            if self.flow.available_credits() == 0 {
                // Record pause transition if not yet paused, without consuming credits.
                let _ = self.flow.take_credits(max_grant);
                self.pending_chunks.push_front(front);
                break;
            }

            let permit = match self.tx.try_reserve() {
                Ok(permit) => permit,
                Err(mpsc::error::TrySendError::Full(())) => {
                    self.pending_chunks.push_front(front);
                    if evict_on_full {
                        return Err("slow client outbound channel full".to_owned());
                    }
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return Err("client receiver disconnected".to_owned());
                }
            };

            let granted = self.flow.take_credits(max_grant);
            if granted == 0 {
                drop(permit);
                self.pending_chunks.push_front(front);
                break;
            }

            let to_send = front.slice(..granted);
            let remainder = front.slice(granted..);
            permit.send(Frame::Output(to_send.to_vec()));
            self.pending_bytes = self.pending_bytes.saturating_sub(granted);
            if !remainder.is_empty() {
                self.pending_chunks.push_front(remainder);
            }
        }
        Ok(())
    }

    fn try_send_control(&self, msg: ControlMessage) {
        let _ = self.tx.try_send(Frame::Control(msg));
    }
}

struct SessionState {
    id: String,
    name: String,
    owner_id: String,
    sandbox_id: String,
    template_id: Option<String>,
    image: String,
    net_mode: NetMode,
    status: SessionStatus,
    created_at: String,
    exit_code: Option<i32>,
    last_dims: (u16, u16),
    pty_control: Option<Arc<dyn PtyControl>>,
    replay: Box<dyn TerminalReplay>,
    osc52_filter: Osc52Filter,
    clients: BTreeMap<Uuid, AttachedClient>,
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
    /// and draining any buffered output chunks.
    pub async fn ack_flow(&self, acked_bytes: u32) -> Result<(), CoreError> {
        let mut guard = self.session.lock().await;
        let client = guard
            .clients
            .get_mut(&self.client_id)
            .ok_or_else(|| CoreError::Forbidden("client attachment is closed".to_owned()))?;
        client.apply_ack(acked_bytes)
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

        let resolved_secrets =
            resolve_secret_mappings(self.secrets.as_ref(), owner_id, &launch.secrets).await?;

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

        let state = Arc::new(Mutex::new(SessionState {
            id: session_id.clone(),
            name,
            owner_id: owner_id.to_owned(),
            sandbox_id,
            template_id: launch.template_id,
            image: launch.image,
            net_mode: launch.egress.mode,
            status: SessionStatus::Running,
            created_at: Timestamp::now().to_string(),
            exit_code: None,
            last_dims: (launch.cols, launch.rows),
            pty_control: Some(spawned.control),
            replay: Box::new(RingBufferReplay::new(self.config.replay_capacity_bytes)),
            osc52_filter: Osc52Filter::new(),
            clients: BTreeMap::new(),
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

        spawn_pty_fanout_task(
            state,
            spawned.events,
            self.config.client_max_pending_bytes,
            self.audit.clone(),
        );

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

    /// Records the sealed workspace baseline manifest and contents for `session_id`.
    pub async fn set_workspace_baseline(
        &self,
        owner_id: &str,
        session_id: &str,
        manifest: WorkspaceManifest,
        contents: BTreeMap<String, Vec<u8>>,
    ) -> Result<(), CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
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
        Ok(())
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

        let (pty_to_nudge, replay_bytes, exit_code) = {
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
            if !snap.bytes.is_empty() {
                for slice in snap.bytes.chunks(MAX_DATA_PAYLOAD_BYTES) {
                    let _ = client.enqueue_output(
                        Bytes::copy_from_slice(slice),
                        self.config.client_max_pending_bytes,
                    );
                }
            }

            let nudge = if snap.request_sigwinch && guard.status == SessionStatus::Running {
                guard.pty_control.clone()
            } else {
                None
            };
            let exit_code = guard.exit_code;

            guard.clients.insert(client_id, client);
            guard.broadcast_peer_counts();
            (nudge, snap.bytes.len(), exit_code)
        };

        if let Some(code) = exit_code {
            let guard = handle.lock().await;
            if let Some(c) = guard.clients.get(&client_id) {
                c.try_send_control(ControlMessage::Exit {
                    code: Some(code),
                    signal: None,
                });
            }
        }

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
            let mut guard = handle.lock().await;
            guard.status = SessionStatus::Stopped;
            guard.pty_control = None;
            guard.sandbox_id.clone()
        };
        self.backend.stop_sandbox(&sandbox_id).await?;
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
    pub async fn remove_session(&self, owner_id: &str, session_id: &str) -> Result<(), CoreError> {
        let handle = self.get_authorized_handle(owner_id, session_id).await?;
        let sandbox_id = {
            let mut guard = handle.lock().await;
            guard.status = SessionStatus::Stopped;
            guard.pty_control = None;
            guard.clients.clear();
            guard.sandbox_id.clone()
        };
        {
            let mut guard = self.sessions.write().await;
            guard.remove(session_id);
        }
        self.backend.remove_sandbox(&sandbox_id).await?;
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
                            let chunk = Bytes::from(filtered);
                            fanout_chunk(&mut guard, &chunk, max_pending_bytes)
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
                        let chunk = Bytes::from(tail);
                        let _ = fanout_chunk(&mut guard, &chunk, max_pending_bytes);
                    }
                    guard.status = SessionStatus::Stopped;
                    guard.exit_code = code;
                    guard.pty_control = None;
                    for client in guard.clients.values() {
                        client.try_send_control(ControlMessage::Exit { code, signal });
                    }
                    break;
                }
                SandboxPtyEvent::Error(msg) => {
                    let mut guard = session.lock().await;
                    guard.status = SessionStatus::Failed;
                    for client in guard.clients.values() {
                        client.try_send_control(ControlMessage::Error {
                            code: "pty_error".to_owned(),
                            message: msg.clone(),
                        });
                    }
                    break;
                }
            }
        }
    });
}

fn fanout_chunk(guard: &mut SessionState, chunk: &Bytes, max_pending_bytes: usize) -> Vec<String> {
    let mut to_evict = Vec::new();
    for (&cid, client) in &mut guard.clients {
        if let Err(reason) = client.enqueue_output(chunk.clone(), max_pending_bytes) {
            client.try_send_control(ControlMessage::ResyncRequired {
                reason: reason.clone(),
            });
            to_evict.push((cid, reason));
        }
    }
    let mut reasons = Vec::with_capacity(to_evict.len());
    if !to_evict.is_empty() {
        for (cid, reason) in to_evict {
            guard.clients.remove(&cid);
            reasons.push(reason);
        }
        guard.broadcast_peer_counts();
    }
    reasons
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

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
}
