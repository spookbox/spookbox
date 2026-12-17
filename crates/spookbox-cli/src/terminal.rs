//! Interactive raw-mode terminal client over Spookbox's binary `0x00`–`0x05` WebSocket protocol.
//!
//! Uses `crossterm` RAII raw-mode management, `SIGWINCH` resize forwarding,
//! server-advertised `FlowAck` credit replenishment, streaming OSC 52 read blocking,
//! 64 KiB `Input` chunking, and a configurable detach escape key (default `Ctrl-]`).

use std::io::{IsTerminal, Read};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use crossterm::terminal;
use futures_util::{SinkExt, StreamExt};
use spookbox_protocol::{
    ControlMessage, DEFAULT_ACK_THRESHOLD_BYTES, DEFAULT_FLOW_WINDOW_BYTES, Frame,
    MAX_FLOW_WINDOW_BYTES, Osc52Filter, ReceiverFlowControl,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::client::PtyWebSocket;
use crate::error::CliError;

/// Maximum bytes encoded into a single `Input` (`0x01`) WebSocket frame (64 KiB),
/// well below `spookbox-gateway`'s 256 KiB WS message/frame cap.
pub const MAX_INPUT_CHUNK_BYTES: usize = 64 * 1024;

/// Outcome returned when an attached PTY session concludes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachOutcome {
    /// Local user pressed the detach key sequence (remote microVM keeps running).
    Detached,
    /// Guest PTY process exited cleanly with an optional status code or signal.
    Exited {
        /// POSIX exit code if the process exited normally.
        code: Option<i32>,
        /// Signal number if the process was terminated by a signal.
        signal: Option<u8>,
    },
    /// Remote gateway reported a fatal PTY error or closed the stream unexpectedly.
    Disconnected {
        /// Human-readable reason for disconnection.
        reason: String,
    },
}

/// Parses a detach key specification (for example `ctrl-]`, `ctrl-a`..`ctrl-z`, or `none`).
pub fn parse_detach_key(spec: &str) -> Result<Option<u8>, CliError> {
    let normalized = spec.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized == "none" {
        return Ok(None);
    }
    match normalized.as_str() {
        "ctrl-]" | "^]" => Ok(Some(0x1d)),
        "ctrl-\\" | "^\\" => Ok(Some(0x1c)),
        "ctrl-^" | "^^" => Ok(Some(0x1e)),
        "ctrl-_" | "^_" => Ok(Some(0x1f)),
        _ => {
            if let Some(rest) = normalized
                .strip_prefix("ctrl-")
                .or_else(|| normalized.strip_prefix('^'))
            {
                let mut chars = rest.chars();
                if let (Some(ch), None) = (chars.next(), chars.next())
                    && ch.is_ascii_lowercase()
                {
                    let code = (ch as u8).saturating_sub(b'a').saturating_add(1);
                    return Ok(Some(code));
                }
            }
            Err(CliError::Usage(format!(
                "invalid --detach-keys '{spec}': expected 'ctrl-]', 'ctrl-a'..'ctrl-z', or 'none'"
            )))
        }
    }
}

/// RAII guard restoring terminal cooked mode automatically on drop.
struct RawModeGuard {
    active: bool,
}

impl RawModeGuard {
    fn enter_if_tty() -> Result<Self, CliError> {
        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            terminal::enable_raw_mode()?;
            Ok(Self { active: true })
        } else {
            Ok(Self { active: false })
        }
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = terminal::disable_raw_mode();
        }
    }
}

/// Cancellable stdin reader backed by a dedicated OS thread (outside Tokio's blocking pool)
/// so guest exit or disconnect never hangs `#[tokio::main]` runtime shutdown while stdin is idle.
///
/// On Unix, uses safe `rustix::event::poll` with 50 ms slices without setting `O_NONBLOCK`
/// on shared terminal FDs, allowing clean thread join on drop.
struct CancellableStdin {
    rx: mpsc::Receiver<std::io::Result<Vec<u8>>>,
    pending: Vec<u8>,
    offset: usize,
    stop: Arc<AtomicBool>,
    #[cfg(unix)]
    join_handle: Option<std::thread::JoinHandle<()>>,
}

impl CancellableStdin {
    fn spawn() -> Result<Self, CliError> {
        let (tx, rx) = mpsc::channel::<std::io::Result<Vec<u8>>>(16);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();

        let join_handle = std::thread::Builder::new()
            .name("spookbox-stdin".to_owned())
            .spawn(move || {
                Self::reader_loop(tx, stop_thread);
            })?;

        #[cfg(not(unix))]
        let _ = join_handle;

        Ok(Self {
            rx,
            pending: Vec::new(),
            offset: 0,
            stop,
            #[cfg(unix)]
            join_handle: Some(join_handle),
        })
    }

    #[cfg(unix)]
    fn reader_loop(tx: mpsc::Sender<std::io::Result<Vec<u8>>>, stop: Arc<AtomicBool>) {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 4096];
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: 50_000_000,
        };

        while !stop.load(Ordering::Acquire) {
            let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) => continue,
                Ok(_) => {
                    let Some(fd) = fds.first() else {
                        break;
                    };
                    let revents = fd.revents();
                    if revents.contains(PollFlags::NVAL) {
                        break;
                    }
                    if revents.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR) {
                        match stdin.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if let Some(chunk) = buf.get(..n)
                                    && tx.blocking_send(Ok(chunk.to_vec())).is_err()
                                {
                                    break;
                                }
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(err) => {
                                let _ = tx.blocking_send(Err(err));
                                break;
                            }
                        }
                    }
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => {
                    let _ = tx.blocking_send(Err(std::io::Error::from(err)));
                    break;
                }
            }
        }
    }

    #[cfg(not(unix))]
    fn reader_loop(tx: mpsc::Sender<std::io::Result<Vec<u8>>>, stop: Arc<AtomicBool>) {
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 4096];
        while !stop.load(Ordering::Acquire) {
            match stdin.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(chunk) = buf.get(..n)
                        && tx.blocking_send(Ok(chunk.to_vec())).is_err()
                    {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = tx.blocking_send(Err(err));
                    break;
                }
            }
        }
    }
}

impl AsyncRead for CancellableStdin {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < self.pending.len() {
            let remaining = self.pending.get(self.offset..).unwrap_or(&[]);
            let count = remaining.len().min(buf.remaining());
            if let Some(slice) = remaining.get(..count) {
                buf.put_slice(slice);
            }
            self.offset = self.offset.saturating_add(count);
            if self.offset >= self.pending.len() {
                self.pending.clear();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }

        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(err)),
            Poll::Ready(Some(Ok(chunk))) => {
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let count = chunk.len().min(buf.remaining());
                if let Some(slice) = chunk.get(..count) {
                    buf.put_slice(slice);
                }
                if count < chunk.len() {
                    self.pending = chunk;
                    self.offset = count;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Drop for CancellableStdin {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.rx.close();
        #[cfg(unix)]
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Attaches the current process's stdin/stdout TTY (with RAII raw mode and `SIGWINCH`
/// forwarding) to `ws`.
pub async fn attach_tty(
    ws: PtyWebSocket,
    read_only: bool,
    detach_key: Option<u8>,
) -> Result<AttachOutcome, CliError> {
    let _raw_guard = RawModeGuard::enter_if_tty()?;
    let initial_dims = terminal::size().unwrap_or((80, 24));
    let (resize_tx, resize_rx) = mpsc::channel::<(u16, u16)>(16);

    #[cfg(unix)]
    let resize_task = {
        let tx = resize_tx.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut sigwinch) = signal(SignalKind::window_change()) {
                while sigwinch.recv().await.is_some() {
                    if let Ok((cols, rows)) = terminal::size()
                        && tx.send((cols.max(1), rows.max(1))).await.is_err()
                    {
                        break;
                    }
                }
            }
        })
    };

    let stdin = CancellableStdin::spawn()?;
    let outcome = attach_stream(
        ws,
        stdin,
        tokio::io::stdout(),
        initial_dims,
        Some(resize_rx),
        read_only,
        detach_key,
    )
    .await;

    drop(resize_tx);
    #[cfg(unix)]
    resize_task.abort();

    outcome
}

/// Runs the binary `0x00`–`0x05` PTY client loop over arbitrary async `stdin` / `stdout`
/// streams (used by both [`attach_tty`] and offline end-to-end tests).
pub async fn attach_stream<R, W>(
    ws: PtyWebSocket,
    mut stdin: R,
    mut stdout: W,
    initial_dims: (u16, u16),
    mut resize_rx: Option<mpsc::Receiver<(u16, u16)>>,
    read_only: bool,
    detach_key: Option<u8>,
) -> Result<AttachOutcome, CliError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut ws_tx, mut ws_rx) = ws.split();
    let mut flow = ReceiverFlowControl::with_defaults();
    let mut osc_filter = Osc52Filter::new();
    let mut stdin_buf = vec![0u8; 4096];
    let mut stdin_eof = false;
    let mut current_dims = (initial_dims.0.max(1), initial_dims.1.max(1));

    let outcome = loop {
        tokio::select! {
            maybe_msg = ws_rx.next() => {
                let Some(msg_res) = maybe_msg else {
                    break AttachOutcome::Disconnected {
                        reason: "WebSocket stream closed".to_owned(),
                    };
                };
                let msg = msg_res.map_err(|err| CliError::Transport(format!("WS receive error: {err}")))?;
                match msg {
                    WsMessage::Binary(raw) => {
                        let frame = Frame::decode(&raw)?;
                        match frame {
                            Frame::Output(payload) => {
                                if payload.is_empty() {
                                    continue;
                                }
                                let filtered = osc_filter.filter_chunk(&payload);
                                if !filtered.is_empty() {
                                    stdout.write_all(&filtered).await?;
                                    stdout.flush().await?;
                                }
                                let received = u32::try_from(payload.len()).unwrap_or(u32::MAX);
                                if let Some(ack_bytes) = flow.on_received(received) {
                                    let encoded = (Frame::FlowAck { bytes: ack_bytes }).encode()?;
                                    let _ = ws_tx.send(WsMessage::Binary(Bytes::from(encoded))).await;
                                }
                            }
                            Frame::Control(ctrl) => {
                                match ctrl {
                                    ControlMessage::Ready { flow_window_bytes, .. } => {
                                        if let Some(pending_ack) = reconfigure_flow_window(&mut flow, flow_window_bytes) {
                                            let encoded = (Frame::FlowAck { bytes: pending_ack }).encode()?;
                                            let _ = ws_tx.send(WsMessage::Binary(Bytes::from(encoded))).await;
                                        }
                                        if !read_only {
                                            let resize = (Frame::Resize {
                                                cols: current_dims.0,
                                                rows: current_dims.1,
                                            })
                                            .encode()?;
                                            let _ = ws_tx.send(WsMessage::Binary(Bytes::from(resize))).await;
                                        }
                                    }
                                    ControlMessage::Exit { code, signal } => {
                                        let tail = osc_filter.flush();
                                        if !tail.is_empty() {
                                            stdout.write_all(&tail).await?;
                                            stdout.flush().await?;
                                        }
                                        break AttachOutcome::Exited { code, signal };
                                    }
                                    ControlMessage::Error { code, message } => {
                                        if code == "pty_error" {
                                            break AttachOutcome::Disconnected {
                                                reason: format!("{code}: {message}"),
                                            };
                                        }
                                        eprintln!("\r\n[spookbox] {code}: {message}");
                                    }
                                    ControlMessage::ResyncRequired { reason } => {
                                        break AttachOutcome::Disconnected {
                                            reason: format!("resync required: {reason}"),
                                        };
                                    }
                                    ControlMessage::SecretViolation { host, action } => {
                                        eprintln!(
                                            "\r\n[spookbox] blocked unauthorized secret egress to {host} ({action})"
                                        );
                                    }
                                    ControlMessage::PeerCount { .. } => {}
                                }
                            }
                            _ => {}
                        }
                    }
                    WsMessage::Ping(payload) => {
                        let _ = ws_tx.send(WsMessage::Pong(payload)).await;
                    }
                    WsMessage::Close(_) => {
                        let tail = osc_filter.flush();
                        if !tail.is_empty() {
                            stdout.write_all(&tail).await?;
                            stdout.flush().await?;
                        }
                        break AttachOutcome::Disconnected {
                            reason: "gateway closed connection".to_owned(),
                        };
                    }
                    WsMessage::Pong(_) | WsMessage::Text(_) | WsMessage::Frame(_) => {}
                }
            }
            read_res = stdin.read(&mut stdin_buf), if !stdin_eof => {
                let n = read_res?;
                if n == 0 {
                    stdin_eof = true;
                    continue;
                }
                let slice = stdin_buf.get(..n).unwrap_or(&[]);
                if let Some(escape) = detach_key
                    && let Some(pos) = slice.iter().position(|b| *b == escape)
                {
                    if !read_only
                        && let Some(prefix) = slice.get(..pos)
                        && !prefix.is_empty()
                    {
                        send_chunked_input(&mut ws_tx, prefix).await?;
                    }
                    let _ = ws_tx.send(WsMessage::Close(None)).await;
                    let _ = ws_tx.flush().await;
                    break AttachOutcome::Detached;
                }
                if !read_only && !slice.is_empty() {
                    send_chunked_input(&mut ws_tx, slice).await?;
                }
            }
            maybe_dims = recv_optional_resize(&mut resize_rx), if resize_rx.is_some() => {
                match maybe_dims {
                    Some((cols, rows)) => {
                        let safe_cols = cols.max(1);
                        let safe_rows = rows.max(1);
                        if (safe_cols, safe_rows) != current_dims {
                            current_dims = (safe_cols, safe_rows);
                            if !read_only {
                                let resize = (Frame::Resize {
                                    cols: safe_cols,
                                    rows: safe_rows,
                                })
                                .encode()?;
                                let _ = ws_tx.send(WsMessage::Binary(Bytes::from(resize))).await;
                            }
                        }
                    }
                    None => {
                        resize_rx = None;
                    }
                }
            }
        }
    };

    Ok(outcome)
}

async fn recv_optional_resize(rx: &mut Option<mpsc::Receiver<(u16, u16)>>) -> Option<(u16, u16)> {
    match rx.as_mut() {
        Some(receiver) => receiver.recv().await,
        None => None,
    }
}

async fn send_chunked_input<S>(ws_tx: &mut S, bytes: &[u8]) -> Result<(), CliError>
where
    S: futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    for chunk in bytes.chunks(MAX_INPUT_CHUNK_BYTES) {
        let encoded = Frame::Input(chunk.to_vec()).encode()?;
        ws_tx
            .send(WsMessage::Binary(Bytes::from(encoded)))
            .await
            .map_err(|err| CliError::Transport(format!("WS send input failed: {err}")))?;
    }
    Ok(())
}

fn reconfigure_flow_window(flow: &mut ReceiverFlowControl, advertised_window: u32) -> Option<u32> {
    if advertised_window == 0 {
        return None;
    }
    let clamped_window = advertised_window.min(MAX_FLOW_WINDOW_BYTES);
    let quarter = (clamped_window / 4).max(1);
    let threshold = clamped_window
        .min(DEFAULT_ACK_THRESHOLD_BYTES)
        .min(quarter)
        .max(1);
    let pending = flow.flush_ack().unwrap_or(0);
    let next_window = if clamped_window > 0 {
        clamped_window
    } else {
        DEFAULT_FLOW_WINDOW_BYTES
    };
    if let Ok(next_flow) = ReceiverFlowControl::new(next_window, threshold) {
        *flow = next_flow;
    }
    if pending > 0 {
        flow.on_received(pending)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_detach_keys_cleanly() {
        assert_eq!(parse_detach_key("ctrl-]").ok(), Some(Some(0x1d)));
        assert_eq!(parse_detach_key("^]").ok(), Some(Some(0x1d)));
        assert_eq!(parse_detach_key("ctrl-a").ok(), Some(Some(0x01)));
        assert_eq!(parse_detach_key("ctrl-z").ok(), Some(Some(0x1a)));
        assert_eq!(parse_detach_key("none").ok(), Some(None));
        assert!(parse_detach_key("invalid-key").is_err());
    }

    #[test]
    fn reconfigures_small_server_flow_window_without_stalling() {
        let mut flow = ReceiverFlowControl::with_defaults();
        assert_eq!(reconfigure_flow_window(&mut flow, 16 * 1024), None);
        // 4 KiB threshold should trigger immediately on an 8 KiB chunk (< 16 KiB window).
        assert_eq!(flow.on_received(8 * 1024), Some(8 * 1024));
    }
}
