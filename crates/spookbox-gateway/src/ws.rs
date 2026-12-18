//! Binary WebSocket PTY bridge (`GET /api/v1/sessions/{id}/pty?ro=0|1`).
//!
//! Wire protocol: 1-byte framed binary (`0x00`–`0x05`) validated via `spookbox-protocol`,
//! with concurrent inbound/outbound halves so slow client TCP backpressure cannot
//! head-of-line-block `FlowAck` handling or active peers.

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use spookbox_core::ClientAttachment;
use spookbox_protocol::{ControlMessage, Frame};
use tokio::sync::mpsc;

use crate::GatewayState;
use crate::auth::authenticate_ws;
use crate::config::MAX_WS_MESSAGE_BYTES;
use crate::error::GatewayError;

/// Query parameters for `GET /api/v1/sessions/{id}/pty`.
#[derive(Debug, Default, Deserialize)]
pub struct PtyWsQuery {
    /// Set `ro=1` or `ro=true` to attach as a read-only observer.
    #[serde(default)]
    pub ro: Option<String>,
}

impl PtyWsQuery {
    fn is_read_only(&self) -> bool {
        self.ro
            .as_deref()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    }
}

/// Upgrades an authenticated, Origin-checked, IDOR-authorized client to the binary PTY WS stream.
pub async fn pty_ws_handler(
    State(state): State<GatewayState>,
    Path(session_id): Path<String>,
    Query(query): Query<PtyWsQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, GatewayError> {
    let auth_ctx = authenticate_ws(&state, &headers).await?;
    let read_only = query.is_read_only();

    // Enforce per-session IDOR ownership BEFORE upgrading the HTTP connection.
    let attachment = state
        .hub
        .attach(&auth_ctx.principal.id, &session_id, read_only)
        .await?;

    Ok(ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| serve_pty_socket(socket, attachment)))
}

async fn serve_pty_socket(socket: WebSocket, attachment: ClientAttachment) {
    let (mut outbound_rx, ctrl) = attachment.into_split();
    let (mut ws_tx, mut ws_rx) = socket.split();

    // Small side-channel for inline control errors (e.g. read-only rejection) or pong replies
    // without blocking the hub's main outbound frame queue.
    let (inline_tx, mut inline_rx) = mpsc::channel::<Message>(16);

    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                inline = inline_rx.recv() => {
                    match inline {
                        Some(msg) => {
                            let is_close = matches!(msg, Message::Close(_));
                            if ws_tx.send(msg).await.is_err() || is_close {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                maybe_frame = outbound_rx.recv() => {
                    match maybe_frame {
                        Some(frame) => {
                            let Ok(encoded) = frame.encode() else {
                                break;
                            };
                            if ws_tx.send(Message::Binary(Bytes::from(encoded))).await.is_err() {
                                break;
                            }
                        }
                        None => {
                            let _ = ws_tx.send(Message::Close(None)).await;
                            let _ = ws_tx.flush().await;
                            break;
                        }
                    }
                }
            }
        }
    });

    let mut writer_handle = writer_task;
    let mut writer_finished = false;
    loop {
        tokio::select! {
            _ = &mut writer_handle => {
                writer_finished = true;
                break;
            }
            maybe_msg = ws_rx.next() => {
                let Some(msg_res) = maybe_msg else {
                    break;
                };
                let Ok(msg) = msg_res else {
                    break;
                };
                match msg {
                    Message::Binary(raw) => {
                        match Frame::decode(&raw) {
                            Ok(Frame::Input(bytes)) => {
                                if let Err(err) = ctrl.send_input(&bytes).await {
                                    send_inline_error(&inline_tx, "input_rejected", &err.to_string());
                                }
                            }
                            Ok(Frame::Resize { cols, rows }) => {
                                if let Err(err) = ctrl.resize(cols, rows).await {
                                    send_inline_error(&inline_tx, "resize_rejected", &err.to_string());
                                }
                            }
                            Ok(Frame::FlowAck { bytes }) => {
                                if let Err(err) = ctrl.ack_flow(bytes).await {
                                    send_inline_error(&inline_tx, "flow_ack_rejected", &err.to_string());
                                    break;
                                }
                            }
                            Ok(Frame::Signal(sig)) => {
                                if let Err(err) = ctrl.send_signal(sig).await {
                                    send_inline_error(&inline_tx, "signal_rejected", &err.to_string());
                                }
                            }
                            Ok(Frame::Output(_) | Frame::Control(_)) => {
                                send_inline_error(
                                    &inline_tx,
                                    "protocol_error",
                                    "server-to-client frame tag rejected on client uplink",
                                );
                                break;
                            }
                            Err(err) => {
                                send_inline_error(&inline_tx, "protocol_error", &err.to_string());
                                break;
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = inline_tx.try_send(Message::Pong(payload));
                    }
                    Message::Pong(_) => {}
                    Message::Text(_) => {
                        send_inline_error(
                            &inline_tx,
                            "protocol_error",
                            "text WebSocket frames are not supported; use binary 0x00-0x05 frames",
                        );
                        break;
                    }
                    Message::Close(_) => {
                        break;
                    }
                }
            }
        }
    }

    drop(inline_tx);
    if writer_finished {
        // Complete RFC 6455 closing handshake (bounded) so unread client frames in the
        // kernel buffer (for example an initial Resize sent on Ready) do not cause a
        // TCP RST before the peer reads the terminal ControlMessage::Exit and Close frames.
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), async {
            while let Some(Ok(msg)) = ws_rx.next().await {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
            }
        })
        .await;
    } else {
        writer_handle.abort();
    }
    ctrl.detach().await;
}

fn send_inline_error(tx: &mpsc::Sender<Message>, code: &str, message: &str) {
    let frame = Frame::Control(ControlMessage::Error {
        code: code.to_owned(),
        message: message.to_owned(),
    });
    if let Ok(encoded) = frame.encode() {
        let _ = tx.try_send(Message::Binary(Bytes::from(encoded)));
    }
}
