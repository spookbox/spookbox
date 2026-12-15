//! 1-byte framed binary WebSocket protocol (`0x00`–`0x05`).
//!
//! Frame layout (big-endian network byte order for numeric payloads):
//! - `0x00` (`Output`): `[0x00, raw PTY output bytes...]`
//! - `0x01` (`Input`): `[0x01, raw PTY stdin bytes...]`
//! - `0x02` (`Resize`): `[0x02, cols_hi, cols_lo, rows_hi, rows_lo]` (5 bytes total)
//! - `0x03` (`FlowAck`): `[0x03, bytes_b3, bytes_b2, bytes_b1, bytes_b0]` (5 bytes total)
//! - `0x04` (`Signal`): `[0x04, signal_u8]` (2 bytes total)
//! - `0x05` (`Control`): `[0x05, UTF-8 JSON ControlMessage bytes...]`

use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;

/// Maximum raw payload size allowed for `Output` and `Input` frames (1 MiB).
pub const MAX_DATA_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Maximum JSON payload size allowed for `Control` (`0x05`) frames (64 KiB).
pub const MAX_CONTROL_PAYLOAD_BYTES: usize = 64 * 1024;

/// Binary WebSocket frame tags (`0x00`–`0x05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameTag {
    /// PTY stdout/stderr output stream (`server -> client`).
    Output = 0x00,
    /// PTY stdin input bytes (`client -> server`).
    Input = 0x01,
    /// Terminal viewport resize (`client -> server`).
    Resize = 0x02,
    /// Credit-based backpressure acknowledgement (`client -> server`).
    FlowAck = 0x03,
    /// POSIX signal delivery to guest foreground process (`client -> server`).
    Signal = 0x04,
    /// Structured JSON control / lifecycle message (bidirectional).
    Control = 0x05,
}

impl FrameTag {
    /// Parses a 1-byte wire tag into a [`FrameTag`].
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Output),
            0x01 => Some(Self::Input),
            0x02 => Some(Self::Resize),
            0x03 => Some(Self::FlowAck),
            0x04 => Some(Self::Signal),
            0x05 => Some(Self::Control),
            _ => None,
        }
    }
}

/// Supported POSIX signals allowed over `0x04` (`Signal`) frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[repr(u8)]
pub enum PtySignal {
    /// Hangup (`1`).
    Sighup = 1,
    /// Interrupt / Ctrl-C (`2`).
    Sigint = 2,
    /// Quit (`3`).
    Sigquit = 3,
    /// Force kill (`9`).
    Sigkill = 9,
    /// Graceful termination (`15`).
    Sigterm = 15,
    /// Continue stopped process (`18`).
    Sigcont = 18,
    /// Stop process (`19`).
    Sigstop = 19,
    /// Terminal stop / Ctrl-Z (`20`).
    Sigtstp = 20,
    /// Terminal window size change (`28`).
    Sigwinch = 28,
}

impl PtySignal {
    /// Parses a POSIX signal byte into a supported [`PtySignal`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Sighup),
            2 => Some(Self::Sigint),
            3 => Some(Self::Sigquit),
            9 => Some(Self::Sigkill),
            15 => Some(Self::Sigterm),
            18 => Some(Self::Sigcont),
            19 => Some(Self::Sigstop),
            20 => Some(Self::Sigtstp),
            28 => Some(Self::Sigwinch),
            _ => None,
        }
    }

    /// Returns the POSIX signal number as a `u8`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the POSIX signal number as an `i32` for runtime calls.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Structured JSON payload carried inside `0x05` (`Control`) frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    /// Sent by the server immediately after attach to confirm session metadata.
    Ready {
        /// Identifier of the attached session.
        session_id: String,
        /// Whether this attachment is a read-only observer.
        read_only: bool,
        /// Negotiated wire protocol version.
        protocol_version: u8,
        /// Initial per-client credit window in bytes.
        flow_window_bytes: u32,
    },
    /// Sent by the server when the guest PTY process exits.
    Exit {
        /// Process exit code, when exited normally.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<i32>,
        /// Terminating POSIX signal, when killed by signal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<u8>,
    },
    /// Sent by the server when a non-fatal protocol or runtime error occurs.
    Error {
        /// Stable machine-readable error code.
        code: String,
        /// Human-readable error summary (never contains raw secrets or PTY bytes).
        message: String,
    },
    /// Sent by the server when a slow client is evicted and must reconnect/resync.
    ResyncRequired {
        /// Reason the stream was truncated or evicted.
        reason: String,
    },
    /// Sent by the server to report a `block-and-log` secret violation without leaking values.
    SecretViolation {
        /// Blocked destination hostname.
        host: String,
        /// Action enforced by the runtime (for example `"block_and_log"`).
        action: String,
    },
    /// Broadcast when the attached client counts change for a session.
    PeerCount {
        /// Number of attached read-write clients.
        active_writers: u32,
        /// Number of attached read-only observers.
        observers: u32,
    },
}

/// Decoded Spookbox binary WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// `0x00`: PTY output chunk.
    Output(Vec<u8>),
    /// `0x01`: PTY input chunk.
    Input(Vec<u8>),
    /// `0x02`: Terminal dimensions (`cols`, `rows`), both >= 1.
    Resize {
        /// Terminal width in character columns.
        cols: u16,
        /// Terminal height in character rows.
        rows: u16,
    },
    /// `0x03`: Client credit acknowledgement in bytes (>= 1).
    FlowAck {
        /// Number of received `Output` bytes processed by the client.
        bytes: u32,
    },
    /// `0x04`: POSIX signal to forward to the guest process.
    Signal(PtySignal),
    /// `0x05`: Structured JSON control/exit message.
    Control(ControlMessage),
}

impl Frame {
    /// Returns the 1-byte [`FrameTag`] corresponding to this frame variant.
    #[must_use]
    pub const fn tag(&self) -> FrameTag {
        match self {
            Self::Output(_) => FrameTag::Output,
            Self::Input(_) => FrameTag::Input,
            Self::Resize { .. } => FrameTag::Resize,
            Self::FlowAck { .. } => FrameTag::FlowAck,
            Self::Signal(_) => FrameTag::Signal,
            Self::Control(_) => FrameTag::Control,
        }
    }

    /// Encodes this frame into its 1-byte-tagged wire representation.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Output(data) => encode_data(FrameTag::Output, data),
            Self::Input(data) => encode_data(FrameTag::Input, data),
            Self::Resize { cols, rows } => {
                if *cols == 0 || *rows == 0 {
                    return Err(ProtocolError::InvalidDimensions {
                        cols: *cols,
                        rows: *rows,
                    });
                }
                let mut out = Vec::with_capacity(5);
                out.push(FrameTag::Resize as u8);
                out.extend_from_slice(&cols.to_be_bytes());
                out.extend_from_slice(&rows.to_be_bytes());
                Ok(out)
            }
            Self::FlowAck { bytes } => {
                if *bytes == 0 {
                    return Err(ProtocolError::ZeroFlowAck);
                }
                let mut out = Vec::with_capacity(5);
                out.push(FrameTag::FlowAck as u8);
                out.extend_from_slice(&bytes.to_be_bytes());
                Ok(out)
            }
            Self::Signal(sig) => Ok(vec![FrameTag::Signal as u8, sig.as_u8()]),
            Self::Control(msg) => {
                let json = serde_json::to_vec(msg)
                    .map_err(|err| ProtocolError::InvalidControlJson(err.to_string()))?;
                if json.len() > MAX_CONTROL_PAYLOAD_BYTES {
                    return Err(ProtocolError::PayloadTooLarge {
                        size: json.len(),
                        max: MAX_CONTROL_PAYLOAD_BYTES,
                    });
                }
                let total = json
                    .len()
                    .checked_add(1)
                    .ok_or(ProtocolError::PayloadTooLarge {
                        size: json.len(),
                        max: MAX_CONTROL_PAYLOAD_BYTES,
                    })?;
                let mut out = Vec::with_capacity(total);
                out.push(FrameTag::Control as u8);
                out.extend_from_slice(&json);
                Ok(out)
            }
        }
    }

    /// Decodes a raw binary WebSocket message into a validated [`Frame`].
    pub fn decode(raw: &[u8]) -> Result<Self, ProtocolError> {
        let (&tag_byte, payload) = raw.split_first().ok_or(ProtocolError::EmptyFrame)?;
        let tag = FrameTag::from_byte(tag_byte).ok_or(ProtocolError::UnknownFrameTag(tag_byte))?;

        match tag {
            FrameTag::Output => {
                check_payload_max(payload.len(), MAX_DATA_PAYLOAD_BYTES)?;
                Ok(Self::Output(payload.to_vec()))
            }
            FrameTag::Input => {
                check_payload_max(payload.len(), MAX_DATA_PAYLOAD_BYTES)?;
                Ok(Self::Input(payload.to_vec()))
            }
            FrameTag::Resize => {
                let bytes: [u8; 4] =
                    payload
                        .try_into()
                        .map_err(|_| ProtocolError::InvalidPayloadLength {
                            tag: FrameTag::Resize,
                            expected: 4,
                            actual: payload.len(),
                        })?;
                let cols = u16::from_be_bytes([bytes[0], bytes[1]]);
                let rows = u16::from_be_bytes([bytes[2], bytes[3]]);
                if cols == 0 || rows == 0 {
                    return Err(ProtocolError::InvalidDimensions { cols, rows });
                }
                Ok(Self::Resize { cols, rows })
            }
            FrameTag::FlowAck => {
                let bytes: [u8; 4] =
                    payload
                        .try_into()
                        .map_err(|_| ProtocolError::InvalidPayloadLength {
                            tag: FrameTag::FlowAck,
                            expected: 4,
                            actual: payload.len(),
                        })?;
                let acked = u32::from_be_bytes(bytes);
                if acked == 0 {
                    return Err(ProtocolError::ZeroFlowAck);
                }
                Ok(Self::FlowAck { bytes: acked })
            }
            FrameTag::Signal => {
                let [sig_byte]: [u8; 1] =
                    payload
                        .try_into()
                        .map_err(|_| ProtocolError::InvalidPayloadLength {
                            tag: FrameTag::Signal,
                            expected: 1,
                            actual: payload.len(),
                        })?;
                let sig = PtySignal::from_u8(sig_byte)
                    .ok_or(ProtocolError::UnsupportedSignal(sig_byte))?;
                Ok(Self::Signal(sig))
            }
            FrameTag::Control => {
                check_payload_max(payload.len(), MAX_CONTROL_PAYLOAD_BYTES)?;
                let msg = serde_json::from_slice::<ControlMessage>(payload)
                    .map_err(|err| ProtocolError::InvalidControlJson(err.to_string()))?;
                Ok(Self::Control(msg))
            }
        }
    }
}

fn check_payload_max(size: usize, max: usize) -> Result<(), ProtocolError> {
    if size > max {
        return Err(ProtocolError::PayloadTooLarge { size, max });
    }
    Ok(())
}

fn encode_data(tag: FrameTag, data: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    check_payload_max(data.len(), MAX_DATA_PAYLOAD_BYTES)?;
    let total = data
        .len()
        .checked_add(1)
        .ok_or(ProtocolError::PayloadTooLarge {
            size: data.len(),
            max: MAX_DATA_PAYLOAD_BYTES,
        })?;
    let mut out = Vec::with_capacity(total);
    out.push(tag as u8);
    out.extend_from_slice(data);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_frame_variants() {
        let frames = [
            Frame::Output(b"hello world\r\n".to_vec()),
            Frame::Output(Vec::new()),
            Frame::Input(b"ls -la\n".to_vec()),
            Frame::Resize {
                cols: 120,
                rows: 40,
            },
            Frame::FlowAck { bytes: 65_536 },
            Frame::Signal(PtySignal::Sigint),
            Frame::Signal(PtySignal::Sigwinch),
            Frame::Control(ControlMessage::Ready {
                session_id: "sess_123".to_owned(),
                read_only: false,
                protocol_version: 1,
                flow_window_bytes: 262_144,
            }),
            Frame::Control(ControlMessage::Exit {
                code: Some(0),
                signal: None,
            }),
            Frame::Control(ControlMessage::ResyncRequired {
                reason: "slow consumer evicted".to_owned(),
            }),
            Frame::Control(ControlMessage::SecretViolation {
                host: "evil.example".to_owned(),
                action: "block_and_log".to_owned(),
            }),
            Frame::Control(ControlMessage::PeerCount {
                active_writers: 2,
                observers: 1,
            }),
        ];

        for frame in frames {
            let encoded = match frame.encode() {
                Ok(bytes) => bytes,
                Err(err) => panic!("expected frame {frame:?} to encode: {err}"),
            };
            assert_eq!(encoded.first().copied(), Some(frame.tag() as u8));
            let decoded = match Frame::decode(&encoded) {
                Ok(parsed) => parsed,
                Err(err) => panic!("expected frame {frame:?} to decode: {err}"),
            };
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn encodes_exact_big_endian_layout_for_resize_and_flow_ack() {
        let resize = match (Frame::Resize {
            cols: 0x0102,
            rows: 0x0304,
        })
        .encode()
        {
            Ok(b) => b,
            Err(err) => panic!("unexpected encode failure: {err}"),
        };
        assert_eq!(resize, vec![0x02, 0x01, 0x02, 0x03, 0x04]);

        let ack = match (Frame::FlowAck { bytes: 0x0004_0000 }).encode() {
            Ok(b) => b,
            Err(err) => panic!("unexpected encode failure: {err}"),
        };
        assert_eq!(ack, vec![0x03, 0x00, 0x04, 0x00, 0x00]);
    }

    #[test]
    fn rejects_malformed_and_oversized_frames() {
        assert_eq!(Frame::decode(&[]), Err(ProtocolError::EmptyFrame));
        assert_eq!(
            Frame::decode(&[0x06]),
            Err(ProtocolError::UnknownFrameTag(0x06))
        );
        assert_eq!(
            Frame::decode(&[0x02, 0x00, 0x50]),
            Err(ProtocolError::InvalidPayloadLength {
                tag: FrameTag::Resize,
                expected: 4,
                actual: 2,
            })
        );
        assert_eq!(
            Frame::decode(&[0x02, 0x00, 0x00, 0x00, 0x18]),
            Err(ProtocolError::InvalidDimensions { cols: 0, rows: 24 })
        );
        assert_eq!(
            Frame::decode(&[0x03, 0x00, 0x00, 0x00, 0x00]),
            Err(ProtocolError::ZeroFlowAck)
        );
        assert_eq!(
            Frame::decode(&[0x04, 99]),
            Err(ProtocolError::UnsupportedSignal(99))
        );
        assert!(matches!(
            Frame::decode(&[0x05, b'{', b'b', b'a', b'd']),
            Err(ProtocolError::InvalidControlJson(_))
        ));

        let mut oversized = vec![0x00u8; MAX_DATA_PAYLOAD_BYTES + 2];
        if let Some(first) = oversized.first_mut() {
            *first = 0x00;
        }
        assert_eq!(
            Frame::decode(&oversized),
            Err(ProtocolError::PayloadTooLarge {
                size: MAX_DATA_PAYLOAD_BYTES + 1,
                max: MAX_DATA_PAYLOAD_BYTES,
            })
        );
    }
}
