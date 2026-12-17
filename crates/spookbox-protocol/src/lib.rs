//! Shared pure-Rust wire protocol, credit-based flow control, streaming OSC 52
//! clipboard-read filter, and REST JSON DTOs for Spookbox.
//!
//! This crate has zero HTTP, VM, OS, or `wasm-bindgen` dependencies and enforces
//! `#![forbid(unsafe_code)]` via the workspace lint configuration.

pub mod dto;
pub mod error;
pub mod flow;
pub mod frames;
pub mod osc52;

pub use dto::{
    AuthExchangeRequest, AuthExchangeResponse, CreateSessionRequest, ErrorResponse, HealthResponse,
    NetMode, SecretMappingSpec, SecretViolationPolicy, SessionStatus, SessionSummary, TemplateSpec,
    WorkspaceApplyMode, WorkspaceApplyResult, WorkspaceDiffEntry, WorkspaceDiffResponse,
    WorkspaceFileChangeKind, WorkspaceSource, WorkspaceUploadResponse, validate_host_pattern,
};
pub use error::ProtocolError;
pub use flow::{
    DEFAULT_ACK_THRESHOLD_BYTES, DEFAULT_FLOW_WINDOW_BYTES, MAX_FLOW_WINDOW_BYTES,
    ReceiverFlowControl, SenderFlowControl,
};
pub use frames::{
    ControlMessage, Frame, FrameTag, MAX_CONTROL_PAYLOAD_BYTES, MAX_DATA_PAYLOAD_BYTES, PtySignal,
};
pub use osc52::Osc52Filter;

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_tag_round_trips_known_bytes() {
        let cases = [
            (0x00, FrameTag::Output),
            (0x01, FrameTag::Input),
            (0x02, FrameTag::Resize),
            (0x03, FrameTag::FlowAck),
            (0x04, FrameTag::Signal),
            (0x05, FrameTag::Control),
        ];
        for (byte, expected) in cases {
            assert_eq!(FrameTag::from_byte(byte), Some(expected));
            assert_eq!(expected as u8, byte);
        }
        assert_eq!(FrameTag::from_byte(0x06), None);
        assert_eq!(FrameTag::from_byte(0xff), None);
    }

    #[test]
    fn default_flow_window_is_256_kib() {
        assert_eq!(DEFAULT_FLOW_WINDOW_BYTES, 262_144);
        assert_eq!(PROTOCOL_VERSION, 1);
    }
}
