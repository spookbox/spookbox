//! Error types for the Spookbox wire protocol, flow control, and DTO validation.

use thiserror::Error;

use crate::frames::FrameTag;

/// Errors produced when encoding, decoding, or validating Spookbox protocol values.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    /// A WebSocket binary message was empty and lacked a 1-byte tag prefix.
    #[error("empty wire frame: expected at least 1 tag byte")]
    EmptyFrame,

    /// The 1-byte wire tag does not match any known `0x00`–`0x05` frame type.
    #[error("unknown wire frame tag: 0x{0:02x}")]
    UnknownFrameTag(u8),

    /// A frame payload exceeded the enforced upper bound.
    #[error("frame payload too large: {size} bytes exceeds max {max} bytes")]
    PayloadTooLarge {
        /// Actual payload byte length.
        size: usize,
        /// Configured maximum payload byte length.
        max: usize,
    },

    /// A fixed-size frame did not have the exact expected payload length.
    #[error("invalid payload length for {tag:?}: expected {expected} bytes, got {actual}")]
    InvalidPayloadLength {
        /// Frame tag whose payload failed validation.
        tag: FrameTag,
        /// Exact required payload size in bytes.
        expected: usize,
        /// Actual received payload size in bytes.
        actual: usize,
    },

    /// A terminal resize frame requested zero columns or zero rows.
    #[error("invalid terminal dimensions: cols={cols}, rows={rows} (both must be >= 1)")]
    InvalidDimensions {
        /// Requested column count.
        cols: u16,
        /// Requested row count.
        rows: u16,
    },

    /// A `FlowAck` frame carried zero acknowledged bytes.
    #[error("flow ack must acknowledge at least 1 byte")]
    ZeroFlowAck,

    /// A `Signal` frame carried a signal number outside the supported POSIX set.
    #[error("unsupported POSIX signal number: {0}")]
    UnsupportedSignal(u8),

    /// A `Control` (`0x05`) frame payload failed UTF-8 or JSON serialization/deserialization.
    #[error("invalid control frame JSON: {0}")]
    InvalidControlJson(String),

    /// A flow-control window or threshold configuration was invalid.
    #[error("invalid flow-control configuration: {0}")]
    InvalidFlowConfig(String),

    /// A REST DTO or template specification failed schema validation.
    #[error("invalid protocol payload: {0}")]
    Validation(String),
}
