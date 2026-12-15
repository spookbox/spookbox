//! Core domain engine for Spookbox (sandbox backends, templates, PTY hub, sealed workspaces).

use spookbox_protocol::{DEFAULT_FLOW_WINDOW_BYTES, PROTOCOL_VERSION};

/// Returns the protocol version supported by this core build.
#[must_use]
pub const fn supported_protocol_version() -> u8 {
    PROTOCOL_VERSION
}

/// Returns the default per-client FlowAck credit window in bytes.
#[must_use]
pub const fn default_client_credit_window() -> u32 {
    DEFAULT_FLOW_WINDOW_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_exposes_protocol_defaults() {
        assert_eq!(supported_protocol_version(), 1);
        assert_eq!(default_client_credit_window(), 256 * 1024);
    }
}
