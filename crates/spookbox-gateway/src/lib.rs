//! 12-factor HTTP/WebSocket gateway for Spookbox.

use spookbox_core::supported_protocol_version;

/// Default loopback bind address for local gateway execution.
pub const DEFAULT_LOOPBACK_ADDR: &str = "127.0.0.1:8080";

/// Returns the gateway wire protocol version.
#[must_use]
pub const fn gateway_protocol_version() -> u8 {
    supported_protocol_version()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_defaults_to_loopback_and_v1_protocol() {
        assert_eq!(DEFAULT_LOOPBACK_ADDR, "127.0.0.1:8080");
        assert_eq!(gateway_protocol_version(), 1);
    }
}
