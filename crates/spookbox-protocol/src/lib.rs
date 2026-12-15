//! Wire protocol constants and starter types for Spookbox.

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// Default credit-based flow-control window (256 KiB).
pub const DEFAULT_FLOW_WINDOW_BYTES: u32 = 256 * 1024;

/// Binary WebSocket frame tags (`0x00`–`0x05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameTag {
    Output = 0x00,
    Input = 0x01,
    Resize = 0x02,
    FlowAck = 0x03,
    Signal = 0x04,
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
