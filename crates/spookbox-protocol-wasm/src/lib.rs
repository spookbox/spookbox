//! Thin `wasm-bindgen` FFI wrapper exposing `spookbox-protocol` to `apps/web`.
//!
//! Zero hand-written `unsafe` code lives in this crate; only `#[wasm_bindgen]`
//! macro expansions cross the WASM/JS FFI boundary.

use spookbox_protocol::{DEFAULT_FLOW_WINDOW_BYTES, FrameTag, PROTOCOL_VERSION};
use wasm_bindgen::prelude::wasm_bindgen;

/// Returns the compiled Spookbox wire protocol version.
#[wasm_bindgen]
#[must_use]
pub fn protocol_version() -> u8 {
    PROTOCOL_VERSION
}

/// Returns the default FlowAck credit window in bytes (256 KiB).
#[wasm_bindgen]
#[must_use]
pub fn default_flow_window_bytes() -> u32 {
    DEFAULT_FLOW_WINDOW_BYTES
}

/// Returns `true` when `tag` is a recognized Spookbox binary WS frame tag.
#[wasm_bindgen]
#[must_use]
pub fn is_valid_frame_tag(tag: u8) -> bool {
    FrameTag::from_byte(tag).is_some()
}
