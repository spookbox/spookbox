//! Thin `wasm-bindgen` FFI wrapper exposing `spookbox-protocol` to `apps/web`.
//!
//! Zero hand-written `unsafe` code lives in this crate; only `#[wasm_bindgen]`
//! macro expansions cross the WASM/JS FFI boundary.

use spookbox_protocol::{
    ControlMessage, CreateSessionRequest, DEFAULT_ACK_THRESHOLD_BYTES, DEFAULT_FLOW_WINDOW_BYTES,
    Frame, FrameTag, Osc52Filter, PROTOCOL_VERSION, PtySignal, ReceiverFlowControl,
    SenderFlowControl,
};
use wasm_bindgen::prelude::{JsValue, wasm_bindgen};

fn js_err(err: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&err.to_string())
}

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

/// Returns the default receiver FlowAck batch threshold in bytes (64 KiB).
#[wasm_bindgen]
#[must_use]
pub fn default_ack_threshold_bytes() -> u32 {
    DEFAULT_ACK_THRESHOLD_BYTES
}

/// Returns `true` when `tag` is a recognized Spookbox binary WS frame tag.
#[wasm_bindgen]
#[must_use]
pub fn is_valid_frame_tag(tag: u8) -> bool {
    FrameTag::from_byte(tag).is_some()
}

/// Encodes an `Output` (`0x00`) binary WebSocket frame.
#[wasm_bindgen]
pub fn encode_output_frame(data: &[u8]) -> Result<Vec<u8>, JsValue> {
    Frame::Output(data.to_vec()).encode().map_err(js_err)
}

/// Encodes an `Input` (`0x01`) binary WebSocket frame.
#[wasm_bindgen]
pub fn encode_input_frame(data: &[u8]) -> Result<Vec<u8>, JsValue> {
    Frame::Input(data.to_vec()).encode().map_err(js_err)
}

/// Encodes a `Resize` (`0x02`) binary WebSocket frame (`cols`, `rows` big-endian).
#[wasm_bindgen]
pub fn encode_resize_frame(cols: u16, rows: u16) -> Result<Vec<u8>, JsValue> {
    Frame::Resize { cols, rows }.encode().map_err(js_err)
}

/// Encodes a `FlowAck` (`0x03`) binary WebSocket frame (`bytes` big-endian).
#[wasm_bindgen]
pub fn encode_flow_ack_frame(bytes: u32) -> Result<Vec<u8>, JsValue> {
    Frame::FlowAck { bytes }.encode().map_err(js_err)
}

/// Encodes a `Signal` (`0x04`) binary WebSocket frame for a supported POSIX signal.
#[wasm_bindgen]
pub fn encode_signal_frame(signal: u8) -> Result<Vec<u8>, JsValue> {
    let parsed = PtySignal::from_u8(signal)
        .ok_or_else(|| js_err(format!("unsupported POSIX signal number: {signal}")))?;
    Frame::Signal(parsed).encode().map_err(js_err)
}

/// Encodes a `Control` (`0x05`) binary WebSocket frame from a validated `ControlMessage` JSON string.
#[wasm_bindgen]
pub fn encode_control_frame(json: &str) -> Result<Vec<u8>, JsValue> {
    let msg: ControlMessage = serde_json::from_str(json).map_err(js_err)?;
    Frame::Control(msg).encode().map_err(js_err)
}

/// Decoded binary WebSocket frame exposed across WASM.
#[wasm_bindgen]
pub struct DecodedFrame {
    tag: u8,
    payload: Vec<u8>,
    cols: u16,
    rows: u16,
    ack_bytes: u32,
    signal: u8,
    control_json: Option<String>,
}

#[wasm_bindgen]
impl DecodedFrame {
    /// 1-byte wire tag (`0x00`–`0x05`).
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn tag(&self) -> u8 {
        self.tag
    }

    /// Raw bytes for `Output` (`0x00`) or `Input` (`0x01`) frames.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn payload(&self) -> Vec<u8> {
        self.payload.clone()
    }

    /// Column count for `Resize` (`0x02`) frames.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn cols(&self) -> u16 {
        self.cols
    }

    /// Row count for `Resize` (`0x02`) frames.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn rows(&self) -> u16 {
        self.rows
    }

    /// Acknowledged byte count for `FlowAck` (`0x03`) frames.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn ack_bytes(&self) -> u32 {
        self.ack_bytes
    }

    /// POSIX signal number for `Signal` (`0x04`) frames.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn signal(&self) -> u8 {
        self.signal
    }

    /// Canonical JSON payload for `Control` (`0x05`) frames.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn control_json(&self) -> Option<String> {
        self.control_json.clone()
    }
}

/// Decodes a raw binary WebSocket message into a validated [`DecodedFrame`].
#[wasm_bindgen]
pub fn decode_frame(raw: &[u8]) -> Result<DecodedFrame, JsValue> {
    let frame = Frame::decode(raw).map_err(js_err)?;
    let decoded = match frame {
        Frame::Output(payload) => DecodedFrame {
            tag: FrameTag::Output as u8,
            payload,
            cols: 0,
            rows: 0,
            ack_bytes: 0,
            signal: 0,
            control_json: None,
        },
        Frame::Input(payload) => DecodedFrame {
            tag: FrameTag::Input as u8,
            payload,
            cols: 0,
            rows: 0,
            ack_bytes: 0,
            signal: 0,
            control_json: None,
        },
        Frame::Resize { cols, rows } => DecodedFrame {
            tag: FrameTag::Resize as u8,
            payload: Vec::new(),
            cols,
            rows,
            ack_bytes: 0,
            signal: 0,
            control_json: None,
        },
        Frame::FlowAck { bytes } => DecodedFrame {
            tag: FrameTag::FlowAck as u8,
            payload: Vec::new(),
            cols: 0,
            rows: 0,
            ack_bytes: bytes,
            signal: 0,
            control_json: None,
        },
        Frame::Signal(sig) => DecodedFrame {
            tag: FrameTag::Signal as u8,
            payload: Vec::new(),
            cols: 0,
            rows: 0,
            ack_bytes: 0,
            signal: sig.as_u8(),
            control_json: None,
        },
        Frame::Control(msg) => {
            let control_json = serde_json::to_string(&msg).map_err(js_err)?;
            DecodedFrame {
                tag: FrameTag::Control as u8,
                payload: Vec::new(),
                cols: 0,
                rows: 0,
                ack_bytes: 0,
                signal: 0,
                control_json: Some(control_json),
            }
        }
    };
    Ok(decoded)
}

/// WASM-exposed receiver credit accumulator for browser `FlowAck` generation.
#[wasm_bindgen]
pub struct WasmReceiverFlowControl {
    inner: ReceiverFlowControl,
}

#[wasm_bindgen]
impl WasmReceiverFlowControl {
    /// Creates a receiver flow controller with explicit window and ack threshold.
    #[wasm_bindgen(constructor)]
    pub fn new(window_bytes: u32, ack_threshold_bytes: u32) -> Result<Self, JsValue> {
        let inner = ReceiverFlowControl::new(window_bytes, ack_threshold_bytes).map_err(js_err)?;
        Ok(Self { inner })
    }

    /// Records received `Output` payload bytes; returns bytes to ack when threshold is reached.
    pub fn on_received(&mut self, bytes: u32) -> Option<u32> {
        self.inner.on_received(bytes)
    }

    /// Flushes any pending unacknowledged bytes immediately.
    pub fn flush_ack(&mut self) -> Option<u32> {
        self.inner.flush_ack()
    }

    /// Pending unacknowledged bytes.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn unacked_bytes(&self) -> u32 {
        self.inner.unacked_bytes()
    }

    /// Total received bytes recorded.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn total_received_bytes(&self) -> u64 {
        self.inner.total_received_bytes()
    }
}

/// WASM-exposed sender credit controller for testing and symmetric flow-control inspection.
#[wasm_bindgen]
pub struct WasmSenderFlowControl {
    inner: SenderFlowControl,
}

#[wasm_bindgen]
impl WasmSenderFlowControl {
    /// Creates a sender flow controller with the specified credit window in bytes.
    #[wasm_bindgen(constructor)]
    pub fn new(window_bytes: u32) -> Result<Self, JsValue> {
        let inner = SenderFlowControl::new(window_bytes).map_err(js_err)?;
        Ok(Self { inner })
    }

    /// Consumes up to `requested_bytes` of available credit and returns granted bytes.
    pub fn take_credits(&mut self, requested_bytes: usize) -> usize {
        self.inner.take_credits(requested_bytes)
    }

    /// Applies a `FlowAck` credit grant; returns `true` when resuming from paused state.
    pub fn apply_ack(&mut self, acked_bytes: u32) -> Result<bool, JsValue> {
        self.inner.apply_ack(acked_bytes).map_err(js_err)
    }

    /// Remaining send credits in bytes.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn available_credits(&self) -> u32 {
        self.inner.available_credits()
    }

    /// Whether the stream is currently paused awaiting `FlowAck`.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.inner.is_paused()
    }

    /// Total active-to-paused transitions recorded.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn pause_count(&self) -> u64 {
        self.inner.pause_count()
    }
}

/// WASM-exposed streaming OSC 52 clipboard-read filter.
#[wasm_bindgen]
pub struct WasmOsc52Filter {
    inner: Osc52Filter,
}

impl Default for WasmOsc52Filter {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl WasmOsc52Filter {
    /// Creates a new streaming OSC 52 filter.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Osc52Filter::new(),
        }
    }

    /// Filters a chunk of raw PTY output bytes, dropping OSC 52 read queries.
    pub fn filter_chunk(&mut self, input: &[u8]) -> Vec<u8> {
        self.inner.filter_chunk(input)
    }

    /// Flushes any trailing non-query bytes at stream EOF.
    pub fn flush(&mut self) -> Vec<u8> {
        self.inner.flush()
    }

    /// Total OSC 52 clipboard read queries blocked so far.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn blocked_reads(&self) -> u64 {
        self.inner.blocked_reads()
    }
}

/// Parses and validates a `CreateSessionRequest` JSON payload, returning canonical JSON.
#[wasm_bindgen]
pub fn validate_create_session_request(json: &str) -> Result<String, JsValue> {
    let req: CreateSessionRequest = serde_json::from_str(json).map_err(js_err)?;
    req.validate().map_err(js_err)?;
    serde_json::to_string(&req).map_err(js_err)
}
