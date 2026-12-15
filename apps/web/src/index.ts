import init, {
  type DecodedFrame,
  decode_frame,
  default_ack_threshold_bytes,
  default_flow_window_bytes,
  encode_control_frame,
  encode_flow_ack_frame,
  encode_input_frame,
  encode_output_frame,
  encode_resize_frame,
  encode_signal_frame,
  initSync,
  is_valid_frame_tag,
  protocol_version,
  validate_create_session_request,
  WasmOsc52Filter,
  WasmReceiverFlowControl,
  WasmSenderFlowControl,
} from "./generated/protocol/spookbox_protocol.js";

/** Default static URL served by spookbox-gateway under strict ANSSI CSP. */
export const PROTOCOL_WASM_URL = "/wasm/spookbox-protocol.wasm";

export const FrameTag = {
  Output: 0x00,
  Input: 0x01,
  Resize: 0x02,
  FlowAck: 0x03,
  Signal: 0x04,
  Control: 0x05,
} as const;

export type FrameTagValue = (typeof FrameTag)[keyof typeof FrameTag];

export interface ProtocolWasm {
  readonly version: number;
  readonly defaultFlowWindowBytes: number;
  readonly defaultAckThresholdBytes: number;
  isValidFrameTag(tag: number): boolean;
  encodeOutput(data: Uint8Array): Uint8Array;
  encodeInput(data: Uint8Array): Uint8Array;
  encodeResize(cols: number, rows: number): Uint8Array;
  encodeFlowAck(bytes: number): Uint8Array;
  encodeSignal(signal: number): Uint8Array;
  encodeControl(json: string): Uint8Array;
  decodeFrame(raw: Uint8Array): DecodedFrame;
  createReceiverFlowControl(
    windowBytes?: number,
    ackThresholdBytes?: number,
  ): WasmReceiverFlowControl;
  createSenderFlowControl(windowBytes?: number): WasmSenderFlowControl;
  createOsc52Filter(): WasmOsc52Filter;
  validateCreateSessionRequest(json: string): string;
}

function buildApi(): ProtocolWasm {
  const defaultWindow = default_flow_window_bytes();
  const defaultThreshold = default_ack_threshold_bytes();

  return {
    version: protocol_version(),
    defaultFlowWindowBytes: defaultWindow,
    defaultAckThresholdBytes: defaultThreshold,
    isValidFrameTag: (tag: number) => is_valid_frame_tag(tag),
    encodeOutput: (data: Uint8Array) => encode_output_frame(data),
    encodeInput: (data: Uint8Array) => encode_input_frame(data),
    encodeResize: (cols: number, rows: number) =>
      encode_resize_frame(cols, rows),
    encodeFlowAck: (bytes: number) => encode_flow_ack_frame(bytes),
    encodeSignal: (signal: number) => encode_signal_frame(signal),
    encodeControl: (json: string) => encode_control_frame(json),
    decodeFrame: (raw: Uint8Array) => decode_frame(raw),
    createReceiverFlowControl: (
      windowBytes: number = defaultWindow,
      ackThresholdBytes: number = defaultThreshold,
    ) => new WasmReceiverFlowControl(windowBytes, ackThresholdBytes),
    createSenderFlowControl: (windowBytes: number = defaultWindow) =>
      new WasmSenderFlowControl(windowBytes),
    createOsc52Filter: () => new WasmOsc52Filter(),
    validateCreateSessionRequest: (json: string) =>
      validate_create_session_request(json),
  };
}

/** Loads the compiled protocol WASM over HTTP ('self') for browser execution. */
export async function loadProtocolWasm(
  url: string = PROTOCOL_WASM_URL,
): Promise<ProtocolWasm> {
  await init({ module_or_path: url });
  return buildApi();
}

/** Initializes the compiled protocol WASM from raw bytes (for offline unit tests). */
export function loadProtocolWasmSync(bytes: BufferSource): ProtocolWasm {
  initSync({ module: bytes });
  return buildApi();
}

export type {
  DecodedFrame,
  WasmOsc52Filter,
  WasmReceiverFlowControl,
  WasmSenderFlowControl,
};
