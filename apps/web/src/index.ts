import init, {
  default_flow_window_bytes,
  initSync,
  is_valid_frame_tag,
  protocol_version,
} from "./generated/protocol/spookbox_protocol.js";

/** Default static URL served by spookbox-gateway under strict ANSSI CSP. */
export const PROTOCOL_WASM_URL = "/wasm/spookbox-protocol.wasm";

export interface ProtocolWasm {
  readonly version: number;
  readonly defaultFlowWindowBytes: number;
  isValidFrameTag(tag: number): boolean;
}

function buildApi(): ProtocolWasm {
  return {
    version: protocol_version(),
    defaultFlowWindowBytes: default_flow_window_bytes(),
    isValidFrameTag: (tag: number) => is_valid_frame_tag(tag),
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
