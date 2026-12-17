import {
  type DecodedFrame,
  FrameTag,
  type ProtocolWasm,
  type WasmOsc52Filter,
  type WasmReceiverFlowControl,
} from "../index.ts";

export type ControlMessage =
  | {
      type: "ready";
      session_id: string;
      read_only: boolean;
      protocol_version: number;
      flow_window_bytes: number;
    }
  | {
      type: "exit";
      code?: number | null;
      signal?: number | null;
    }
  | {
      type: "error";
      code: string;
      message: string;
    }
  | {
      type: "resync_required";
      reason: string;
    }
  | {
      type: "secret_violation";
      host: string;
      action: string;
    }
  | {
      type: "peer_count";
      active_writers: number;
      observers: number;
    };

export type PtyConnectionState =
  | "connecting"
  | "connected"
  | "reconnecting"
  | "exited"
  | "closed";

export interface PtyTelemetry {
  receivedBytes: number;
  ackedBytes: number;
  osc52BlockedReads: number;
  reconnectAttempt: number;
}

/**
 * Maximum payload bytes per `Input` (0x01) WebSocket frame.
 * Kept well below `spookbox-gateway`'s 256 KiB WS message/frame cap (256 KiB - 1 tag byte)
 * and `spookbox-protocol`'s 1 MiB single-frame ceiling so large pastes never trip WS disconnects.
 */
export const MAX_INPUT_CHUNK_BYTES = 64 * 1024;

/** Maximum flow-control window permitted by `spookbox-protocol` (16 MiB). */
const MAX_FLOW_WINDOW_BYTES = 16 * 1024 * 1024;

export interface PtyClientOptions {
  protocol: ProtocolWasm;
  sessionId: string;
  readOnly: boolean;
  wsUrl?: string;
  wsFactory?: (url: string) => WebSocket;
  onOutput: (chunk: Uint8Array) => void;
  /** Invoked on reconnect before any replayed output from the new attachment arrives. */
  onStreamReset?: () => void;
  onControl?: (msg: ControlMessage) => void;
  onStateChange?: (state: PtyConnectionState, detail?: string) => void;
  onTelemetry?: (telemetry: PtyTelemetry) => void;
  maxReconnectDelayMs?: number;
}

export function buildPtyWsUrl(
  sessionId: string,
  readOnly: boolean,
  loc: Pick<Location, "protocol" | "host"> = window.location,
): string {
  const wsScheme = loc.protocol === "https:" ? "wss:" : "ws:";
  const ro = readOnly ? "1" : "0";
  return `${wsScheme}//${loc.host}/api/v1/sessions/${encodeURIComponent(sessionId)}/pty?ro=${ro}`;
}

/**
 * Binary 0x00-0x05 WebSocket PTY client backed directly by compiled `spookbox-protocol.wasm`.
 */
export class PtyWsClient {
  private readonly protocol: ProtocolWasm;
  private readonly url: string;
  private readonly readOnly: boolean;
  private readonly wsFactory: (url: string) => WebSocket;
  private readonly onOutput: (chunk: Uint8Array) => void;
  private readonly onStreamReset: (() => void) | undefined;
  private readonly onControl: ((msg: ControlMessage) => void) | undefined;
  private readonly onStateChange:
    | ((state: PtyConnectionState, detail?: string) => void)
    | undefined;
  private readonly onTelemetry: ((telemetry: PtyTelemetry) => void) | undefined;
  private readonly maxReconnectDelayMs: number;

  private ws: WebSocket | null = null;
  private flow: WasmReceiverFlowControl | null = null;
  private oscFilter: WasmOsc52Filter | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private disposed = false;
  private terminalEnded = false;
  private hasOpenedStream = false;
  private reconnectAttempt = 0;
  private receivedBytes = 0;
  private ackedBytes = 0;
  private osc52BlockedReads = 0;

  constructor(options: PtyClientOptions) {
    this.protocol = options.protocol;
    this.readOnly = options.readOnly;
    this.url =
      options.wsUrl ?? buildPtyWsUrl(options.sessionId, options.readOnly);
    this.wsFactory = options.wsFactory ?? ((url) => new WebSocket(url));
    this.onOutput = options.onOutput;
    this.onStreamReset = options.onStreamReset;
    this.onControl = options.onControl;
    this.onStateChange = options.onStateChange;
    this.onTelemetry = options.onTelemetry;
    this.maxReconnectDelayMs = options.maxReconnectDelayMs ?? 8_000;
  }

  connect(): void {
    if (this.disposed) return;
    this.clearReconnectTimer();
    this.teardownSocket();
    this.terminalEnded = false;

    this.flow = this.protocol.createReceiverFlowControl();
    this.oscFilter = this.protocol.createOsc52Filter();
    this.onStateChange?.(
      this.reconnectAttempt > 0 ? "reconnecting" : "connecting",
    );

    const ws = this.wsFactory(this.url);
    ws.binaryType = "arraybuffer";
    this.ws = ws;

    ws.onopen = () => {
      if (this.disposed || this.ws !== ws) return;
      if (this.hasOpenedStream) {
        this.onStreamReset?.();
      } else {
        this.hasOpenedStream = true;
      }
      this.reconnectAttempt = 0;
      this.onStateChange?.("connected");
      this.emitTelemetry();
    };

    ws.onmessage = (event: MessageEvent) => {
      if (this.disposed || this.ws !== ws) return;
      if (event.data instanceof ArrayBuffer) {
        this.handleBinaryFrame(new Uint8Array(event.data));
      } else if (ArrayBuffer.isView(event.data)) {
        this.handleBinaryFrame(
          new Uint8Array(
            event.data.buffer,
            event.data.byteOffset,
            event.data.byteLength,
          ),
        );
      }
    };

    ws.onerror = () => {
      // Browser fires onclose immediately after onerror; let onclose schedule reconnect.
    };

    ws.onclose = (event: CloseEvent) => {
      if (this.disposed || this.ws !== ws) return;
      this.flushOscTail();
      this.ws = null;
      if (this.terminalEnded) {
        this.onStateChange?.("exited");
        return;
      }
      this.scheduleReconnect(
        event.reason || `connection closed (${event.code})`,
      );
    };
  }

  reconnectNow(): void {
    if (this.disposed) return;
    this.reconnectAttempt = 0;
    this.connect();
  }

  sendInput(bytes: Uint8Array): boolean {
    if (this.disposed || this.readOnly || bytes.byteLength === 0) {
      return false;
    }
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return false;
    }
    for (
      let offset = 0;
      offset < bytes.byteLength;
      offset += MAX_INPUT_CHUNK_BYTES
    ) {
      const end = Math.min(offset + MAX_INPUT_CHUNK_BYTES, bytes.byteLength);
      const chunk = bytes.subarray(offset, end);
      const frame = this.protocol.encodeInput(chunk);
      this.sendBinary(this.ws, frame);
    }
    return true;
  }

  sendResize(cols: number, rows: number): boolean {
    if (this.disposed || this.readOnly || cols < 1 || rows < 1) {
      return false;
    }
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return false;
    }
    const frame = this.protocol.encodeResize(cols, rows);
    this.sendBinary(this.ws, frame);
    return true;
  }

  sendSignal(signalCode: number): boolean {
    if (this.disposed || this.readOnly) {
      return false;
    }
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return false;
    }
    const frame = this.protocol.encodeSignal(signalCode);
    this.sendBinary(this.ws, frame);
    return true;
  }

  getTelemetry(): PtyTelemetry {
    return {
      receivedBytes: this.receivedBytes,
      ackedBytes: this.ackedBytes,
      osc52BlockedReads: this.osc52BlockedReads,
      reconnectAttempt: this.reconnectAttempt,
    };
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.clearReconnectTimer();
    this.teardownSocket();
    this.onStateChange?.("closed");
  }

  private sendBinary(ws: WebSocket, bytes: Uint8Array): void {
    const out = new Uint8Array(bytes.byteLength);
    out.set(bytes);
    ws.send(out);
  }

  private configureFlowWindow(advertisedWindowBytes: number): void {
    if (!Number.isInteger(advertisedWindowBytes) || advertisedWindowBytes < 1) {
      return;
    }
    const clampedWindow = Math.min(
      advertisedWindowBytes,
      MAX_FLOW_WINDOW_BYTES,
    );
    const quarterWindow = Math.max(1, Math.floor(clampedWindow / 4));
    const ackThreshold = Math.max(
      1,
      Math.min(
        clampedWindow,
        this.protocol.defaultAckThresholdBytes,
        quarterWindow,
      ),
    );
    const pendingUnacked = this.flow?.flush_ack() ?? 0;
    this.flow?.free();
    this.flow = this.protocol.createReceiverFlowControl(
      clampedWindow,
      ackThreshold,
    );
    if (pendingUnacked > 0) {
      this.recordAndMaybeAck(pendingUnacked);
      this.emitTelemetry();
    }
  }

  private recordAndMaybeAck(byteCount: number): void {
    const ackGrant = this.flow?.on_received(byteCount);
    if (
      typeof ackGrant === "number" &&
      ackGrant > 0 &&
      this.ws &&
      this.ws.readyState === WebSocket.OPEN
    ) {
      const ackFrame = this.protocol.encodeFlowAck(ackGrant);
      this.sendBinary(this.ws, ackFrame);
      this.ackedBytes += ackGrant;
    }
  }

  private handleBinaryFrame(raw: Uint8Array): void {
    let decoded: DecodedFrame;
    try {
      decoded = this.protocol.decodeFrame(raw);
    } catch {
      return;
    }
    try {
      if (decoded.tag === FrameTag.Output) {
        const payload = decoded.payload;
        if (payload.byteLength === 0) return;

        this.receivedBytes += payload.byteLength;
        const filtered = this.oscFilter
          ? this.oscFilter.filter_chunk(payload)
          : payload;
        if (this.oscFilter) {
          this.osc52BlockedReads = Number(this.oscFilter.blocked_reads);
        }
        if (filtered.byteLength > 0) {
          this.onOutput(filtered);
        }

        this.recordAndMaybeAck(payload.byteLength);
        this.emitTelemetry();
      } else if (decoded.tag === FrameTag.Control && decoded.control_json) {
        const msg = JSON.parse(decoded.control_json) as ControlMessage;
        if (msg.type === "ready") {
          this.configureFlowWindow(msg.flow_window_bytes);
        } else if (msg.type === "exit") {
          this.terminalEnded = true;
          this.flushOscTail();
        } else if (msg.type === "error" && msg.code === "pty_error") {
          this.terminalEnded = true;
          this.flushOscTail();
        }
        this.onControl?.(msg);
      }
    } finally {
      decoded.free();
    }
  }

  private flushOscTail(): void {
    if (!this.oscFilter) return;
    const tail = this.oscFilter.flush();
    this.osc52BlockedReads = Number(this.oscFilter.blocked_reads);
    if (tail.byteLength > 0) {
      this.onOutput(tail);
    }
  }

  private scheduleReconnect(reason: string): void {
    this.reconnectAttempt += 1;
    const delayMs = Math.min(
      500 * 2 ** (this.reconnectAttempt - 1),
      this.maxReconnectDelayMs,
    );
    this.onStateChange?.(
      "reconnecting",
      `${reason} — retrying in ${(delayMs / 1000).toFixed(1)}s`,
    );
    this.emitTelemetry();
    this.reconnectTimer = setTimeout(() => {
      if (!this.disposed) {
        this.connect();
      }
    }, delayMs);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private teardownSocket(): void {
    if (this.ws) {
      this.ws.onopen = null;
      this.ws.onmessage = null;
      this.ws.onerror = null;
      this.ws.onclose = null;
      if (
        this.ws.readyState === WebSocket.OPEN ||
        this.ws.readyState === WebSocket.CONNECTING
      ) {
        this.ws.close(1000, "client detach");
      }
      this.ws = null;
    }
    if (this.flow) {
      this.flow.free();
      this.flow = null;
    }
    if (this.oscFilter) {
      this.oscFilter.free();
      this.oscFilter = null;
    }
  }

  private emitTelemetry(): void {
    this.onTelemetry?.(this.getTelemetry());
  }
}
