import {
  decodeFrame,
  encodeClientControl,
  encodeFlowAck,
  encodePtyInput,
  encodeResize,
  FrameType,
  MAX_STDIN_CHUNK_BYTES,
  type PosixSignal,
  type ServerControlMessage,
} from "@spookbox/protocol";

export interface PtyClientCallbacks {
  onOutput: (data: Uint8Array) => void;
  onControl: (message: ServerControlMessage) => void;
  onClose: (code: number, reason: string) => void;
  onStats?: (stats: {
    rxBytes: number;
    txBytes: number;
    ackedBytes: number;
  }) => void;
}

/**
 * Extracts and strips `#token=<hex>` from a URL fragment so the one-time
 * loopback token never lingers in browser history or URL bar ([WEB R23]).
 */
export function extractAndStripBootstrapToken(
  loc: Pick<Location, "pathname" | "search" | "hash">,
  hist: Pick<History, "replaceState">,
): string | null {
  const hash = loc.hash.startsWith("#") ? loc.hash.slice(1) : loc.hash;
  if (!hash) return null;
  const params = new URLSearchParams(hash);
  const token = params.get("token");
  if (!token) return null;
  params.delete("token");
  const nextHash = params.toString();
  const nextUrl = `${loc.pathname}${loc.search}${nextHash ? `#${nextHash}` : ""}`;
  hist.replaceState(null, "", nextUrl);
  return token;
}

export class BinaryPtyClient {
  private readonly ws: WebSocket;
  private rxBytes = 0;
  private txBytes = 0;
  private consumedMod32 = 0;
  private ackedBytes = 0;

  constructor(url: string, callbacks: PtyClientCallbacks) {
    this.ws = new WebSocket(url);
    this.ws.binaryType = "arraybuffer";

    this.ws.addEventListener("message", (event) => {
      if (!(event.data instanceof ArrayBuffer)) return;
      const frame = decodeFrame(event.data);
      if (frame.type === FrameType.PtyOutput) {
        this.rxBytes += frame.data.byteLength;
        callbacks.onOutput(frame.data);
        this.consumedMod32 = (this.consumedMod32 + frame.data.byteLength) >>> 0;
        this.ackedBytes += frame.data.byteLength;
        if (this.ws.readyState === WebSocket.OPEN) {
          this.ws.send(encodeFlowAck(this.consumedMod32));
        }
        callbacks.onStats?.({
          rxBytes: this.rxBytes,
          txBytes: this.txBytes,
          ackedBytes: this.ackedBytes,
        });
      } else if (frame.type === FrameType.ServerControl) {
        callbacks.onControl(frame.payload);
      }
    });

    this.ws.addEventListener("close", (event) => {
      callbacks.onClose(event.code, event.reason);
    });
  }

  sendInput(data: Uint8Array): void {
    if (this.ws.readyState !== WebSocket.OPEN) return;
    for (
      let offset = 0;
      offset < data.byteLength;
      offset += MAX_STDIN_CHUNK_BYTES
    ) {
      const slice = data.subarray(
        offset,
        Math.min(offset + MAX_STDIN_CHUNK_BYTES, data.byteLength),
      );
      this.ws.send(encodePtyInput(slice));
      this.txBytes += slice.byteLength;
    }
  }

  resize(cols: number, rows: number): void {
    if (this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(encodeResize(cols, rows));
  }

  signal(sig: PosixSignal): void {
    if (this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(encodeClientControl({ type: "signal", signal: sig }));
  }

  close(): void {
    if (
      this.ws.readyState === WebSocket.OPEN ||
      this.ws.readyState === WebSocket.CONNECTING
    ) {
      this.ws.close(1000, "Client closing");
    }
  }
}
