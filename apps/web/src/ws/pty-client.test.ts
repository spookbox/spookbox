import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  type AuthState,
  bootstrapAuthSession,
  extractHashToken,
  resetAuthBootstrapCache,
} from "../api/client.ts";
import { FrameTag, loadProtocolWasmSync, type ProtocolWasm } from "../index.ts";
import {
  buildPtyWsUrl,
  type ControlMessage,
  MAX_INPUT_CHUNK_BYTES,
  PtyWsClient,
} from "./pty-client.ts";

class FakeWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;

  readonly url: string;
  binaryType = "blob";
  readyState = FakeWebSocket.CONNECTING;
  sent: Uint8Array[] = [];

  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;

  constructor(url: string) {
    this.url = url;
  }

  open(): void {
    this.readyState = FakeWebSocket.OPEN;
    this.onopen?.(new Event("open"));
  }

  emitBinary(bytes: Uint8Array): void {
    const copy = bytes.slice();
    this.onmessage?.({ data: copy.buffer } as MessageEvent);
  }

  send(data: Uint8Array): void {
    this.sent.push(new Uint8Array(data));
  }

  close(code = 1000, reason = ""): void {
    this.readyState = FakeWebSocket.CLOSED;
    this.onclose?.({ code, reason } as CloseEvent);
  }
}

function loadProto(): ProtocolWasm {
  const wasmPath = resolve(
    import.meta.dir,
    "../../public/wasm/spookbox-protocol.wasm",
  );
  return loadProtocolWasmSync(readFileSync(wasmPath));
}

describe("PtyWsClient and URL helpers", () => {
  test("extracts #token= cleanly and constructs ws/wss PTY URLs", () => {
    expect(extractHashToken("#token=demo-value")).toBe("demo-value");
    expect(extractHashToken("#foo=1&token=demo-two")).toBe("demo-two");
    expect(extractHashToken("")).toBeNull();
    expect(extractHashToken("#other=1")).toBeNull();

    expect(
      buildPtyWsUrl("sbx-1", false, {
        protocol: "http:",
        host: "127.0.0.1:8080",
      }),
    ).toBe("ws://127.0.0.1:8080/api/v1/sessions/sbx-1/pty?ro=0");
    expect(
      buildPtyWsUrl("sbx-1", true, {
        protocol: "https:",
        host: "spookbox.example.com",
      }),
    ).toBe("wss://spookbox.example.com/api/v1/sessions/sbx-1/pty?ro=1");
  });

  test("filters split OSC 52 clipboard reads, batches FlowAck frames, and enforces read-only", () => {
    const protocol = loadProto();
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    let fakeSocket: FakeWebSocket | null = null;
    const receivedChunks: string[] = [];
    const controls: ControlMessage[] = [];

    const client = new PtyWsClient({
      protocol,
      sessionId: "sbx-test",
      readOnly: false,
      wsUrl: "ws://127.0.0.1:8080/api/v1/sessions/sbx-test/pty?ro=0",
      wsFactory: (url) => {
        fakeSocket = new FakeWebSocket(url);
        return fakeSocket as unknown as WebSocket;
      },
      onOutput: (chunk) => {
        receivedChunks.push(decoder.decode(chunk));
      },
      onControl: (msg) => {
        controls.push(msg);
      },
    });

    client.connect();
    expect(fakeSocket).not.toBeNull();
    const sock = fakeSocket as unknown as FakeWebSocket;
    sock.open();

    // Send an OSC 52 read query split across two output frames + a safe write.
    sock.emitBinary(protocol.encodeOutput(encoder.encode("hi\x1b]52;c;")));
    sock.emitBinary(protocol.encodeOutput(encoder.encode("?\x07ok")));
    expect(receivedChunks.join("")).toBe("hiok");
    expect(client.getTelemetry().osc52BlockedReads).toBe(1);

    // Push 70 KiB so the 64 KiB FlowAck threshold fires.
    const big = new Uint8Array(70 * 1024).fill(0x41);
    sock.emitBinary(protocol.encodeOutput(big));
    const ackFrames = sock.sent.filter((f) => f[0] === FrameTag.FlowAck);
    expect(ackFrames.length).toBe(1);
    const decodedAck = protocol.decodeFrame(ackFrames[0] ?? new Uint8Array());
    expect(decodedAck.ack_bytes).toBeGreaterThanOrEqual(64 * 1024);
    decodedAck.free();

    // Outbound input and resize encode cleanly.
    expect(client.sendInput(encoder.encode("pwd\n"))).toBe(true);
    expect(client.sendResize(120, 40)).toBe(true);
    expect(sock.sent.some((f) => f[0] === FrameTag.Input)).toBe(true);
    expect(sock.sent.some((f) => f[0] === FrameTag.Resize)).toBe(true);

    // Control frames decode cleanly.
    sock.emitBinary(
      protocol.encodeControl(
        JSON.stringify({
          type: "peer_count",
          active_writers: 2,
          observers: 1,
        }),
      ),
    );
    expect(controls).toEqual([
      { type: "peer_count", active_writers: 2, observers: 1 },
    ]);

    client.dispose();

    // Read-only client must never transmit Input or Resize frames.
    let roSocket: FakeWebSocket | null = null;
    const roClient = new PtyWsClient({
      protocol,
      sessionId: "sbx-test",
      readOnly: true,
      wsUrl: "ws://127.0.0.1:8080/api/v1/sessions/sbx-test/pty?ro=1",
      wsFactory: (url) => {
        roSocket = new FakeWebSocket(url);
        return roSocket as unknown as WebSocket;
      },
      onOutput: () => {},
    });
    roClient.connect();
    const roSock = roSocket as unknown as FakeWebSocket;
    roSock.open();
    expect(roClient.sendInput(encoder.encode("ls\n"))).toBe(false);
    expect(roClient.sendResize(100, 30)).toBe(false);
    expect(roSock.sent.length).toBe(0);
    roClient.dispose();
  });

  test("configures FlowAck from small advertised server window to avoid credit stalls", () => {
    const protocol = loadProto();
    let fakeSocket: FakeWebSocket | null = null;

    const client = new PtyWsClient({
      protocol,
      sessionId: "sbx-small-window",
      readOnly: false,
      wsUrl: "ws://127.0.0.1:8080/api/v1/sessions/sbx-small-window/pty?ro=0",
      wsFactory: (url) => {
        fakeSocket = new FakeWebSocket(url);
        return fakeSocket as unknown as WebSocket;
      },
      onOutput: () => {},
    });

    client.connect();
    const sock = fakeSocket as unknown as FakeWebSocket;
    sock.open();

    // Server advertises a 16 KiB flow window (below the 64 KiB default threshold).
    sock.emitBinary(
      protocol.encodeControl(
        JSON.stringify({
          type: "ready",
          session_id: "sbx-small-window",
          read_only: false,
          protocol_version: 1,
          flow_window_bytes: 16 * 1024,
        }),
      ),
    );

    // 8 KiB output (< 16 KiB window, >= 4 KiB threshold) must trigger a FlowAck immediately.
    sock.emitBinary(protocol.encodeOutput(new Uint8Array(8 * 1024).fill(0x61)));
    const ackFrames = sock.sent.filter((f) => f[0] === FrameTag.FlowAck);
    expect(ackFrames.length).toBe(1);
    const decoded = protocol.decodeFrame(ackFrames[0] ?? new Uint8Array());
    expect(decoded.ack_bytes).toBe(8 * 1024);
    decoded.free();

    client.dispose();
  });

  test("splits large terminal pastes into gateway-sized Input frames", () => {
    const protocol = loadProto();
    let fakeSocket: FakeWebSocket | null = null;

    const client = new PtyWsClient({
      protocol,
      sessionId: "sbx-paste",
      readOnly: false,
      wsUrl: "ws://127.0.0.1:8080/api/v1/sessions/sbx-paste/pty?ro=0",
      wsFactory: (url) => {
        fakeSocket = new FakeWebSocket(url);
        return fakeSocket as unknown as WebSocket;
      },
      onOutput: () => {},
    });

    client.connect();
    const sock = fakeSocket as unknown as FakeWebSocket;
    sock.open();

    const pasteLen = 300 * 1024;
    const paste = new Uint8Array(pasteLen);
    for (let i = 0; i < pasteLen; i += 1) {
      paste[i] = i % 251;
    }

    expect(client.sendInput(paste)).toBe(true);
    const inputFrames = sock.sent.filter((f) => f[0] === FrameTag.Input);
    expect(inputFrames.length).toBe(
      Math.ceil(pasteLen / MAX_INPUT_CHUNK_BYTES),
    );

    const reassembled = new Uint8Array(pasteLen);
    let offset = 0;
    for (const raw of inputFrames) {
      expect(raw.byteLength).toBeLessThanOrEqual(256 * 1024);
      const decoded = protocol.decodeFrame(raw);
      expect(decoded.tag).toBe(FrameTag.Input);
      reassembled.set(decoded.payload, offset);
      offset += decoded.payload.byteLength;
      decoded.free();
    }
    expect(offset).toBe(pasteLen);
    expect(reassembled).toEqual(paste);

    client.dispose();
  });

  test("invokes onStreamReset on reconnect before replay frames arrive, not on initial open", () => {
    const protocol = loadProto();
    const sockets: FakeWebSocket[] = [];
    let resetCalls = 0;

    const client = new PtyWsClient({
      protocol,
      sessionId: "sbx-reconnect",
      readOnly: false,
      wsUrl: "ws://127.0.0.1:8080/api/v1/sessions/sbx-reconnect/pty?ro=0",
      wsFactory: (url) => {
        const sock = new FakeWebSocket(url);
        sockets.push(sock);
        return sock as unknown as WebSocket;
      },
      onStreamReset: () => {
        resetCalls += 1;
      },
      onOutput: () => {},
    });

    client.connect();
    expect(sockets.length).toBe(1);
    sockets[0]?.open();
    expect(resetCalls).toBe(0);

    // Trigger manual reconnect and verify reset fires once the reconnected socket opens.
    client.reconnectNow();
    expect(sockets.length).toBe(2);
    expect(resetCalls).toBe(0);
    sockets[1]?.open();
    expect(resetCalls).toBe(1);

    client.dispose();
  });

  test("preserves single-use #token= exchange across React StrictMode effect replay", async () => {
    resetAuthBootstrapCache();
    let currentHash = "#token=demo-once";
    let exchangeCalls = 0;
    let fetchCurrentCalls = 0;
    let resolveExchange: ((state: AuthState) => void) | null = null;

    const deps = {
      getHash: () => currentHash,
      stripHash: () => {
        currentHash = "";
      },
      exchange: (_token: string) => {
        exchangeCalls += 1;
        return new Promise<AuthState>((resolve) => {
          resolveExchange = resolve;
        });
      },
      fetchCurrent: async () => {
        fetchCurrentCalls += 1;
        return null;
      },
    };

    // First StrictMode mount strips #token= and starts the exchange.
    const first = bootstrapAuthSession(deps);
    expect(currentHash).toBe("");
    // Second StrictMode mount runs while exchange is still in-flight and hash is empty.
    const second = bootstrapAuthSession(deps);

    const expected: AuthState = {
      principal_id: "u1",
      display_name: "Demo",
      csrf_token: "csrf-demo",
    };
    const finish = resolveExchange as ((state: AuthState) => void) | null;
    finish?.(expected);

    const [res1, res2] = await Promise.all([first, second]);
    expect(exchangeCalls).toBe(1);
    expect(fetchCurrentCalls).toBe(0);
    expect(res1).toEqual({ auth: expected, error: null });
    expect(res2).toEqual({ auth: expected, error: null });
    resetAuthBootstrapCache();
  });
});
