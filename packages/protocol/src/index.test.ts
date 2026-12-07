import { describe, expect, test } from "bun:test";
import {
  CreditFlowController,
  chunkBytes,
  DEFAULT_FLOW_CONTROL_WINDOW_BYTES,
  decodeFrame,
  encodeClientControl,
  encodeFlowAck,
  encodePtyInput,
  encodePtyOutput,
  encodeResize,
  encodeServerControl,
  FrameType,
  MAX_OUTPUT_CHUNK_BYTES,
  MAX_STDIN_CHUNK_BYTES,
  PROTOCOL_VERSION,
  ProtocolError,
} from "./index.ts";

describe("@spookbox/protocol frames", () => {
  test("frame type tags are distinct single-byte identifiers 0x00..0x05", () => {
    const values = Object.values(FrameType);
    expect(values).toEqual([0x00, 0x01, 0x02, 0x03, 0x04, 0x05]);
    expect(PROTOCOL_VERSION).toBe(1);
    expect(DEFAULT_FLOW_CONTROL_WINDOW_BYTES).toBe(262_144);
  });

  test("round-trips PTY output, PTY input, Resize, FlowAck, and control frames", () => {
    const raw = new TextEncoder().encode("héllo 🦀\r\n");

    const outFrame = decodeFrame(encodePtyOutput(raw));
    expect(outFrame.type).toBe(FrameType.PtyOutput);
    if (outFrame.type === FrameType.PtyOutput) {
      expect(outFrame.data).toEqual(raw);
    }

    const inFrame = decodeFrame(encodePtyInput(raw));
    expect(inFrame.type).toBe(FrameType.PtyInput);
    if (inFrame.type === FrameType.PtyInput) {
      expect(inFrame.data).toEqual(raw);
    }

    const resizeFrame = decodeFrame(encodeResize(132, 43));
    expect(resizeFrame).toEqual({
      type: FrameType.Resize,
      cols: 132,
      rows: 43,
    });

    const ackFrame = decodeFrame(encodeFlowAck(0xffff_ff10));
    expect(ackFrame).toEqual({
      type: FrameType.FlowAck,
      consumedBytes: 0xffff_ff10,
    });

    const clientCtrl = decodeFrame(
      encodeClientControl({ type: "signal", signal: "SIGINT" }),
    );
    expect(clientCtrl).toEqual({
      type: FrameType.ClientControl,
      payload: { type: "signal", signal: "SIGINT" },
    });

    const serverCtrl = decodeFrame(
      encodeServerControl({
        type: "ready",
        sessionId: "sess_1",
        provider: "cloud",
        cols: 80,
        rows: 24,
        bootMs: 142,
        sandboxId: "sb_123",
      }),
    );
    expect(serverCtrl).toEqual({
      type: FrameType.ServerControl,
      payload: {
        type: "ready",
        sessionId: "sess_1",
        provider: "cloud",
        cols: 80,
        rows: 24,
        bootMs: 142,
        sandboxId: "sb_123",
      },
    });
  });

  test("rejects oversized stdin, malformed lengths, invalid JSON, and unknown tags", () => {
    expect(() =>
      encodePtyInput(new Uint8Array(MAX_STDIN_CHUNK_BYTES + 1)),
    ).toThrow(ProtocolError);

    const oversizedRaw = new Uint8Array(1 + MAX_STDIN_CHUNK_BYTES + 1);
    oversizedRaw[0] = FrameType.PtyInput;
    expect(() => decodeFrame(oversizedRaw)).toThrow(ProtocolError);

    expect(() => decodeFrame(new Uint8Array([]))).toThrow(ProtocolError);
    expect(() => decodeFrame(new Uint8Array([0x02, 0, 80]))).toThrow(
      ProtocolError,
    );
    expect(() => decodeFrame(new Uint8Array([0x02, 0, 0, 0, 24]))).toThrow(
      ProtocolError,
    );
    expect(() => decodeFrame(new Uint8Array([0x03, 0, 1]))).toThrow(
      ProtocolError,
    );
    expect(() => decodeFrame(new Uint8Array([0x99]))).toThrow(ProtocolError);

    const badClientCtrl = new Uint8Array([
      FrameType.ClientControl,
      ...new TextEncoder().encode('{"type":"signal","signal":"SIGFAKE"}'),
    ]);
    expect(() => decodeFrame(badClientCtrl)).toThrow(ProtocolError);
  });

  test("chunkBytes splits large buffers into <= 16 KiB slices without copying", () => {
    const big = new Uint8Array(MAX_OUTPUT_CHUNK_BYTES * 2 + 123);
    const chunks = [...chunkBytes(big)];
    expect(chunks.map((c) => c.byteLength)).toEqual([
      MAX_OUTPUT_CHUNK_BYTES,
      MAX_OUTPUT_CHUNK_BYTES,
      123,
    ]);
  });
});

describe("CreditFlowController", () => {
  test("pauses when window is exhausted and resumes on FlowAck", async () => {
    const flow = new CreditFlowController(4096);
    flow.recordSent(4096);
    expect(flow.canSend()).toBe(false);
    expect(flow.unackedBytes).toBe(4096);

    let resumed = false;
    const waitPromise = flow.waitForWindow().then(() => {
      resumed = true;
    });

    await Promise.resolve();
    expect(resumed).toBe(false);
    expect(flow.stats().pauseCount).toBe(1);

    flow.recordAck(2048);
    await waitPromise;
    expect(resumed).toBe(true);
    expect(flow.canSend()).toBe(true);
    expect(flow.unackedBytes).toBe(2048);
  });

  test("handles uint32 wraparound cleanly and rejects forged ACKs ahead of sent bytes", () => {
    const flow = new CreditFlowController(4096);
    // Advance close to 2^32 boundary in large chunks
    const nearWrap = 0xffff_f800;
    flow.recordSent(nearWrap);
    flow.recordAck(nearWrap);
    expect(flow.unackedBytes).toBe(0);

    // Cross the 2^32 wrap boundary
    flow.recordSent(4096);
    expect(flow.unackedBytes).toBe(4096);
    expect(flow.stats().sentBytesMod32).toBe(2048);

    flow.recordAck(1024);
    expect(flow.unackedBytes).toBe(1024);

    // Forged ACK claiming more bytes than sent must throw
    expect(() => flow.recordAck(4096)).toThrow(ProtocolError);
  });
});
