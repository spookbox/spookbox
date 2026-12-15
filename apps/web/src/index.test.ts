import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { FrameTag, loadProtocolWasmSync, type ProtocolWasm } from "./index.ts";

function loadProto(): ProtocolWasm {
  const wasmPath = resolve(
    import.meta.dir,
    "../public/wasm/spookbox-protocol.wasm",
  );
  return loadProtocolWasmSync(readFileSync(wasmPath));
}

describe("spookbox-protocol-wasm", () => {
  test("exports protocol constants and frame tag validation matching Rust", () => {
    const proto = loadProto();

    expect(proto.version).toBe(1);
    expect(proto.defaultFlowWindowBytes).toBe(256 * 1024);
    expect(proto.defaultAckThresholdBytes).toBe(64 * 1024);
    for (let tag = 0x00; tag <= 0x05; tag += 1) {
      expect(proto.isValidFrameTag(tag)).toBe(true);
    }
    expect(proto.isValidFrameTag(0x06)).toBe(false);
    expect(proto.isValidFrameTag(0xff)).toBe(false);
  });

  test("round-trips 0x00-0x05 binary frames with byte-identical wire layout", () => {
    const proto = loadProto();
    const encoder = new TextEncoder();

    const outputBytes = proto.encodeOutput(encoder.encode("hello\r\n"));
    expect(outputBytes[0]).toBe(FrameTag.Output);
    const decodedOut = proto.decodeFrame(outputBytes);
    expect(decodedOut.tag).toBe(FrameTag.Output);
    expect(new TextDecoder().decode(decodedOut.payload)).toBe("hello\r\n");
    decodedOut.free();

    const inputBytes = proto.encodeInput(encoder.encode("ls\n"));
    const decodedIn = proto.decodeFrame(inputBytes);
    expect(decodedIn.tag).toBe(FrameTag.Input);
    expect(new TextDecoder().decode(decodedIn.payload)).toBe("ls\n");
    decodedIn.free();

    const resizeBytes = proto.encodeResize(0x0102, 0x0304);
    expect(Array.from(resizeBytes)).toEqual([0x02, 0x01, 0x02, 0x03, 0x04]);
    const decodedResize = proto.decodeFrame(resizeBytes);
    expect(decodedResize.tag).toBe(FrameTag.Resize);
    expect(decodedResize.cols).toBe(0x0102);
    expect(decodedResize.rows).toBe(0x0304);
    decodedResize.free();

    const ackBytes = proto.encodeFlowAck(0x0004_0000);
    expect(Array.from(ackBytes)).toEqual([0x03, 0x00, 0x04, 0x00, 0x00]);
    const decodedAck = proto.decodeFrame(ackBytes);
    expect(decodedAck.tag).toBe(FrameTag.FlowAck);
    expect(decodedAck.ack_bytes).toBe(262_144);
    decodedAck.free();

    const sigBytes = proto.encodeSignal(2);
    expect(Array.from(sigBytes)).toEqual([0x04, 0x02]);
    const decodedSig = proto.decodeFrame(sigBytes);
    expect(decodedSig.tag).toBe(FrameTag.Signal);
    expect(decodedSig.signal).toBe(2);
    decodedSig.free();

    const ctrlJson = JSON.stringify({
      type: "ready",
      session_id: "sess_1",
      read_only: false,
      protocol_version: 1,
      flow_window_bytes: 262_144,
    });
    const ctrlBytes = proto.encodeControl(ctrlJson);
    expect(ctrlBytes[0]).toBe(FrameTag.Control);
    const decodedCtrl = proto.decodeFrame(ctrlBytes);
    expect(decodedCtrl.tag).toBe(FrameTag.Control);
    expect(JSON.parse(decodedCtrl.control_json ?? "{}")).toEqual(
      JSON.parse(ctrlJson),
    );
    decodedCtrl.free();

    expect(() => proto.decodeFrame(new Uint8Array())).toThrow();
    expect(() => proto.encodeResize(0, 24)).toThrow();
    expect(() => proto.encodeFlowAck(0)).toThrow();
    expect(() => proto.encodeSignal(99)).toThrow();
  });

  test("enforces FlowAck backpressure credit pause, resume, and receiver batching", () => {
    const proto = loadProto();
    const sender = proto.createSenderFlowControl();
    const receiver = proto.createReceiverFlowControl();

    try {
      expect(sender.take_credits(200_000)).toBe(200_000);
      expect(sender.is_paused).toBe(false);
      expect(sender.take_credits(100_000)).toBe(62_144);
      expect(sender.is_paused).toBe(true);
      expect(sender.pause_count).toBe(1n);

      expect(receiver.on_received(30_000)).toBeUndefined();
      expect(receiver.on_received(40_000)).toBe(70_000);
      expect(sender.apply_ack(70_000)).toBe(true);
      expect(sender.is_paused).toBe(false);
      expect(sender.available_credits).toBe(70_000);
    } finally {
      sender.free();
      receiver.free();
    }
  });

  test("blocks OSC 52 clipboard read queries split 1 byte at a time while preserving writes", () => {
    const proto = loadProto();
    const filter = proto.createOsc52Filter();
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();

    try {
      const stream =
        "pre\x1b]52;c;?\x07mid\x1b]52;p;?\x1b\\write\x1b]52;c;aGVsbG8=\x07post\u201d";
      const bytes = encoder.encode(stream);
      const chunks: Uint8Array[] = [];

      for (let i = 0; i < bytes.length; i += 1) {
        const piece = filter.filter_chunk(bytes.subarray(i, i + 1));
        if (piece.length > 0) {
          chunks.push(piece);
        }
      }
      const tail = filter.flush();
      if (tail.length > 0) {
        chunks.push(tail);
      }

      const merged = new Uint8Array(
        chunks.reduce((acc, item) => acc + item.length, 0),
      );
      let offset = 0;
      for (const item of chunks) {
        merged.set(item, offset);
        offset += item.length;
      }

      expect(decoder.decode(merged)).toBe(
        "premidwrite\x1b]52;c;aGVsbG8=\x07post\u201d",
      );
      expect(filter.blocked_reads).toBe(2n);
    } finally {
      filter.free();
    }
  });

  test("validates CreateSessionRequest JSON and rejects embedded git credentials", () => {
    const proto = loadProto();
    const valid = proto.validateCreateSessionRequest(
      JSON.stringify({
        template_id: "shell",
        workspace: {
          kind: "git_clone",
          url: "https://github.com/spookbox/spookbox.git",
          git_ref: "main",
        },
      }),
    );
    expect(JSON.parse(valid).template_id).toBe("shell");

    expect(() =>
      proto.validateCreateSessionRequest(
        JSON.stringify({
          template_id: "shell",
          workspace: {
            kind: "git_clone",
            url: "https://user:secret@github.com/spookbox/spookbox.git",
          },
        }),
      ),
    ).toThrow();
  });
});
