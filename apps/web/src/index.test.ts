import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { loadProtocolWasmSync } from "./index.ts";

describe("spookbox-protocol-wasm", () => {
  test("exports protocol constants and frame tag validation matching Rust", () => {
    const wasmPath = resolve(
      import.meta.dir,
      "../public/wasm/spookbox-protocol.wasm",
    );
    const wasmBytes = readFileSync(wasmPath);
    const proto = loadProtocolWasmSync(wasmBytes);

    expect(proto.version).toBe(1);
    expect(proto.defaultFlowWindowBytes).toBe(256 * 1024);
    for (let tag = 0x00; tag <= 0x05; tag += 1) {
      expect(proto.isValidFrameTag(tag)).toBe(true);
    }
    expect(proto.isValidFrameTag(0x06)).toBe(false);
    expect(proto.isValidFrameTag(0xff)).toBe(false);
  });
});
