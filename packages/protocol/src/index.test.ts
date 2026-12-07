import { describe, expect, test } from "bun:test";
import {
  DEFAULT_FLOW_CONTROL_WINDOW_BYTES,
  FrameType,
  MAX_OUTPUT_CHUNK_BYTES,
  MAX_STDIN_CHUNK_BYTES,
  PROTOCOL_VERSION,
} from "./index.ts";

describe("@spookbox/protocol constants", () => {
  test("frame type tags are distinct single-byte identifiers 0x00..0x05", () => {
    const values = Object.values(FrameType);
    expect(values).toEqual([0x00, 0x01, 0x02, 0x03, 0x04, 0x05]);
    expect(new Set(values).size).toBe(values.length);
    expect(PROTOCOL_VERSION).toBe(1);
  });

  test("chunk limits fit comfortably inside the credit flow-control window", () => {
    expect(MAX_STDIN_CHUNK_BYTES).toBe(16_384);
    expect(MAX_OUTPUT_CHUNK_BYTES).toBe(16_384);
    expect(DEFAULT_FLOW_CONTROL_WINDOW_BYTES).toBe(262_144);
    expect(DEFAULT_FLOW_CONTROL_WINDOW_BYTES).toBeGreaterThanOrEqual(
      MAX_OUTPUT_CHUNK_BYTES * 8,
    );
  });
});
