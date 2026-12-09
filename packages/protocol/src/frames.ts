import { z } from "zod";

export const PROTOCOL_VERSION = 1 as const;

/** 1-byte frame type tags for the binary WebSocket PTY protocol. */
export const FrameType = {
  PtyOutput: 0x00,
  PtyInput: 0x01,
  Resize: 0x02,
  FlowAck: 0x03,
  ClientControl: 0x04,
  ServerControl: 0x05,
} as const;

export type FrameTypeCode = (typeof FrameType)[keyof typeof FrameType];

/** Maximum stdin bytes accepted in a single client frame (aligned with microsandbox EXEC_IO_SPEC). */
export const MAX_STDIN_CHUNK_BYTES = 16 * 1024;

/** Maximum PTY output bytes emitted per server frame. */
export const MAX_OUTPUT_CHUNK_BYTES = 16 * 1024;

/** Maximum UTF-8 JSON payload size for client/server control frames. */
export const MAX_CONTROL_FRAME_BYTES = 4 * 1024;

/** Unacknowledged output window before the gateway pauses upstream reads. */
export const DEFAULT_FLOW_CONTROL_WINDOW_BYTES = 256 * 1024;

export const PosixSignalSchema = z.enum([
  "SIGINT",
  "SIGTERM",
  "SIGHUP",
  "SIGKILL",
]);
export type PosixSignal = z.infer<typeof PosixSignalSchema>;

export const POSIX_SIGNAL_NUMBERS: Readonly<Record<PosixSignal, number>> = {
  SIGHUP: 1,
  SIGINT: 2,
  SIGKILL: 9,
  SIGTERM: 15,
};

export const ClientControlSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("signal"),
    signal: PosixSignalSchema,
  }),
  z.object({
    type: z.literal("detach"),
  }),
  z.object({
    type: z.literal("kill"),
  }),
]);
export type ClientControlMessage = z.infer<typeof ClientControlSchema>;

export const ServerControlSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("ready"),
    sessionId: z.string().min(1).max(128),
    provider: z.string().min(1).max(64),
    cols: z.number().int().min(1).max(65535),
    rows: z.number().int().min(1).max(65535),
    bootMs: z.number().nonnegative(),
    sandboxId: z.string().min(1).max(128).optional(),
  }),
  z.object({
    type: z.literal("exit"),
    code: z.number().int(),
  }),
  z.object({
    type: z.literal("gap"),
    droppedBytes: z.number().int().nonnegative(),
    reason: z.string().min(1).max(256),
  }),
  z.object({
    type: z.literal("error"),
    code: z.string().min(1).max(64),
    message: z.string().min(1).max(512),
  }),
]);
export type ServerControlMessage = z.infer<typeof ServerControlSchema>;

export type ProtocolFrame =
  | { type: typeof FrameType.PtyOutput; data: Uint8Array }
  | { type: typeof FrameType.PtyInput; data: Uint8Array }
  | { type: typeof FrameType.Resize; cols: number; rows: number }
  | { type: typeof FrameType.FlowAck; consumedBytes: number }
  | { type: typeof FrameType.ClientControl; payload: ClientControlMessage }
  | { type: typeof FrameType.ServerControl; payload: ServerControlMessage };

export class ProtocolError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ProtocolError";
    this.code = code;
  }
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function assertUint16Dimension(value: number, label: string): number {
  if (!Number.isInteger(value) || value < 1 || value > 0xffff) {
    throw new ProtocolError(
      "INVALID_DIMENSION",
      `${label} must be an integer in 1..65535`,
    );
  }
  return value;
}

export function encodePtyOutput(data: Uint8Array): Uint8Array<ArrayBuffer> {
  if (data.byteLength > MAX_OUTPUT_CHUNK_BYTES) {
    throw new ProtocolError(
      "OUTPUT_CHUNK_TOO_LARGE",
      `PTY output frame exceeds ${MAX_OUTPUT_CHUNK_BYTES} bytes`,
    );
  }
  const frame = new Uint8Array(1 + data.byteLength);
  frame[0] = FrameType.PtyOutput;
  frame.set(data, 1);
  return frame;
}

export function encodePtyInput(data: Uint8Array): Uint8Array<ArrayBuffer> {
  if (data.byteLength > MAX_STDIN_CHUNK_BYTES) {
    throw new ProtocolError(
      "INPUT_CHUNK_TOO_LARGE",
      `PTY input frame exceeds ${MAX_STDIN_CHUNK_BYTES} bytes`,
    );
  }
  const frame = new Uint8Array(1 + data.byteLength);
  frame[0] = FrameType.PtyInput;
  frame.set(data, 1);
  return frame;
}

export function encodeResize(
  cols: number,
  rows: number,
): Uint8Array<ArrayBuffer> {
  const validCols = assertUint16Dimension(cols, "cols");
  const validRows = assertUint16Dimension(rows, "rows");
  const frame = new Uint8Array(5);
  const view = new DataView(frame.buffer);
  frame[0] = FrameType.Resize;
  view.setUint16(1, validCols, false);
  view.setUint16(3, validRows, false);
  return frame;
}

export function encodeFlowAck(consumedBytes: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(consumedBytes) || consumedBytes < 0) {
    throw new ProtocolError(
      "INVALID_FLOW_ACK",
      "consumedBytes must be a non-negative integer",
    );
  }
  const frame = new Uint8Array(5);
  const view = new DataView(frame.buffer);
  frame[0] = FrameType.FlowAck;
  view.setUint32(1, consumedBytes >>> 0, false);
  return frame;
}

export function encodeClientControl(
  message: ClientControlMessage,
): Uint8Array<ArrayBuffer> {
  const parsed = ClientControlSchema.parse(message);
  const encoded = textEncoder.encode(JSON.stringify(parsed));
  if (encoded.byteLength > MAX_CONTROL_FRAME_BYTES) {
    throw new ProtocolError(
      "CONTROL_FRAME_TOO_LARGE",
      `Client control frame exceeds ${MAX_CONTROL_FRAME_BYTES} bytes`,
    );
  }
  const frame = new Uint8Array(1 + encoded.byteLength);
  frame[0] = FrameType.ClientControl;
  frame.set(encoded, 1);
  return frame;
}

export function encodeServerControl(
  message: ServerControlMessage,
): Uint8Array<ArrayBuffer> {
  const parsed = ServerControlSchema.parse(message);
  const encoded = textEncoder.encode(JSON.stringify(parsed));
  if (encoded.byteLength > MAX_CONTROL_FRAME_BYTES) {
    throw new ProtocolError(
      "CONTROL_FRAME_TOO_LARGE",
      `Server control frame exceeds ${MAX_CONTROL_FRAME_BYTES} bytes`,
    );
  }
  const frame = new Uint8Array(1 + encoded.byteLength);
  frame[0] = FrameType.ServerControl;
  frame.set(encoded, 1);
  return frame;
}

export function decodeFrame(raw: Uint8Array | ArrayBuffer): ProtocolFrame {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  if (bytes.byteLength === 0) {
    throw new ProtocolError("EMPTY_FRAME", "Binary frame cannot be empty");
  }

  const tag = bytes[0];
  const body = bytes.subarray(1);

  switch (tag) {
    case FrameType.PtyOutput:
      if (body.byteLength > MAX_OUTPUT_CHUNK_BYTES) {
        throw new ProtocolError(
          "OUTPUT_CHUNK_TOO_LARGE",
          `PTY output frame exceeds ${MAX_OUTPUT_CHUNK_BYTES} bytes`,
        );
      }
      return { type: FrameType.PtyOutput, data: body };

    case FrameType.PtyInput:
      if (body.byteLength > MAX_STDIN_CHUNK_BYTES) {
        throw new ProtocolError(
          "INPUT_CHUNK_TOO_LARGE",
          `PTY input frame exceeds ${MAX_STDIN_CHUNK_BYTES} bytes`,
        );
      }
      return { type: FrameType.PtyInput, data: body };

    case FrameType.Resize: {
      if (body.byteLength !== 4) {
        throw new ProtocolError(
          "INVALID_RESIZE_LENGTH",
          `Resize frame must be 5 bytes, got ${bytes.byteLength}`,
        );
      }
      const view = new DataView(
        bytes.buffer,
        bytes.byteOffset + 1,
        body.byteLength,
      );
      const cols = assertUint16Dimension(view.getUint16(0, false), "cols");
      const rows = assertUint16Dimension(view.getUint16(2, false), "rows");
      return { type: FrameType.Resize, cols, rows };
    }

    case FrameType.FlowAck: {
      if (body.byteLength !== 4) {
        throw new ProtocolError(
          "INVALID_FLOW_ACK_LENGTH",
          `FlowAck frame must be 5 bytes, got ${bytes.byteLength}`,
        );
      }
      const view = new DataView(
        bytes.buffer,
        bytes.byteOffset + 1,
        body.byteLength,
      );
      return {
        type: FrameType.FlowAck,
        consumedBytes: view.getUint32(0, false),
      };
    }

    case FrameType.ClientControl: {
      const json = decodeControlJson(body);
      const result = ClientControlSchema.safeParse(json);
      if (!result.success) {
        throw new ProtocolError(
          "INVALID_CLIENT_CONTROL",
          result.error.issues.map((issue) => issue.message).join("; "),
        );
      }
      return { type: FrameType.ClientControl, payload: result.data };
    }

    case FrameType.ServerControl: {
      const json = decodeControlJson(body);
      const result = ServerControlSchema.safeParse(json);
      if (!result.success) {
        throw new ProtocolError(
          "INVALID_SERVER_CONTROL",
          result.error.issues.map((issue) => issue.message).join("; "),
        );
      }
      return { type: FrameType.ServerControl, payload: result.data };
    }

    default:
      throw new ProtocolError(
        "UNKNOWN_FRAME_TYPE",
        `Unknown binary frame tag 0x${(tag ?? 0).toString(16).padStart(2, "0")}`,
      );
  }
}

function decodeControlJson(body: Uint8Array): unknown {
  if (body.byteLength === 0 || body.byteLength > MAX_CONTROL_FRAME_BYTES) {
    throw new ProtocolError(
      "INVALID_CONTROL_SIZE",
      `Control frame payload must be 1..${MAX_CONTROL_FRAME_BYTES} bytes`,
    );
  }
  let text: string;
  try {
    text = textDecoder.decode(body);
  } catch {
    throw new ProtocolError("INVALID_UTF8", "Control frame is not valid UTF-8");
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new ProtocolError("INVALID_JSON", "Control frame is not valid JSON");
  }
}

export function* chunkBytes(
  data: Uint8Array,
  maxChunkSize = MAX_OUTPUT_CHUNK_BYTES,
): Generator<Uint8Array> {
  if (maxChunkSize < 1) {
    throw new ProtocolError(
      "INVALID_CHUNK_SIZE",
      "maxChunkSize must be at least 1",
    );
  }
  if (data.byteLength === 0) {
    return;
  }
  for (let offset = 0; offset < data.byteLength; offset += maxChunkSize) {
    yield data.subarray(
      offset,
      Math.min(offset + maxChunkSize, data.byteLength),
    );
  }
}
