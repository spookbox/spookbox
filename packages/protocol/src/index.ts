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

/** Unacknowledged output window before the gateway pauses upstream reads. */
export const DEFAULT_FLOW_CONTROL_WINDOW_BYTES = 256 * 1024;
