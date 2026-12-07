import { DEFAULT_FLOW_CONTROL_WINDOW_BYTES, ProtocolError } from "./frames.ts";

export interface FlowControlStats {
  windowBytes: number;
  sentBytesMod32: number;
  ackedBytesMod32: number;
  unackedBytes: number;
  totalSentBytes: number;
  totalAckedBytes: number;
  pauseCount: number;
}

/**
 * Credit-based flow controller using modulo-2^32 cumulative byte counters.
 * Pauses upstream PTY reads whenever unacknowledged bytes reach `windowBytes`.
 */
export class CreditFlowController {
  readonly windowBytes: number;
  private sentMod32 = 0;
  private ackedMod32 = 0;
  private totalSent = 0;
  private totalAcked = 0;
  private pauses = 0;
  private closed = false;
  private waiters: Array<{
    resolve: () => void;
    reject: (err: Error) => void;
  }> = [];

  constructor(windowBytes = DEFAULT_FLOW_CONTROL_WINDOW_BYTES) {
    if (!Number.isInteger(windowBytes) || windowBytes < 1024) {
      throw new ProtocolError(
        "INVALID_WINDOW_SIZE",
        "windowBytes must be an integer >= 1024",
      );
    }
    this.windowBytes = windowBytes;
  }

  get unackedBytes(): number {
    return (this.sentMod32 - this.ackedMod32) >>> 0;
  }

  canSend(): boolean {
    return !this.closed && this.unackedBytes < this.windowBytes;
  }

  availableWindow(): number {
    return Math.max(0, this.windowBytes - this.unackedBytes);
  }

  recordSent(bytes: number): void {
    if (!Number.isInteger(bytes) || bytes < 0) {
      throw new ProtocolError(
        "INVALID_BYTE_COUNT",
        "sent byte count must be a non-negative integer",
      );
    }
    if (bytes === 0) return;
    this.sentMod32 = (this.sentMod32 + bytes) >>> 0;
    this.totalSent += bytes;
  }

  /**
   * Apply a cumulative uint32 ACK from the consumer.
   * Rejects ACKs that claim more bytes than were sent (or rewind backwards).
   */
  recordAck(cumulativeConsumedBytes: number): number {
    const ackU32 = cumulativeConsumedBytes >>> 0;
    const delta = (ackU32 - this.ackedMod32) >>> 0;
    if (delta === 0) {
      return 0;
    }
    const currentUnacked = this.unackedBytes;
    if (delta > currentUnacked) {
      throw new ProtocolError(
        "ACK_EXCEEDS_SENT",
        `FlowAck advanced by ${delta} bytes, exceeding ${currentUnacked} unacknowledged bytes`,
      );
    }
    this.ackedMod32 = ackU32;
    this.totalAcked += delta;
    if (this.canSend()) {
      this.flushWaiters();
    }
    return delta;
  }

  async waitForWindow(signal?: AbortSignal): Promise<void> {
    if (this.closed) {
      throw new ProtocolError("FLOW_CLOSED", "Flow controller is closed");
    }
    if (this.canSend()) {
      return;
    }
    if (signal?.aborted) {
      throw new ProtocolError("FLOW_ABORTED", "Flow wait aborted");
    }
    this.pauses += 1;
    await new Promise<void>((resolve, reject) => {
      const waiter = { resolve, reject };
      const onAbort = () => {
        const index = this.waiters.indexOf(waiter);
        if (index !== -1) {
          this.waiters.splice(index, 1);
        }
        reject(new ProtocolError("FLOW_ABORTED", "Flow wait aborted"));
      };
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }
      this.waiters.push({
        resolve: () => {
          if (signal) {
            signal.removeEventListener("abort", onAbort);
          }
          resolve();
        },
        reject: (err) => {
          if (signal) {
            signal.removeEventListener("abort", onAbort);
          }
          reject(err);
        },
      });
    });
  }

  close(reason = "Flow controller closed"): void {
    if (this.closed) return;
    this.closed = true;
    const pending = this.waiters.splice(0, this.waiters.length);
    const err = new ProtocolError("FLOW_CLOSED", reason);
    for (const waiter of pending) {
      waiter.reject(err);
    }
  }

  stats(): FlowControlStats {
    return {
      windowBytes: this.windowBytes,
      sentBytesMod32: this.sentMod32,
      ackedBytesMod32: this.ackedMod32,
      unackedBytes: this.unackedBytes,
      totalSentBytes: this.totalSent,
      totalAckedBytes: this.totalAcked,
      pauseCount: this.pauses,
    };
  }

  private flushWaiters(): void {
    const pending = this.waiters.splice(0, this.waiters.length);
    for (const waiter of pending) {
      waiter.resolve();
    }
  }
}
