import { readFileSync } from "node:fs";
import { POSIX_SIGNAL_NUMBERS, type PosixSignal } from "@spookbox/protocol";
import type {
  PtyOpenOptions,
  PtySession,
  SandboxCreateOptions,
  SandboxHandle,
  SandboxProvider,
} from "./types.ts";

const DEFAULT_MAX_QUEUED_BYTES = 1024 * 1024; // 1 MiB ceiling (aligned with EXEC_IO_SPEC)
const DEFAULT_HIGH_WATER_BYTES = 256 * 1024;
const DEFAULT_LOW_WATER_BYTES = 64 * 1024;

interface BoundedQueueCallbacks {
  onPause?: () => void;
  onResume?: () => void;
}

class BoundedChunkQueue {
  private readonly chunks: Uint8Array[] = [];
  private readonly maxQueuedBytes: number;
  private readonly highWaterBytes: number;
  private readonly lowWaterBytes: number;
  private readonly callbacks: BoundedQueueCallbacks;
  private queued = 0;
  private paused = false;
  private closed = false;
  private waiter: ((chunk: Uint8Array | null) => void) | null = null;

  constructor(
    maxQueuedBytes = DEFAULT_MAX_QUEUED_BYTES,
    highWaterBytes = DEFAULT_HIGH_WATER_BYTES,
    lowWaterBytes = DEFAULT_LOW_WATER_BYTES,
    callbacks: BoundedQueueCallbacks = {},
  ) {
    this.maxQueuedBytes = maxQueuedBytes;
    this.highWaterBytes = highWaterBytes;
    this.lowWaterBytes = lowWaterBytes;
    this.callbacks = callbacks;
  }

  get queuedBytes(): number {
    return this.queued;
  }

  get isPaused(): boolean {
    return this.paused;
  }

  push(chunk: Uint8Array): void {
    if (this.closed || chunk.byteLength === 0) return;

    if (this.waiter) {
      const copy = new Uint8Array(chunk.byteLength);
      copy.set(chunk);
      const resolve = this.waiter;
      this.waiter = null;
      resolve(copy);
      return;
    }

    const remaining = this.maxQueuedBytes - this.queued;
    if (remaining <= 0) {
      // Re-signal pause in case a new foreground PGID started producing bytes.
      this.paused = true;
      this.callbacks.onPause?.();
      return;
    }

    const sliceLen = Math.min(chunk.byteLength, remaining);
    const copy = new Uint8Array(sliceLen);
    copy.set(chunk.subarray(0, sliceLen));
    this.chunks.push(copy);
    this.queued += sliceLen;

    if (this.queued >= this.highWaterBytes) {
      this.paused = true;
      this.callbacks.onPause?.();
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.ensureResumed();
    if (this.waiter) {
      const resolve = this.waiter;
      this.waiter = null;
      resolve(null);
    }
  }

  async next(): Promise<Uint8Array | null> {
    const queued = this.chunks.shift();
    if (queued !== undefined) {
      this.queued -= queued.byteLength;
      if (this.paused && this.queued <= this.lowWaterBytes) {
        this.ensureResumed();
      }
      return queued;
    }
    if (this.closed) {
      return null;
    }
    if (this.paused) {
      this.ensureResumed();
    }
    return await new Promise<Uint8Array | null>((resolve) => {
      this.waiter = resolve;
    });
  }

  private ensureResumed(): void {
    if (!this.paused) return;
    this.paused = false;
    this.callbacks.onResume?.();
  }
}

/**
 * Reads the PTY's controlling foreground process group ID (`tpgid`) from
 * Linux `/proc/<pid>/stat` (field 8), enabling pause/resume of interactive
 * bash foreground jobs whose PGID differs from the shell leader's PID.
 */
function readForegroundPgid(shellPid: number): number | null {
  try {
    const stat = readFileSync(`/proc/${shellPid}/stat`, "utf8");
    const closeParen = stat.lastIndexOf(")");
    if (closeParen === -1) return null;
    const fields = stat.slice(closeParen + 2).split(" ");
    // fields[0]=state(3), [1]=ppid(4), [2]=pgrp(5), [3]=session(6), [4]=tty_nr(7), [5]=tpgid(8)
    const tpgid = Number.parseInt(fields[5] ?? "", 10);
    return Number.isInteger(tpgid) && tpgid > 0 ? tpgid : null;
  } catch {
    return null;
  }
}

function signalProcessGroup(pgid: number, signal: NodeJS.Signals): void {
  try {
    process.kill(-pgid, signal);
  } catch {
    try {
      process.kill(pgid, signal);
    } catch {
      // Process group already exited.
    }
  }
}

export interface LocalPtyProviderOptions {
  /** Default shell binary for local PTY sessions (defaults to /bin/bash). */
  defaultShell?: string;
  /** Maximum buffered output bytes before upstream SIGSTOP backpressure engages (default 1 MiB). */
  maxQueuedBytes?: number;
}

/**
 * Deterministic local Linux/macOS PTY provider backed by Bun's native PTY support.
 * Bounds queued output memory and propagates SIGSTOP/SIGCONT to both the PTY
 * foreground job process group (`tpgid`) and the shell leader when reads stall.
 */
export class LocalPtyProvider implements SandboxProvider {
  readonly kind = "local-pty";
  private readonly defaultShell: string;
  private readonly maxQueuedBytes: number;
  private readonly sandboxes = new Map<
    string,
    { id: string; name: string; sessions: Set<PtySession> }
  >();

  constructor(options: LocalPtyProviderOptions = {}) {
    this.defaultShell = options.defaultShell ?? "/bin/bash";
    this.maxQueuedBytes = options.maxQueuedBytes ?? DEFAULT_MAX_QUEUED_BYTES;
  }

  async createSandbox(
    options: SandboxCreateOptions = {},
  ): Promise<SandboxHandle> {
    const startedAt = performance.now();
    const id = `local_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const name = options.name ?? id;
    this.sandboxes.set(id, { id, name, sessions: new Set() });
    const bootMs = Math.max(0, Math.round(performance.now() - startedAt));
    return { id, name, provider: this.kind, bootMs };
  }

  async openPty(
    sandboxId: string,
    options: PtyOpenOptions,
  ): Promise<PtySession> {
    const sandbox = this.sandboxes.get(sandboxId);
    if (!sandbox) {
      throw new Error(`Local PTY sandbox not found: ${sandboxId}`);
    }

    const command = options.command ?? this.defaultShell;
    const args = options.args ?? [];
    const highWater = Math.max(
      1024,
      Math.min(DEFAULT_HIGH_WATER_BYTES, Math.floor(this.maxQueuedBytes / 4)),
    );
    const lowWater = Math.max(512, Math.floor(highWater / 4));
    let childPid: number | null = null;
    const pausedPgids = new Set<number>();
    let cols = options.cols;
    let rows = options.rows;
    let closed = false;

    const pauseUpstream = () => {
      if (closed || childPid === null) return;
      const targets = new Set<number>([childPid]);
      const fgPgid = readForegroundPgid(childPid);
      if (fgPgid !== null) {
        targets.add(fgPgid);
      }
      for (const pgid of targets) {
        if (!pausedPgids.has(pgid)) {
          pausedPgids.add(pgid);
          signalProcessGroup(pgid, "SIGSTOP");
        }
      }
    };

    const resumeUpstream = () => {
      if (childPid !== null) {
        const fgPgid = readForegroundPgid(childPid);
        if (fgPgid !== null) {
          pausedPgids.add(fgPgid);
        }
        pausedPgids.add(childPid);
      }
      for (const pgid of pausedPgids) {
        signalProcessGroup(pgid, "SIGCONT");
      }
      pausedPgids.clear();
    };

    const queue = new BoundedChunkQueue(
      this.maxQueuedBytes,
      highWater,
      lowWater,
      {
        onPause: pauseUpstream,
        onResume: resumeUpstream,
      },
    );

    const proc = Bun.spawn([command, ...args], {
      cwd: options.cwd ?? process.cwd(),
      env: {
        PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
        HOME: process.env.HOME ?? "/tmp",
        TERM: "xterm-256color",
        COLORTERM: "truecolor",
        LANG: "C.UTF-8",
        ...options.env,
      },
      terminal: {
        cols,
        rows,
        data(_terminal, data) {
          queue.push(data);
        },
        exit() {
          queue.close();
        },
      },
    });
    childPid = proc.pid;
    if (queue.isPaused) {
      pauseUpstream();
    }

    const exited = proc.exited.then((code) => {
      queue.close();
      return code;
    });

    const sessionId = `pty_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const session: PtySession = {
      id: sessionId,
      get cols() {
        return cols;
      },
      get rows() {
        return rows;
      },
      read: () => queue.next(),
      async writeStdin(data: Uint8Array): Promise<void> {
        if (closed || !proc.terminal) return;
        proc.terminal.write(data);
      },
      async resize(nextCols: number, nextRows: number): Promise<void> {
        if (closed || !proc.terminal) return;
        cols = nextCols;
        rows = nextRows;
        proc.terminal.resize(nextCols, nextRows);
      },
      async signal(sig: PosixSignal): Promise<void> {
        if (closed) return;
        if (pausedPgids.size > 0 || queue.isPaused) {
          resumeUpstream();
        }
        if (sig === "SIGINT" && proc.terminal) {
          proc.terminal.write(new Uint8Array([0x03]));
          return;
        }
        proc.kill(POSIX_SIGNAL_NUMBERS[sig]);
      },
      exited,
      async close(): Promise<void> {
        if (closed) return;
        closed = true;
        queue.close();
        resumeUpstream();
        try {
          proc.terminal?.close();
        } catch {
          // Ignore already-closed terminal descriptor.
        }
        if (childPid !== null) {
          const fgPgid = readForegroundPgid(childPid);
          if (fgPgid !== null && fgPgid !== childPid) {
            signalProcessGroup(fgPgid, "SIGTERM");
          }
        }
        try {
          proc.kill("SIGTERM");
        } catch {
          // Process already exited.
        }
        sandbox.sessions.delete(session);
      },
    };

    sandbox.sessions.add(session);
    return session;
  }

  async stopAndRemove(sandboxId: string): Promise<void> {
    const sandbox = this.sandboxes.get(sandboxId);
    if (!sandbox) return;
    await Promise.all([...sandbox.sessions].map((session) => session.close()));
    this.sandboxes.delete(sandboxId);
  }
}
