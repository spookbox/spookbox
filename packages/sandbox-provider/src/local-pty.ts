import { dlopen, FFIType } from "bun:ffi";
import {
  closeSync,
  constants,
  openSync,
  readFileSync,
  readlinkSync,
} from "node:fs";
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

interface TcflowBinding {
  readonly tcflow: (fd: number, action: number) => number;
  readonly tcooff: number;
  readonly tcoon: number;
}

let cachedTcflow: TcflowBinding | null | undefined;

function getTcflowBinding(): TcflowBinding | null {
  if (cachedTcflow !== undefined) {
    return cachedTcflow;
  }
  const candidates =
    process.platform === "darwin"
      ? [
          { path: "/usr/lib/libSystem.B.dylib", tcooff: 1, tcoon: 2 },
          { path: "libSystem.B.dylib", tcooff: 1, tcoon: 2 },
        ]
      : process.platform === "linux"
        ? [
            { path: "libc.so.6", tcooff: 0, tcoon: 1 },
            { path: "libc.musl-x86_64.so.1", tcooff: 0, tcoon: 1 },
            { path: "libc.musl-aarch64.so.1", tcooff: 0, tcoon: 1 },
          ]
        : [];

  for (const candidate of candidates) {
    try {
      const lib = dlopen(candidate.path, {
        tcflow: {
          args: [FFIType.i32, FFIType.i32],
          returns: FFIType.i32,
        },
      });
      cachedTcflow = {
        tcflow: lib.symbols.tcflow,
        tcooff: candidate.tcooff,
        tcoon: candidate.tcoon,
      };
      return cachedTcflow;
    } catch {
      // Try next libc path.
    }
  }
  cachedTcflow = null;
  return null;
}

/**
 * Resolves the live PTY slave path for `pid` without caching stale device paths,
 * ensuring flow control never touches a recycled `/dev/pts/*` device.
 */
function resolveLivePtySlavePath(pid: number): string | null {
  if (process.platform === "linux") {
    for (const fdNum of [0, 1, 2]) {
      try {
        const target = readlinkSync(`/proc/${pid}/fd/${fdNum}`);
        if (/^\/dev\/pts\/\d+$/.test(target)) {
          return target;
        }
      } catch {
        // Check next descriptor or fall back to controlling terminal tty_nr.
      }
    }
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
      const closeParen = stat.lastIndexOf(")");
      if (closeParen === -1) return null;
      const fields = stat.slice(closeParen + 2).split(" ");
      // fields[4] = tty_nr (field 7 in proc(5))
      const ttyNr = Number.parseInt(fields[4] ?? "", 10);
      if (!Number.isInteger(ttyNr) || ttyNr <= 0) return null;
      const major = (ttyNr >> 8) & 0xff;
      const minor = (ttyNr & 0xff) | ((ttyNr >> 12) & 0xfff00);
      if (major === 136 && minor >= 0) {
        return `/dev/pts/${minor}`;
      }
    } catch {
      return null;
    }
    return null;
  }

  if (process.platform === "darwin") {
    try {
      const out = Bun.spawnSync(["ps", "-o", "tty=", "-p", String(pid)], {
        stdout: "pipe",
        stderr: "ignore",
      });
      if (out.exitCode !== 0) return null;
      const tty = new TextDecoder().decode(out.stdout).trim();
      if (/^ttys\d+$/.test(tty)) {
        return `/dev/${tty}`;
      }
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Applies kernel-level POSIX TTY output flow control (`tcflow(TCOOFF/TCOON)`)
 * directly on the PTY slave line discipline. Unlike `SIGSTOP`, this never
 * triggers `WIFSTOPPED` in interactive job-control shells (`bash -i`), pauses
 * entire foreground pipelines/grandchildren writing to the PTY, works in raw
 * mode (`-ixon`), and immediately closes the slave descriptor so PTY EOF fires
 * cleanly when the child exits.
 */
function applyTtyOutputFlow(pid: number, action: "pause" | "resume"): boolean {
  const binding = getTcflowBinding();
  if (!binding) return false;
  const slavePath = resolveLivePtySlavePath(pid);
  if (!slavePath) return false;
  let fd: number | null = null;
  try {
    fd = openSync(
      slavePath,
      constants.O_RDWR | constants.O_NOCTTY | constants.O_NONBLOCK,
    );
    return (
      binding.tcflow(
        fd,
        action === "pause" ? binding.tcooff : binding.tcoon,
      ) === 0
    );
  } catch {
    return false;
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors on transient slave fd.
      }
    }
  }
}

interface BoundedQueueCallbacks {
  onPause?: () => boolean;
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
      // Re-engage kernel output flow control in case IXANY restarted output.
      if (this.callbacks.onPause?.() !== false) {
        this.paused = true;
      }
      return;
    }

    const sliceLen = Math.min(chunk.byteLength, remaining);
    const copy = new Uint8Array(sliceLen);
    copy.set(chunk.subarray(0, sliceLen));
    this.chunks.push(copy);
    this.queued += sliceLen;

    if (this.queued >= this.highWaterBytes && !this.paused) {
      if (this.callbacks.onPause?.() !== false) {
        this.paused = true;
      }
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

export interface LocalPtyProviderOptions {
  /** Default shell binary for local PTY sessions (defaults to /bin/bash). */
  defaultShell?: string;
  /** Maximum buffered output bytes before kernel TTY output flow control engages (default 1 MiB). */
  maxQueuedBytes?: number;
}

/**
 * Deterministic local Linux/macOS PTY provider backed by Bun's native PTY support.
 * Bounds queued output memory and propagates kernel-level backpressure via
 * POSIX `tcflow(TCOOFF/TCOON)` when reads stall, pausing entire foreground jobs
 * and pipelines without `SIGSTOP`/`WIFSTOPPED` interference or dropped bytes.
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
    let childExited = false;
    let cols = options.cols;
    let rows = options.rows;
    let closed = false;

    const pauseUpstream = (): boolean => {
      if (closed || childExited || childPid === null) return false;
      return applyTtyOutputFlow(childPid, "pause");
    };

    const resumeUpstream = (): void => {
      if (childExited || childPid === null) return;
      applyTtyOutputFlow(childPid, "resume");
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
      childExited = true;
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
        if (closed || childExited) return;
        if (queue.isPaused) {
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
        if (!childExited) {
          try {
            proc.kill("SIGTERM");
          } catch {
            // Process already exited.
          }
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
