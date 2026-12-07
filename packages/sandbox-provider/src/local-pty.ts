import { POSIX_SIGNAL_NUMBERS, type PosixSignal } from "@spookbox/protocol";
import type {
  PtyOpenOptions,
  PtySession,
  SandboxCreateOptions,
  SandboxHandle,
  SandboxProvider,
} from "./types.ts";

class AsyncChunkQueue {
  private readonly chunks: Uint8Array[] = [];
  private closed = false;
  private waiter: ((chunk: Uint8Array | null) => void) | null = null;

  push(chunk: Uint8Array): void {
    if (this.closed || chunk.byteLength === 0) return;
    const copy = new Uint8Array(chunk.byteLength);
    copy.set(chunk);
    if (this.waiter) {
      const resolve = this.waiter;
      this.waiter = null;
      resolve(copy);
      return;
    }
    this.chunks.push(copy);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.waiter) {
      const resolve = this.waiter;
      this.waiter = null;
      resolve(null);
    }
  }

  async next(): Promise<Uint8Array | null> {
    const queued = this.chunks.shift();
    if (queued !== undefined) {
      return queued;
    }
    if (this.closed) {
      return null;
    }
    return await new Promise<Uint8Array | null>((resolve) => {
      this.waiter = resolve;
    });
  }
}

export interface LocalPtyProviderOptions {
  /** Default shell binary for local PTY sessions (defaults to /bin/sh or /bin/bash). */
  defaultShell?: string;
}

/**
 * Deterministic local Linux/macOS PTY provider backed by Bun's native PTY support.
 * Used for offline Phase 0 validation, CI E2E tests, and environments without /dev/kvm.
 */
export class LocalPtyProvider implements SandboxProvider {
  readonly kind = "local-pty";
  private readonly defaultShell: string;
  private readonly sandboxes = new Map<
    string,
    { id: string; name: string; sessions: Set<PtySession> }
  >();

  constructor(options: LocalPtyProviderOptions = {}) {
    this.defaultShell = options.defaultShell ?? "/bin/bash";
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
    const queue = new AsyncChunkQueue();
    let cols = options.cols;
    let rows = options.rows;
    let closed = false;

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
        if (sig === "SIGINT" && proc.terminal) {
          // Deliver Ctrl-C through the PTY line discipline so foreground jobs receive SIGINT.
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
        try {
          proc.terminal?.close();
        } catch {
          // Ignore already-closed terminal descriptor.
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
