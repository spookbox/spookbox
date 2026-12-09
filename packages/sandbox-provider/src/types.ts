import type { PosixSignal } from "@spookbox/protocol";

export interface SandboxProgressEvent {
  readonly stage: "runtime" | "image" | "startup" | "ready";
  readonly message: string;
  readonly completedBytes?: number;
  readonly totalBytes?: number | null;
}

export interface SandboxCreateOptions {
  /** OCI image reference (for microsandbox providers). Defaults to "alpine:latest". */
  image?: string;
  /** Optional explicit sandbox name; auto-generated when omitted. */
  name?: string;
  /** vCPU count (default 1). */
  vcpus?: number;
  /** Guest RAM in MiB (default 512). */
  memoryMib?: number;
  /** Writable disk size in MiB (optional). */
  diskSizeMib?: number;
  /** Hard lifetime ceiling in seconds (default 900s for POC safety). */
  maxDurationSecs?: number;
  /** Idle timeout in seconds (default 600s for POC safety). */
  idleTimeoutSecs?: number;
  /** Ephemeral cleanup on termination (default true). */
  ephemeral?: boolean;
  /** Cloud compute class when supported. */
  computeType?: "shared" | "standard";
  /** Optional real-time progress callback for runtime setup, image pulls, and VM boot. */
  onProgress?: (event: SandboxProgressEvent) => void;
  /** Optional abort signal to cancel in-flight image pull or VM startup. */
  signal?: AbortSignal;
}

export interface SandboxHandle {
  readonly id: string;
  readonly name: string;
  readonly provider: string;
  readonly bootMs: number;
}

export interface PtyOpenOptions {
  command?: string;
  args?: string[];
  cols: number;
  rows: number;
  cwd?: string;
  env?: Record<string, string>;
}

/**
 * Pull-based interactive PTY session abstraction.
 * Consumers call `read()` only when their credit flow-control window allows,
 * propagating backpressure upstream cleanly.
 */
export interface PtySession {
  readonly id: string;
  readonly cols: number;
  readonly rows: number;
  /** Pulls the next chunk of PTY bytes, or null on clean EOF. */
  read(): Promise<Uint8Array | null>;
  /** Writes stdin bytes into the guest PTY. */
  writeStdin(data: Uint8Array): Promise<void>;
  /** Updates PTY dimensions and triggers SIGWINCH. */
  resize(cols: number, rows: number): Promise<void>;
  /** Delivers a POSIX signal to the foreground/spawned process. */
  signal(sig: PosixSignal): Promise<void>;
  /** Resolves with the process exit code once terminated. */
  readonly exited: Promise<number>;
  /** Closes the session and releases transport handles. */
  close(): Promise<void>;
}

export interface SandboxProvider {
  readonly kind: string;
  createSandbox(options?: SandboxCreateOptions): Promise<SandboxHandle>;
  openPty(sandboxId: string, options: PtyOpenOptions): Promise<PtySession>;
  stopAndRemove(sandboxId: string): Promise<void>;
}
