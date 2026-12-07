import { POSIX_SIGNAL_NUMBERS, type PosixSignal } from "@spookbox/protocol";
import type {
  PtyOpenOptions,
  PtySession,
  SandboxCreateOptions,
  SandboxHandle,
  SandboxProvider,
} from "./types.ts";

export interface MicrosandboxNativeProbeResult {
  available: boolean;
  runtime: string;
  exportCount: number;
  hasContextApi: boolean;
  hasSandboxApi: boolean;
  runtimeInstalled: boolean;
  error?: string;
}

/** Structural subset of `@microsandbox/local` used by `MicrosandboxLocalProvider`. */
export interface MicrosandboxExecEvent {
  kind: "started" | "stdout" | "stderr" | "exited";
  pid?: number;
  data?: Uint8Array;
  code?: number;
}

export interface MicrosandboxExecSinkLike {
  write(data: Uint8Array | string): Promise<void>;
  close(): Promise<void>;
}

export interface MicrosandboxExecHandleLike {
  recv(): Promise<MicrosandboxExecEvent | null>;
  takeStdin(): Promise<MicrosandboxExecSinkLike | null>;
  wait(): Promise<{ code: number; success: boolean }>;
  signal(signal: number): Promise<void>;
  kill(): Promise<void>;
  resize(rows: number, cols: number): Promise<void>;
}

export interface MicrosandboxExecOptionsBuilderLike {
  args(args: string[]): this;
  cwd(cwd: string): this;
  envs(vars: Record<string, string>): this;
  stdinPipe(): this;
  tty(enabled: boolean): this;
}

export interface MicrosandboxSandboxLike {
  readonly id?: string;
  readonly name: string;
  execStreamWith(
    cmd: string,
    configure: (
      builder: MicrosandboxExecOptionsBuilderLike,
    ) => MicrosandboxExecOptionsBuilderLike,
  ): Promise<MicrosandboxExecHandleLike>;
  destroy(): Promise<void>;
}

export interface MicrosandboxSandboxBuilderLike {
  image(image: string): this;
  cpus(count: number): this;
  memory(mib: number): this;
  rootDisk(sizeMib: number): this;
  ephemeral(enabled: boolean): this;
  maxDurationSeconds(secs: number): this;
  idleTimeoutSeconds(secs: number): this;
  deploymentProfile(profile: string): this;
  replace(): this;
  create(): Promise<MicrosandboxSandboxLike>;
}

export interface MicrosandboxLocalContextLike {
  readonly sandboxes: {
    builder(name: string): MicrosandboxSandboxBuilderLike;
  };
}

export interface MicrosandboxLocalModule {
  LocalContext: new (options?: {
    home?: string;
    configPath?: string;
  }) => MicrosandboxLocalContextLike;
  isRuntimeInstalled?: (config?: { home?: string }) => boolean;
  ensureRuntime?: (config?: { home?: string }) => Promise<unknown>;
  Sandbox?: unknown;
  Context?: unknown;
}

async function defaultLoadLocalModule(): Promise<MicrosandboxLocalModule> {
  // Dynamic import keeps @microsandbox/local strictly optional so Cloud Docker images
  // never load native addons or require /dev/kvm.
  return (await import(
    "@microsandbox/local"
  )) as unknown as MicrosandboxLocalModule;
}

/**
 * Probes the optional `@microsandbox/local` N-API addon by actually instantiating
 * `LocalContext` (which forces the native `.node` binding to load) and checking
 * whether the local `msb` + `libkrunfw` hypervisor runtime is installed.
 */
export async function probeMicrosandboxNative(
  loadModule: () => Promise<MicrosandboxLocalModule> = defaultLoadLocalModule,
): Promise<MicrosandboxNativeProbeResult> {
  const runtime =
    typeof Bun !== "undefined"
      ? `bun@${Bun.version}`
      : `node@${process.version}`;
  try {
    const mod = await loadModule();
    const keys = Object.keys(mod);
    // Constructing LocalContext forces the lazy N-API .node binding to load.
    new mod.LocalContext();
    const runtimeInstalled =
      typeof mod.isRuntimeInstalled === "function"
        ? Boolean(mod.isRuntimeInstalled())
        : false;
    return {
      available: true,
      runtime,
      exportCount: keys.length,
      hasContextApi: typeof mod.LocalContext === "function",
      hasSandboxApi:
        typeof mod.Sandbox === "function" || typeof mod.Sandbox === "object",
      runtimeInstalled,
    };
  } catch (err) {
    return {
      available: false,
      runtime,
      exportCount: 0,
      hasContextApi: false,
      hasSandboxApi: false,
      runtimeInstalled: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export interface MicrosandboxLocalProviderOptions {
  /** Default OCI image reference for local microVMs (defaults to "alpine:latest"). */
  defaultImage?: string;
  /** Default vCPU count (defaults to 1). */
  defaultVcpus?: number;
  /** Default guest memory in MiB (defaults to 512). */
  defaultMemoryMib?: number;
  /** Optional microsandbox home directory (overrides MSB_HOME / ~/.microsandbox). */
  home?: string;
  /** Optional microsandbox config file path. */
  configPath?: string;
  /** Deployment profile ("single-tenant" for local workstation dev, "multi-tenant" for KVM hosts). */
  deploymentProfile?: "single-tenant" | "multi-tenant";
  /** Automatically download/install msb + libkrunfw if missing (defaults to false). */
  autoInstallRuntime?: boolean;
  /** Dependency-injection seam for deterministic unit testing without KVM/Hypervisor.framework. */
  loadModule?: () => Promise<MicrosandboxLocalModule>;
}

interface TrackedLocalSandbox {
  readonly id: string;
  readonly name: string;
  readonly sandbox: MicrosandboxSandboxLike;
  readonly sessions: Set<PtySession>;
}

/**
 * Local hardware-isolated microVM provider backed by `@microsandbox/local`
 * (Apple Silicon Hypervisor.framework on macOS, `/dev/kvm` on Linux).
 *
 * Uses `LocalContext` explicitly so ambient `MSB_API_KEY` credentials can never
 * silently redirect local sessions to Managed Cloud, and fails closed if the
 * native addon or local hypervisor runtime is unavailable.
 */
export class MicrosandboxLocalProvider implements SandboxProvider {
  readonly kind = "microsandbox-local";
  private readonly defaultImage: string;
  private readonly defaultVcpus: number;
  private readonly defaultMemoryMib: number;
  private readonly home?: string;
  private readonly configPath?: string;
  private readonly deploymentProfile: "single-tenant" | "multi-tenant";
  private readonly autoInstallRuntime: boolean;
  private readonly loadModule: () => Promise<MicrosandboxLocalModule>;
  private readonly sandboxes = new Map<string, TrackedLocalSandbox>();

  constructor(options: MicrosandboxLocalProviderOptions = {}) {
    this.defaultImage = options.defaultImage ?? "alpine:latest";
    this.defaultVcpus = options.defaultVcpus ?? 1;
    this.defaultMemoryMib = options.defaultMemoryMib ?? 512;
    if (options.home) this.home = options.home;
    if (options.configPath) this.configPath = options.configPath;
    this.deploymentProfile = options.deploymentProfile ?? "single-tenant";
    this.autoInstallRuntime = options.autoInstallRuntime ?? false;
    this.loadModule = options.loadModule ?? defaultLoadLocalModule;
  }

  async createSandbox(
    options: SandboxCreateOptions = {},
  ): Promise<SandboxHandle> {
    const startedAt = performance.now();
    const mod = await this.loadModule();
    const runtimeConfig = this.home ? { home: this.home } : undefined;

    if (this.autoInstallRuntime && typeof mod.ensureRuntime === "function") {
      await mod.ensureRuntime(runtimeConfig);
    } else if (
      typeof mod.isRuntimeInstalled === "function" &&
      !mod.isRuntimeInstalled(runtimeConfig)
    ) {
      throw new Error(
        "Local microsandbox runtime (msb + libkrunfw) is not installed. Install it via `msb install`, set MSB_HOME/MSB_PATH, or set SPOOKBOX_LOCAL_AUTO_INSTALL=true.",
      );
    }

    const contextOptions: { home?: string; configPath?: string } = {};
    if (this.home) contextOptions.home = this.home;
    if (this.configPath) contextOptions.configPath = this.configPath;
    const context = new mod.LocalContext(contextOptions);

    const requestedName =
      options.name ??
      `spookbox-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
    let builder = context.sandboxes
      .builder(requestedName)
      .image(options.image ?? this.defaultImage)
      .cpus(options.vcpus ?? this.defaultVcpus)
      .memory(options.memoryMib ?? this.defaultMemoryMib)
      .ephemeral(options.ephemeral ?? true)
      .maxDurationSeconds(options.maxDurationSecs ?? 900)
      .idleTimeoutSeconds(options.idleTimeoutSecs ?? 600)
      .deploymentProfile(this.deploymentProfile)
      .replace();

    if (options.diskSizeMib !== undefined) {
      builder = builder.rootDisk(options.diskSizeMib);
    }

    const sandbox = await builder.create();
    const id = sandbox.id && sandbox.id.length > 0 ? sandbox.id : requestedName;
    const name = sandbox.name || requestedName;
    this.sandboxes.set(id, {
      id,
      name,
      sandbox,
      sessions: new Set(),
    });

    const bootMs = Math.max(0, Math.round(performance.now() - startedAt));
    return {
      id,
      name,
      provider: this.kind,
      bootMs,
    };
  }

  async openPty(
    sandboxId: string,
    options: PtyOpenOptions,
  ): Promise<PtySession> {
    const tracked = this.sandboxes.get(sandboxId);
    if (!tracked) {
      throw new Error(`Local microsandbox not found: ${sandboxId}`);
    }

    const command = options.command ?? "/bin/sh";
    const handle = await tracked.sandbox.execStreamWith(command, (exec) => {
      let builder = exec
        .tty(true)
        .stdinPipe()
        .envs({
          TERM: "xterm-256color",
          COLORTERM: "truecolor",
          LANG: "C.UTF-8",
          ...options.env,
        });
      if (options.args && options.args.length > 0) {
        builder = builder.args(options.args);
      }
      if (options.cwd) {
        builder = builder.cwd(options.cwd);
      }
      return builder;
    });

    let sink: MicrosandboxExecSinkLike | null;
    try {
      sink = await handle.takeStdin();
      if (!sink) {
        throw new Error(
          `Local microsandbox PTY did not provide a stdin sink for ${sandboxId}`,
        );
      }
      // Microsandbox ExecHandle.resize takes (rows, cols).
      await handle.resize(options.rows, options.cols);
    } catch (err) {
      await handle.kill().catch(() => undefined);
      throw err;
    }

    let cols = options.cols;
    let rows = options.rows;
    let closed = false;
    let exitSettled = false;
    let resolveExited!: (code: number) => void;
    const exited = new Promise<number>((resolve) => {
      resolveExited = resolve;
    });
    const settleExit = (code: number) => {
      if (exitSettled) return;
      exitSettled = true;
      resolveExited(code);
    };

    const sessionId = `pty_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const session: PtySession = {
      id: sessionId,
      get cols() {
        return cols;
      },
      get rows() {
        return rows;
      },
      async read(): Promise<Uint8Array | null> {
        while (!closed) {
          const event = await handle.recv();
          if (event === null) {
            if (!exitSettled) {
              try {
                const status = await handle.wait();
                settleExit(status.code);
              } catch {
                settleExit(-1);
              }
            }
            return null;
          }
          if (event.kind === "exited") {
            settleExit(event.code ?? 0);
            continue;
          }
          if (
            (event.kind === "stdout" || event.kind === "stderr") &&
            event.data &&
            event.data.byteLength > 0
          ) {
            const copy = new Uint8Array(event.data.byteLength);
            copy.set(event.data);
            return copy;
          }
        }
        return null;
      },
      async writeStdin(data: Uint8Array): Promise<void> {
        if (closed || !sink || data.byteLength === 0) return;
        await sink.write(data);
      },
      async resize(nextCols: number, nextRows: number): Promise<void> {
        if (closed) return;
        cols = nextCols;
        rows = nextRows;
        await handle.resize(nextRows, nextCols);
      },
      async signal(sig: PosixSignal): Promise<void> {
        if (closed || exitSettled) return;
        if (sig === "SIGKILL") {
          await handle.kill();
          return;
        }
        await handle.signal(POSIX_SIGNAL_NUMBERS[sig]);
      },
      exited,
      async close(): Promise<void> {
        if (closed) return;
        closed = true;
        try {
          await sink?.close();
        } catch {
          // Ignore sink close errors on already-exited PTY.
        }
        if (!exitSettled) {
          try {
            await handle.kill();
          } catch {
            // Process already terminated.
          }
          settleExit(-1);
        }
        tracked.sessions.delete(session);
      },
    };

    tracked.sessions.add(session);
    return session;
  }

  async stopAndRemove(sandboxId: string): Promise<void> {
    const tracked = this.sandboxes.get(sandboxId);
    if (!tracked) return;
    await Promise.all([...tracked.sessions].map((session) => session.close()));
    // Retain tracking entry if destroy() fails transiently so caller retries succeed.
    await tracked.sandbox.destroy();
    this.sandboxes.delete(sandboxId);
  }
}
