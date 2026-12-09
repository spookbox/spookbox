import { POSIX_SIGNAL_NUMBERS, type PosixSignal } from "@spookbox/protocol";
import type {
  PtyOpenOptions,
  PtySession,
  SandboxCreateOptions,
  SandboxHandle,
  SandboxProgressEvent,
  SandboxProvider,
} from "./types.ts";

export interface MicrosandboxNativeProbeResult {
  available: boolean;
  runtime: string;
  exportCount: number;
  hasContextApi: boolean;
  hasSandboxApi: boolean;
  runtimeInstalled: boolean;
  msbPath?: string;
  runtimeOrigin?: string;
  runtimeVersion?: string | null;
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

export interface MicrosandboxCreationProgressEvent {
  readonly kind: string;
  readonly reference?: string;
  readonly layerCount?: number;
  readonly layerIndex?: number;
  readonly downloadedBytes?: number;
  readonly bytesRead?: number;
  readonly totalDownloadBytes?: number | null;
  readonly totalBytes?: number | null;
  readonly completedBytes?: number;
  readonly phase?: string;
}

export interface MicrosandboxCreationProgressLike
  extends AsyncIterable<MicrosandboxCreationProgressEvent> {
  cancel(): void;
  awaitSandbox(): Promise<MicrosandboxSandboxLike>;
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
  logLevel?(level: string): this;
  replace(): this;
  create(): Promise<MicrosandboxSandboxLike>;
  createWithProgress?(): Promise<MicrosandboxCreationProgressLike>;
  createWithPullProgress?(): Promise<MicrosandboxCreationProgressLike>;
}

export interface MicrosandboxLocalContextLike {
  readonly sandboxes: {
    builder(name: string): MicrosandboxSandboxBuilderLike;
  };
}

export interface MicrosandboxRuntimeInfo {
  msbPath: string;
  libkrunfwPath: string;
  origin: string;
}

export interface MicrosandboxLocalModule {
  LocalContext: new (options?: {
    home?: string;
    configPath?: string;
  }) => MicrosandboxLocalContextLike;
  isRuntimeInstalled?: (config?: { home?: string }) => boolean;
  resolveRuntime?: (config?: { home?: string }) => MicrosandboxRuntimeInfo;
  resolveRuntimeVersion?: (executable: string) => Promise<string | null>;
  ensureRuntime?: (config?: {
    home?: string;
  }) => Promise<MicrosandboxRuntimeInfo>;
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

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${bytes} B`;
}

function mapCreationProgressEvent(
  ev: MicrosandboxCreationProgressEvent,
): SandboxProgressEvent {
  switch (ev.kind) {
    case "resolving":
      return {
        stage: "image",
        message: `Resolving OCI image ${ev.reference ?? ""}`.trim(),
      };
    case "resolved":
      return {
        stage: "image",
        message: `Resolved ${ev.reference ?? "image"} (${ev.layerCount ?? 0} layer(s)${ev.totalDownloadBytes ? `, ${formatBytes(ev.totalDownloadBytes)}` : ""})`,
        ...(ev.totalDownloadBytes != null
          ? { totalBytes: ev.totalDownloadBytes }
          : {}),
      };
    case "layerDownloadProgress": {
      const done = ev.downloadedBytes ?? 0;
      const total = ev.totalBytes ?? null;
      const pct =
        total && total > 0 ? ` (${Math.round((done / total) * 100)}%)` : "";
      return {
        stage: "image",
        message: `Downloading layer ${(ev.layerIndex ?? 0) + 1}: ${formatBytes(done)}${total ? ` / ${formatBytes(total)}` : ""}${pct}`,
        completedBytes: done,
        totalBytes: total,
      };
    }
    case "layerDownloadComplete":
      return {
        stage: "image",
        message: `Downloaded layer ${(ev.layerIndex ?? 0) + 1} (${formatBytes(ev.downloadedBytes ?? 0)})`,
      };
    case "layerDownloadVerifying":
      return {
        stage: "image",
        message: `Verifying layer ${(ev.layerIndex ?? 0) + 1}`,
      };
    case "layerMaterializeStarted":
      return {
        stage: "image",
        message: `Materializing layer ${(ev.layerIndex ?? 0) + 1}`,
      };
    case "layerMaterializeProgress": {
      const done = ev.bytesRead ?? 0;
      const total = ev.totalBytes ?? null;
      const pct =
        total && total > 0 ? ` (${Math.round((done / total) * 100)}%)` : "";
      return {
        stage: "image",
        message: `Extracting layer ${(ev.layerIndex ?? 0) + 1}: ${formatBytes(done)}${total ? ` / ${formatBytes(total)}` : ""}${pct}`,
        completedBytes: done,
        totalBytes: total,
      };
    }
    case "layerMaterializeWriting":
      return {
        stage: "image",
        message: `Writing layer ${(ev.layerIndex ?? 0) + 1} to rootfs cache`,
      };
    case "layerMaterializeComplete":
      return {
        stage: "image",
        message: `Materialized layer ${(ev.layerIndex ?? 0) + 1}`,
      };
    case "stitchMergingTrees":
      return {
        stage: "image",
        message: `Stitching rootfs (${ev.layerCount ?? 0} layer(s))`,
      };
    case "stitchWritingFsmeta":
      return { stage: "image", message: "Writing rootfs metadata" };
    case "stitchWritingVmdk":
      return { stage: "image", message: "Writing rootfs disk image (VMDK)" };
    case "stitchComplete":
      return { stage: "image", message: "Rootfs image ready" };
    case "complete":
      return {
        stage: "image",
        message: `Image ready: ${ev.reference ?? "rootfs"}`,
      };
    case "startup": {
      const phase = ev.phase ?? "starting";
      const done = ev.completedBytes ?? 0;
      const total = ev.totalBytes ?? null;
      const detail =
        done > 0
          ? ` (${formatBytes(done)}${total ? ` / ${formatBytes(total)}` : ""})`
          : "";
      return {
        stage: "startup",
        message: `VM startup phase: ${phase}${detail}`,
        ...(done > 0 ? { completedBytes: done } : {}),
        ...(total !== null ? { totalBytes: total } : {}),
      };
    }
    default:
      return { stage: "startup", message: `Progress: ${ev.kind}` };
  }
}

/**
 * Probes the optional `@microsandbox/local` N-API addon by actually instantiating
 * `LocalContext` (which forces the native `.node` binding to load) and resolving
 * the installed local `msb` + `libkrunfw` runtime path and embedded version.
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
    let msbPath: string | undefined;
    let runtimeOrigin: string | undefined;
    let runtimeVersion: string | null | undefined;
    if (runtimeInstalled && typeof mod.resolveRuntime === "function") {
      try {
        const resolved = mod.resolveRuntime();
        msbPath = resolved.msbPath;
        runtimeOrigin = resolved.origin;
        if (typeof mod.resolveRuntimeVersion === "function") {
          runtimeVersion = await mod
            .resolveRuntimeVersion(resolved.msbPath)
            .catch(() => null);
        }
      } catch {
        // Keep probe non-throwing if runtime resolution reports a partial install.
      }
    }
    return {
      available: true,
      runtime,
      exportCount: keys.length,
      hasContextApi: typeof mod.LocalContext === "function",
      hasSandboxApi:
        typeof mod.Sandbox === "function" || typeof mod.Sandbox === "object",
      runtimeInstalled,
      ...(msbPath ? { msbPath } : {}),
      ...(runtimeOrigin ? { runtimeOrigin } : {}),
      ...(runtimeVersion !== undefined ? { runtimeVersion } : {}),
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
  /** Optional VM runtime log level ("trace" | "debug" | "info" | "warn" | "error"). */
  logLevel?: "trace" | "debug" | "info" | "warn" | "error";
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
 * silently redirect local sessions to Managed Cloud, streams real-time image
 * pull and VM activation progress, and fails closed if the native addon or
 * local hypervisor runtime is unavailable.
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
  private readonly logLevel?: "trace" | "debug" | "info" | "warn" | "error";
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
    if (options.logLevel) this.logLevel = options.logLevel;
    this.loadModule = options.loadModule ?? defaultLoadLocalModule;
  }

  async createSandbox(
    options: SandboxCreateOptions = {},
  ): Promise<SandboxHandle> {
    const startedAt = performance.now();
    const emit = (event: SandboxProgressEvent) => {
      options.onProgress?.(event);
    };

    const mod = await this.loadModule();
    const runtimeConfig = this.home ? { home: this.home } : undefined;
    const installed =
      typeof mod.isRuntimeInstalled === "function"
        ? mod.isRuntimeInstalled(runtimeConfig)
        : true;

    if (!installed) {
      if (this.autoInstallRuntime && typeof mod.ensureRuntime === "function") {
        emit({
          stage: "runtime",
          message: "Installing local microsandbox runtime (msb + libkrunfw)...",
        });
        const rt = await mod.ensureRuntime(runtimeConfig);
        emit({
          stage: "runtime",
          message: `Installed local runtime at ${rt.msbPath} (${rt.origin})`,
        });
      } else {
        throw new Error(
          "Local microsandbox runtime (msb + libkrunfw) is not installed. Install it via `msb install`, set MSB_HOME/MSB_PATH, or set SPOOKBOX_LOCAL_AUTO_INSTALL=true.",
        );
      }
    } else if (typeof mod.resolveRuntime === "function") {
      try {
        const rt = mod.resolveRuntime(runtimeConfig);
        emit({
          stage: "runtime",
          message: `Using local runtime at ${rt.msbPath} (${rt.origin})`,
        });
      } catch {
        emit({ stage: "runtime", message: "Local runtime installed" });
      }
    }

    const contextOptions: { home?: string; configPath?: string } = {};
    if (this.home) contextOptions.home = this.home;
    if (this.configPath) contextOptions.configPath = this.configPath;
    const context = new mod.LocalContext(contextOptions);

    const image = options.image ?? this.defaultImage;
    const requestedName =
      options.name ??
      `spookbox-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
    let builder = context.sandboxes
      .builder(requestedName)
      .image(image)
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
    if (this.logLevel && typeof builder.logLevel === "function") {
      builder = builder.logLevel(this.logLevel);
    }

    emit({
      stage: "startup",
      message: `Preparing microVM ${requestedName} (image: ${image})...`,
    });

    let sandbox: MicrosandboxSandboxLike;
    const startWithProgress =
      typeof builder.createWithProgress === "function"
        ? () => builder.createWithProgress?.()
        : typeof builder.createWithPullProgress === "function"
          ? () => builder.createWithPullProgress?.()
          : null;

    if (startWithProgress) {
      const creation = await startWithProgress();
      if (!creation) {
        sandbox = await builder.create();
      } else {
        const onAbort = () => {
          creation.cancel();
        };
        if (options.signal?.aborted) {
          creation.cancel();
        } else {
          options.signal?.addEventListener("abort", onAbort, { once: true });
        }

        const sandboxPromise = creation.awaitSandbox();
        // Attach no-op handler so early failure while draining progress never triggers unhandledRejection.
        sandboxPromise.catch(() => undefined);
        try {
          for await (const ev of creation) {
            emit(mapCreationProgressEvent(ev));
          }
        } catch {
          // Progress telemetry is best-effort; awaitSandbox() carries the authoritative result/error.
        } finally {
          options.signal?.removeEventListener("abort", onAbort);
        }
        sandbox = await sandboxPromise;
      }
    } else {
      sandbox = await builder.create();
    }

    const id = sandbox.id && sandbox.id.length > 0 ? sandbox.id : requestedName;
    const name = sandbox.name || requestedName;
    this.sandboxes.set(id, {
      id,
      name,
      sandbox,
      sessions: new Set(),
    });

    const bootMs = Math.max(0, Math.round(performance.now() - startedAt));
    emit({
      stage: "ready",
      message: `microVM ${name} ready in ${bootMs}ms`,
    });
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
