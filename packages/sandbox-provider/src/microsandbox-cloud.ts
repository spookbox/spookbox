import {
  AgentClient,
  typedMessage,
  type WebSocketLike,
  WebSocketTransport,
} from "@microsandbox/agent-client";
import type {
  CloudCompute,
  CloudCreateSandboxRequest,
  CloudCreateSandboxResponse,
} from "@microsandbox/types";
import { POSIX_SIGNAL_NUMBERS, type PosixSignal } from "@spookbox/protocol";
import type {
  PtyOpenOptions,
  PtySession,
  SandboxCreateOptions,
  SandboxHandle,
  SandboxProvider,
} from "./types.ts";

export const DEFAULT_MICROSANDBOX_CLOUD_URL = "https://api.microsandbox.dev";

export interface MicrosandboxCloudProviderOptions {
  apiKey: string;
  apiUrl?: string;
  defaultImage?: string;
  defaultComputeType?: "shared" | "standard";
  fetchImpl?: typeof fetch;
  /** Timeout for initial agent WebSocket dial + protocol ready handshake. */
  agentSetupTimeoutMs?: number;
}

interface CloudExecPayload {
  data?: Uint8Array;
  code?: number;
  message?: string;
  pid?: number;
}

function toWebSocketUrl(httpBaseUrl: string, path: string): string {
  const base = httpBaseUrl.replace(/\/+$/, "");
  if (base.startsWith("https://")) {
    return `wss://${base.slice("https://".length)}${path}`;
  }
  if (base.startsWith("http://")) {
    return `ws://${base.slice("http://".length)}${path}`;
  }
  throw new Error(`Unsupported microsandbox cloud URL scheme: ${httpBaseUrl}`);
}

function asUint8Array(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  return null;
}

async function openAuthenticatedWebSocket(
  url: string,
  apiKey: string,
  timeoutMs: number,
): Promise<WebSocketLike> {
  // Bun's WebSocket constructor accepts custom upgrade headers; cast cleanly for strict DOM types.
  const WebSocketCtor = WebSocket as unknown as new (
    wsUrl: string,
    options: { headers: Record<string, string> },
  ) => WebSocket;
  const socket = new WebSocketCtor(url, {
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "User-Agent": "spookbox-gateway/0.1.0",
    },
  });
  socket.binaryType = "arraybuffer";

  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      try {
        socket.close();
      } catch {
        // Ignore close failure on timeout.
      }
      reject(
        new Error(`Timed out opening agent WebSocket after ${timeoutMs}ms`),
      );
    }, timeoutMs);

    const onOpen = () => {
      cleanup();
      resolve();
    };
    const onError = (event: Event) => {
      cleanup();
      const message =
        "message" in event && typeof event.message === "string"
          ? event.message
          : "WebSocket upgrade failed";
      reject(new Error(`Agent WebSocket error: ${message}`));
    };
    const onClose = (event: CloseEvent) => {
      cleanup();
      reject(
        new Error(
          `Agent WebSocket closed before open (code=${event.code}, reason=${event.reason || "none"})`,
        ),
      );
    };
    const cleanup = () => {
      clearTimeout(timer);
      socket.removeEventListener("open", onOpen);
      socket.removeEventListener("error", onError);
      socket.removeEventListener("close", onClose);
    };

    socket.addEventListener("open", onOpen, { once: true });
    socket.addEventListener("error", onError, { once: true });
    socket.addEventListener("close", onClose, { once: true });
  });

  return socket;
}

/**
 * Pure-TypeScript microsandbox Managed Cloud provider.
 * Uses standard fetch() for control-plane REST and @microsandbox/agent-client
 * over authenticated WebSockets — zero native napi-rs bindings required.
 */
export class MicrosandboxCloudProvider implements SandboxProvider {
  readonly kind = "microsandbox-cloud";
  private readonly apiKey: string;
  private readonly apiUrl: string;
  private readonly defaultImage: string;
  private readonly defaultComputeType: "shared" | "standard";
  private readonly fetchImpl: typeof fetch;
  private readonly agentSetupTimeoutMs: number;

  constructor(options: MicrosandboxCloudProviderOptions) {
    if (!options.apiKey || options.apiKey.trim().length === 0) {
      throw new Error("MicrosandboxCloudProvider requires a non-empty apiKey");
    }
    this.apiKey = options.apiKey;
    this.apiUrl = (options.apiUrl ?? DEFAULT_MICROSANDBOX_CLOUD_URL).replace(
      /\/+$/,
      "",
    );
    this.defaultImage = options.defaultImage ?? "alpine:latest";
    this.defaultComputeType = options.defaultComputeType ?? "shared";
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.agentSetupTimeoutMs = options.agentSetupTimeoutMs ?? 20_000;
  }

  async createSandbox(
    options: SandboxCreateOptions = {},
  ): Promise<SandboxHandle> {
    const startedAt = performance.now();
    const name =
      options.name ??
      `spookbox-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;

    const spec: CloudCreateSandboxRequest = {
      source: "oci",
      reference: options.image ?? this.defaultImage,
      resources: {
        vcpus: options.vcpus ?? 1,
        memory_mib: options.memoryMib ?? 512,
        ...(options.diskSizeMib !== undefined
          ? { disk_size_mib: options.diskSizeMib }
          : {}),
      },
      patches: [],
      pull_policy: "if_missing",
      name,
      runtime: {
        workdir: null,
        shell: null,
        scripts: {},
        entrypoint: null,
        cmd: null,
        user: null,
        log_level: null,
      },
      env: [],
      labels: {
        "spookbox.managed": "true",
      },
      rlimits: [],
      mounts: [],
      network: {
        enabled: true,
        policy: null,
        secrets: null,
        strict: false,
      },
      init: null,
      security_profile: "default",
      lifecycle: {
        ephemeral: options.ephemeral ?? true,
        max_duration_secs: options.maxDurationSecs ?? 900,
        idle_timeout_secs: options.idleTimeoutSecs ?? 600,
      },
    };

    const compute: CloudCompute = {
      type: options.computeType ?? this.defaultComputeType,
    };

    const url = `${this.apiUrl}/v1/sandboxes?start=true&wait_for=running&wait_timeout=90`;
    const response = await this.fetchImpl(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": "spookbox-gateway/0.1.0",
      },
      body: JSON.stringify({
        spec,
        compute,
      }),
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(
        `Cloud POST /v1/sandboxes failed (${response.status}): ${errorText.slice(0, 400)}`,
      );
    }

    const created = (await response.json()) as CloudCreateSandboxResponse;
    const bootMs = Math.max(0, Math.round(performance.now() - startedAt));
    return {
      id: created.id,
      name: created.name,
      provider: this.kind,
      bootMs,
    };
  }

  async openPty(
    sandboxId: string,
    options: PtyOpenOptions,
  ): Promise<PtySession> {
    const wsUrl = toWebSocketUrl(
      this.apiUrl,
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/agent`,
    );
    const socket = await openAuthenticatedWebSocket(
      wsUrl,
      this.apiKey,
      this.agentSetupTimeoutMs,
    );

    const transport = new WebSocketTransport(socket, {
      bufferedBytes: 4 * 1024 * 1024,
      bufferedMessages: 4096,
    });
    const client = await AgentClient.connectTransport(transport, {
      setupTimeoutMs: this.agentSetupTimeoutMs,
    });

    const envPairs = Object.entries({
      TERM: "xterm-256color",
      COLORTERM: "truecolor",
      ...options.env,
    }).map(([key, value]) => `${key}=${value}`);

    const stream = await client.openStream(
      typedMessage("core.exec.request", {
        cmd: options.command ?? "/bin/sh",
        args: options.args ?? [],
        env: envPairs,
        cwd: options.cwd ?? null,
        user: null,
        tty: true,
        rows: options.rows,
        cols: options.cols,
        rlimits: [],
      }),
    );

    const { sender, receiver } = stream.split();

    let cols = options.cols;
    let rows = options.rows;
    let closed = false;
    let resolveExited: ((code: number) => void) | null = null;
    const exited = new Promise<number>((resolve) => {
      resolveExited = resolve;
    });

    const settleExit = (code: number) => {
      if (resolveExited) {
        const fn = resolveExited;
        resolveExited = null;
        fn(code);
      }
    };

    const sessionId = `cloudpty_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;

    return {
      id: sessionId,
      get cols() {
        return cols;
      },
      get rows() {
        return rows;
      },
      async read(): Promise<Uint8Array | null> {
        while (!closed) {
          const frame = await receiver.next();
          if (frame === null) {
            settleExit(0);
            return null;
          }
          if (
            frame.type === "core.exec.stdout" ||
            frame.type === "core.exec.stderr"
          ) {
            const payload = frame.decodePayload() as CloudExecPayload;
            const bytes = asUint8Array(payload?.data);
            if (bytes && bytes.byteLength > 0) {
              return bytes;
            }
            continue;
          }
          if (frame.type === "core.exec.started") {
            continue;
          }
          if (frame.type === "core.exec.exited") {
            const payload = frame.decodePayload() as CloudExecPayload;
            settleExit(typeof payload?.code === "number" ? payload.code : 0);
            return null;
          }
          if (
            frame.type === "core.exec.failed" ||
            frame.type === "core.error"
          ) {
            const payload = frame.decodePayload() as CloudExecPayload;
            settleExit(1);
            throw new Error(
              `Guest exec error (${frame.type}): ${payload?.message ?? "unknown error"}`,
            );
          }
        }
        return null;
      },
      async writeStdin(data: Uint8Array): Promise<void> {
        if (closed) return;
        await sender.send(typedMessage("core.exec.stdin", { data }));
      },
      async resize(nextCols: number, nextRows: number): Promise<void> {
        if (closed) return;
        cols = nextCols;
        rows = nextRows;
        await sender.send(
          typedMessage("core.exec.resize", { rows: nextRows, cols: nextCols }),
        );
      },
      async signal(sig: PosixSignal): Promise<void> {
        if (closed) return;
        await sender.send(
          typedMessage("core.exec.signal", {
            signal: POSIX_SIGNAL_NUMBERS[sig],
          }),
        );
      },
      exited,
      async close(): Promise<void> {
        if (closed) return;
        closed = true;
        settleExit(0);
        try {
          sender.close();
        } catch {
          // Ignore sender close error.
        }
        try {
          receiver.close();
        } catch {
          // Ignore receiver close error.
        }
        try {
          await client.close();
        } catch {
          // Ignore transport close error.
        }
      },
    };
  }

  async stopAndRemove(sandboxId: string): Promise<void> {
    const encodedId = encodeURIComponent(sandboxId);
    const headers = {
      Authorization: `Bearer ${this.apiKey}`,
      Accept: "application/json",
      "Content-Type": "application/json",
      "User-Agent": "spookbox-gateway/0.1.0",
    };

    const stopRes = await this.fetchImpl(
      `${this.apiUrl}/v1/sandboxes/${encodedId}/stop`,
      {
        method: "POST",
        headers,
        body: "{}",
      },
    );
    if (!stopRes.ok && stopRes.status !== 404 && stopRes.status !== 409) {
      const text = await stopRes.text();
      throw new Error(
        `Cloud POST /v1/sandboxes/${sandboxId}/stop failed (${stopRes.status}): ${text.slice(0, 300)}`,
      );
    }

    const delRes = await this.fetchImpl(
      `${this.apiUrl}/v1/sandboxes/${encodedId}`,
      {
        method: "DELETE",
        headers,
      },
    );
    if (!delRes.ok && delRes.status !== 404) {
      const text = await delRes.text();
      throw new Error(
        `Cloud DELETE /v1/sandboxes/${sandboxId} failed (${delRes.status}): ${text.slice(0, 300)}`,
      );
    }
  }
}
