import { lstatSync, realpathSync } from "node:fs";
import path from "node:path";
import {
  CreditFlowController,
  chunkBytes,
  DEFAULT_FLOW_CONTROL_WINDOW_BYTES,
  decodeFrame,
  encodePtyOutput,
  encodeServerControl,
  FrameType,
  type PosixSignal,
  ProtocolError,
} from "@spookbox/protocol";
import type {
  PtySession,
  SandboxHandle,
  SandboxProvider,
} from "@spookbox/sandbox-provider";
import type { ServerWebSocket } from "bun";
import { Hono } from "hono";
import { z } from "zod";
import { LoopbackAuthManager, type SessionRecord } from "./auth.ts";
import type { HostingAdapter } from "./hosting.ts";
import { AuditLogger } from "./logger.ts";

const CreateSessionBodySchema = z
  .object({
    image: z.string().min(1).max(256).optional(),
    cols: z.number().int().min(1).max(500).optional(),
    rows: z.number().int().min(1).max(500).optional(),
  })
  .optional();

const ExchangeTokenBodySchema = z.object({
  token: z.string().min(1).max(128),
});

interface OwnedSandbox {
  handle: SandboxHandle;
  ownerSubject: string;
  ownerSessionId: string;
  activeSockets: number;
  cleanupTimer?: ReturnType<typeof setTimeout> | undefined;
}

const DEFAULT_ABANDONED_SANDBOX_GRACE_MS = 30_000;

type PendingClientAction =
  | { kind: "input"; data: Uint8Array }
  | { kind: "resize"; cols: number; rows: number }
  | { kind: "signal"; signal: PosixSignal };

const MAX_PENDING_CLIENT_ACTIONS = 256;
const MAX_PENDING_INPUT_BYTES = 64 * 1024;

interface PtySocketData {
  sandboxId: string;
  ownerSessionId: string;
  ownerSubject: string;
  cols: number;
  rows: number;
  bootMs: number;
  pty?: PtySession;
  ptyReady: boolean;
  pendingActions: PendingClientAction[];
  pendingInputBytes: number;
  flow?: CreditFlowController;
  abort?: AbortController;
}

const MIME_TYPES: Readonly<Record<string, string>> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".ttf": "font/ttf",
  ".otf": "font/otf",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

export interface GatewayServerHandle {
  readonly port: number;
  readonly hostname: string;
  readonly baseUrl: string;
  readonly wsBaseUrl: string;
  readonly auth: LoopbackAuthManager;
  readonly provider: SandboxProvider;
  readonly logger: AuditLogger;
  issueBootstrapToken(subject?: string): string;
  stop(): Promise<void>;
}

export interface StartGatewayOptions {
  adapter: HostingAdapter;
  logger?: AuditLogger;
  flowControlWindowBytes?: number;
  /** Grace period (ms) before stopping an ephemeral sandbox with no active WebSocket. */
  abandonedSandboxGraceMs?: number;
}

function parseBoundInt(
  raw: string | null,
  fallback: number,
  min: number,
  max: number,
): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

function resolveConfinedAssetPath(
  rootRealPath: string,
  requestPath: string,
): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(requestPath);
  } catch {
    return null;
  }
  if (decoded.includes("\0")) return null;

  const cleanRel = decoded === "/" ? "index.html" : decoded.replace(/^\/+/, "");
  const candidate = path.resolve(rootRealPath, cleanRel);
  if (
    candidate !== rootRealPath &&
    !candidate.startsWith(`${rootRealPath}${path.sep}`)
  ) {
    return null;
  }

  try {
    const stat = lstatSync(candidate);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      return null;
    }
    const real = realpathSync(candidate);
    if (
      real !== rootRealPath &&
      !real.startsWith(`${rootRealPath}${path.sep}`)
    ) {
      return null;
    }
    return real;
  } catch {
    return null;
  }
}

function formatHostPort(host: string, port: number): string {
  const bracketed =
    host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return `${bracketed}:${port}`;
}

export function startGatewayServer(
  options: StartGatewayOptions,
): GatewayServerHandle {
  const { adapter } = options;
  const logger = options.logger ?? new AuditLogger();
  const auth = new LoopbackAuthManager();
  const provider = adapter.createProvider();
  const ownedSandboxes = new Map<string, OwnedSandbox>();
  const flowWindow =
    options.flowControlWindowBytes ?? DEFAULT_FLOW_CONTROL_WINDOW_BYTES;
  const abandonedSandboxGraceMs =
    options.abandonedSandboxGraceMs ?? DEFAULT_ABANDONED_SANDBOX_GRACE_MS;

  const clearAbandonedTimer = (owned: OwnedSandbox) => {
    if (owned.cleanupTimer !== undefined) {
      clearTimeout(owned.cleanupTimer);
      owned.cleanupTimer = undefined;
    }
  };

  const scheduleAbandonedCleanup = (sandboxId: string) => {
    const owned = ownedSandboxes.get(sandboxId);
    if (!owned || owned.activeSockets > 0 || abandonedSandboxGraceMs <= 0) {
      return;
    }
    clearAbandonedTimer(owned);
    const timer = setTimeout(() => {
      const current = ownedSandboxes.get(sandboxId);
      if (!current || current !== owned || current.activeSockets > 0) {
        return;
      }
      current.cleanupTimer = undefined;
      void provider
        .stopAndRemove(sandboxId)
        .then(() => {
          if (ownedSandboxes.get(sandboxId) === current) {
            ownedSandboxes.delete(sandboxId);
          }
          logger.info("sandbox.abandoned_cleaned", { sandboxId });
        })
        .catch((err) => {
          logger.error("sandbox.abandoned_cleanup_failed", {
            sandboxId,
            reason: err instanceof Error ? err.message : "unknown",
          });
        });
    }, abandonedSandboxGraceMs);
    timer.unref?.();
    owned.cleanupTimer = timer;
  };

  const staticRootReal = adapter.staticAssetsDir
    ? realpathSync(adapter.staticAssetsDir)
    : null;

  let boundPort = adapter.port;
  const publicHostForAllowlist = (): Set<string> => {
    if (adapter.allowedHosts) {
      return new Set(
        [...adapter.allowedHosts].map((h) => h.trim().toLowerCase()),
      );
    }
    const hosts = new Set<string>([
      formatHostPort(adapter.hostname, boundPort).toLowerCase(),
    ]);
    if (adapter.hostname === "127.0.0.1" || adapter.hostname === "::1") {
      hosts.add(`localhost:${boundPort}`);
    } else if (adapter.hostname === "0.0.0.0" || adapter.hostname === "::") {
      hosts.add(`127.0.0.1:${boundPort}`);
      hosts.add(`[::1]:${boundPort}`);
      hosts.add(`localhost:${boundPort}`);
    }
    return hosts;
  };

  const publicOriginForAllowlist = (): Set<string> => {
    if (adapter.allowedOrigins) return new Set(adapter.allowedOrigins);
    const scheme = adapter.secureCookies ? "https" : "http";
    const origins = new Set<string>();
    for (const host of publicHostForAllowlist()) {
      origins.add(`${scheme}://${host}`);
    }
    return origins;
  };

  const isAllowedHost = (hostHeader: string | null): boolean => {
    if (!hostHeader) return false;
    return publicHostForAllowlist().has(hostHeader.trim().toLowerCase());
  };

  const isAllowedOrigin = (originHeader: string | null): boolean => {
    if (!originHeader) return false;
    return publicOriginForAllowlist().has(originHeader.trim());
  };

  const applySecurityHeaders = (
    headers: Headers,
    requestHost: string | null,
  ) => {
    const wsScheme = adapter.secureCookies ? "wss" : "ws";
    const wsOrigin = requestHost ? `${wsScheme}://${requestHost}` : undefined;
    const policy = adapter.securityHeaders(wsOrigin);
    headers.set("Content-Security-Policy", policy.contentSecurityPolicy);
    headers.set("X-Frame-Options", policy.frameOptions);
    headers.set("X-Content-Type-Options", policy.contentTypeOptions);
    headers.set("Referrer-Policy", policy.referrerPolicy);
  };

  const app = new Hono();

  app.use("*", async (c, next) => {
    const hostHeader = c.req.header("host") ?? null;
    if (!isAllowedHost(hostHeader)) {
      logger.warn("http.host_rejected", {
        path: c.req.path,
        method: c.req.method,
      });
      const res = c.json({ error: "FORBIDDEN_HOST" }, 403);
      applySecurityHeaders(res.headers, null);
      return res;
    }
    await next();
    applySecurityHeaders(c.res.headers, hostHeader);
  });

  app.get("/api/v1/health", (c) => {
    return c.json({
      status: "ok",
      adapter: adapter.name,
      mode: adapter.mode,
      provider: provider.kind,
      version: "0.1.0",
    });
  });

  app.get("/api/v1/auth/session", (c) => {
    const session = auth.getSessionFromCookieHeader(
      c.req.header("cookie") ?? null,
    );
    if (!session) {
      return c.json({ error: "UNAUTHORIZED" }, 401);
    }
    c.header("Cache-Control", "no-store");
    return c.json({
      authenticated: true,
      subject: session.subject,
      csrfToken: session.csrfToken,
    });
  });

  app.post("/api/v1/auth/exchange", async (c) => {
    const origin = c.req.header("origin") ?? null;
    if (origin !== null && !isAllowedOrigin(origin)) {
      logger.warn("auth.exchange_origin_rejected");
      return c.json({ error: "FORBIDDEN_ORIGIN" }, 403);
    }

    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "INVALID_JSON" }, 400);
    }
    const parsed = ExchangeTokenBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: "INVALID_TOKEN_PAYLOAD" }, 400);
    }

    const session = auth.exchangeBootstrapToken(parsed.data.token);
    if (!session) {
      logger.warn("auth.exchange_failed");
      return c.json({ error: "UNAUTHORIZED" }, 401);
    }

    logger.info("auth.exchange_succeeded", { subject: session.subject });
    c.header(
      "Set-Cookie",
      auth.buildSetCookieHeader(session, adapter.secureCookies),
    );
    c.header("Cache-Control", "no-store");
    return c.json({
      authenticated: true,
      subject: session.subject,
      csrfToken: session.csrfToken,
    });
  });

  const requireAuthenticatedMutation = (
    req: Request,
  ):
    | { ok: true; session: SessionRecord }
    | { ok: false; status: 401 | 403; error: string } => {
    const origin = req.headers.get("origin");
    if (!isAllowedOrigin(origin)) {
      return { ok: false, status: 403, error: "FORBIDDEN_ORIGIN" };
    }
    const session = auth.getSessionFromCookieHeader(req.headers.get("cookie"));
    if (!session) {
      return { ok: false, status: 401, error: "UNAUTHORIZED" };
    }
    if (!auth.verifyCsrf(session, req.headers.get("x-spookbox-csrf"))) {
      return { ok: false, status: 403, error: "INVALID_CSRF" };
    }
    return { ok: true, session };
  };

  app.post("/api/v1/sessions", async (c) => {
    const check = requireAuthenticatedMutation(c.req.raw);
    if (!check.ok) {
      logger.warn("session.create_denied", {
        status: check.status,
        reason: check.error,
      });
      return c.json({ error: check.error }, check.status);
    }

    let rawBody: unknown;
    const text = await c.req.text();
    if (text.trim().length > 0) {
      try {
        rawBody = JSON.parse(text);
      } catch {
        return c.json({ error: "INVALID_JSON" }, 400);
      }
    }
    const parsed = CreateSessionBodySchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: "INVALID_REQUEST" }, 400);
    }

    try {
      let lastByteLogAt = 0;
      const handle = await provider.createSandbox({
        ...(parsed.data?.image ? { image: parsed.data.image } : {}),
        ephemeral: true,
        signal: c.req.raw.signal,
        onProgress(ev) {
          const now = performance.now();
          if (ev.completedBytes !== undefined && now - lastByteLogAt < 1_000) {
            return;
          }
          if (ev.completedBytes !== undefined) {
            lastByteLogAt = now;
          }
          logger.info("sandbox.progress", {
            stage: ev.stage,
            message: ev.message,
          });
        },
      });
      ownedSandboxes.set(handle.id, {
        handle,
        ownerSubject: check.session.subject,
        ownerSessionId: check.session.sessionId,
        activeSockets: 0,
      });
      scheduleAbandonedCleanup(handle.id);
      logger.info("sandbox.created", {
        sandboxId: handle.id,
        provider: handle.provider,
        bootMs: handle.bootMs,
      });
      return c.json(
        {
          sandboxId: handle.id,
          name: handle.name,
          provider: handle.provider,
          bootMs: handle.bootMs,
        },
        201,
      );
    } catch (err) {
      logger.error("sandbox.create_failed", {
        reason: err instanceof Error ? err.message : "unknown",
      });
      return c.json({ error: "SANDBOX_CREATE_FAILED" }, 502);
    }
  });

  app.delete("/api/v1/sessions/:sandboxId", async (c) => {
    const check = requireAuthenticatedMutation(c.req.raw);
    if (!check.ok) {
      logger.warn("session.delete_denied", {
        status: check.status,
        reason: check.error,
      });
      return c.json({ error: check.error }, check.status);
    }

    const sandboxId = c.req.param("sandboxId");
    const owned = ownedSandboxes.get(sandboxId);
    if (!owned) {
      return c.json({ error: "NOT_FOUND" }, 404);
    }
    if (owned.ownerSessionId !== check.session.sessionId) {
      logger.warn("session.delete_idor_denied", {
        sandboxId,
        subject: check.session.subject,
      });
      return c.json({ error: "FORBIDDEN" }, 403);
    }

    clearAbandonedTimer(owned);
    try {
      await provider.stopAndRemove(sandboxId);
    } catch (err) {
      logger.error("sandbox.remove_failed", {
        sandboxId,
        reason: err instanceof Error ? err.message : "unknown",
      });
      scheduleAbandonedCleanup(sandboxId);
      return c.json({ error: "SANDBOX_REMOVE_FAILED" }, 502);
    }
    ownedSandboxes.delete(sandboxId);
    logger.info("sandbox.removed", { sandboxId });
    return c.json({ removed: true, sandboxId });
  });

  app.get("*", async (c) => {
    if (!staticRootReal) {
      return c.json({ error: "NOT_FOUND" }, 404);
    }
    const resolved =
      resolveConfinedAssetPath(staticRootReal, c.req.path) ??
      (c.req.path.includes(".")
        ? null
        : resolveConfinedAssetPath(staticRootReal, "/index.html"));
    if (!resolved) {
      return c.json({ error: "NOT_FOUND" }, 404);
    }
    const ext = path.extname(resolved).toLowerCase();
    const relPath = path.relative(staticRootReal, resolved).replace(/\\/g, "/");
    const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
    const cacheControl =
      ext === ".html"
        ? "no-store"
        : relPath.startsWith("assets/")
          ? "public, max-age=31536000, immutable"
          : "public, max-age=0, must-revalidate";
    const file = Bun.file(resolved);
    return new Response(file, {
      status: 200,
      headers: {
        "Content-Type": contentType,
        "Cache-Control": cacheControl,
      },
    });
  });

  const queuePendingAction = (
    data: PtySocketData,
    action: PendingClientAction,
  ) => {
    if (action.kind === "resize") {
      const last = data.pendingActions[data.pendingActions.length - 1];
      if (last?.kind === "resize") {
        last.cols = action.cols;
        last.rows = action.rows;
        return;
      }
    }
    if (data.pendingActions.length >= MAX_PENDING_CLIENT_ACTIONS) {
      throw new ProtocolError(
        "PRE_READY_BUFFER_OVERFLOW",
        "Too many client frames received before PTY ready",
      );
    }
    if (action.kind === "input") {
      if (
        data.pendingInputBytes + action.data.byteLength >
        MAX_PENDING_INPUT_BYTES
      ) {
        throw new ProtocolError(
          "PRE_READY_BUFFER_OVERFLOW",
          "Client input exceeded pre-ready buffer limit",
        );
      }
      data.pendingInputBytes += action.data.byteLength;
    }
    data.pendingActions.push(action);
  };

  const startPtyPump = async (ws: ServerWebSocket<PtySocketData>) => {
    const data = ws.data;
    const abort = new AbortController();
    const flow = new CreditFlowController(flowWindow);
    data.abort = abort;
    data.flow = flow;

    let pty: PtySession;
    try {
      pty = await provider.openPty(data.sandboxId, {
        cols: data.cols,
        rows: data.rows,
      });
    } catch (err) {
      if (!abort.signal.aborted) {
        logger.error("pty.open_failed", {
          sandboxId: data.sandboxId,
          reason: err instanceof Error ? err.message : "unknown",
        });
        ws.sendBinary(
          encodeServerControl({
            type: "error",
            code: "PTY_OPEN_FAILED",
            message: "Failed to open interactive PTY session",
          }),
        );
        ws.close(1011, "PTY open failed");
      }
      return;
    }

    try {
      if (abort.signal.aborted) {
        return;
      }

      // Replay any input/resize/signal frames queued while openPty() was pending.
      while (data.pendingActions.length > 0 && !abort.signal.aborted) {
        const action = data.pendingActions.shift();
        if (!action) continue;
        if (action.kind === "input") {
          data.pendingInputBytes = Math.max(
            0,
            data.pendingInputBytes - action.data.byteLength,
          );
          await pty.writeStdin(action.data);
        } else if (action.kind === "resize") {
          await pty.resize(action.cols, action.rows);
        } else {
          await pty.signal(action.signal);
        }
      }

      if (abort.signal.aborted) {
        return;
      }

      // Synchronously transition from queued to direct dispatch with empty queue.
      data.pty = pty;
      data.ptyReady = true;

      logger.info("pty.opened", {
        sandboxId: data.sandboxId,
        ptySessionId: pty.id,
        cols: pty.cols,
        rows: pty.rows,
      });

      ws.sendBinary(
        encodeServerControl({
          type: "ready",
          sessionId: pty.id,
          provider: provider.kind,
          cols: pty.cols,
          rows: pty.rows,
          bootMs: data.bootMs,
          sandboxId: data.sandboxId,
        }),
      );

      while (!abort.signal.aborted) {
        await flow.waitForWindow(abort.signal);
        const chunk = await pty.read();
        if (chunk === null) {
          break;
        }
        for (const piece of chunkBytes(chunk)) {
          if (abort.signal.aborted) break;
          await flow.waitForWindow(abort.signal);
          ws.sendBinary(encodePtyOutput(piece));
          flow.recordSent(piece.byteLength);
        }
      }
      if (!abort.signal.aborted) {
        const exitCode = await pty.exited;
        ws.sendBinary(encodeServerControl({ type: "exit", code: exitCode }));
        logger.info("pty.exited", {
          sandboxId: data.sandboxId,
          ptySessionId: pty.id,
          exitCode,
          pauseCount: flow.stats().pauseCount,
        });
        ws.close(1000, "PTY exited");
      }
    } catch (err) {
      if (!abort.signal.aborted) {
        logger.error("pty.stream_error", {
          sandboxId: data.sandboxId,
          reason: err instanceof Error ? err.message : "unknown",
        });
        ws.sendBinary(
          encodeServerControl({
            type: "error",
            code: "PTY_STREAM_ERROR",
            message: "PTY stream interrupted",
          }),
        );
        ws.close(1011, "PTY stream error");
      }
    } finally {
      data.ptyReady = false;
      data.pendingActions.length = 0;
      data.pendingInputBytes = 0;
      flow.close();
      await pty.close();
    }
  };

  const server = Bun.serve<PtySocketData>({
    hostname: adapter.hostname,
    port: adapter.port,
    async fetch(req, srv) {
      const url = new URL(req.url);
      const match = /^\/api\/v1\/sessions\/([^/]+)\/pty$/.exec(url.pathname);
      if (match && req.headers.get("upgrade")?.toLowerCase() === "websocket") {
        const hostHeader = req.headers.get("host");
        if (!isAllowedHost(hostHeader)) {
          logger.warn("ws.host_rejected");
          return new Response("Forbidden host", { status: 403 });
        }

        const originHeader = req.headers.get("origin");
        if (!isAllowedOrigin(originHeader)) {
          logger.warn("ws.origin_rejected");
          return new Response("Forbidden origin", { status: 403 });
        }

        const session = auth.getSessionFromCookieHeader(
          req.headers.get("cookie"),
        );
        if (!session) {
          logger.warn("ws.unauthorized");
          return new Response("Unauthorized", { status: 401 });
        }

        const sandboxId = decodeURIComponent(match[1] ?? "");
        const owned = ownedSandboxes.get(sandboxId);
        if (!owned) {
          return new Response("Sandbox not found", { status: 404 });
        }
        if (owned.ownerSessionId !== session.sessionId) {
          logger.warn("ws.idor_denied", {
            sandboxId,
            subject: session.subject,
          });
          return new Response("Forbidden", { status: 403 });
        }

        const cols = parseBoundInt(url.searchParams.get("cols"), 80, 1, 500);
        const rows = parseBoundInt(url.searchParams.get("rows"), 24, 1, 500);

        const upgraded = srv.upgrade(req, {
          data: {
            sandboxId,
            ownerSessionId: session.sessionId,
            ownerSubject: session.subject,
            cols,
            rows,
            bootMs: owned.handle.bootMs,
            ptyReady: false,
            pendingActions: [],
            pendingInputBytes: 0,
          },
        });
        if (upgraded) return undefined;
        return new Response("WebSocket upgrade failed", { status: 400 });
      }

      return await app.fetch(req);
    },
    websocket: {
      open(ws) {
        const owned = ownedSandboxes.get(ws.data.sandboxId);
        if (owned) {
          owned.activeSockets += 1;
          clearAbandonedTimer(owned);
        }
        void startPtyPump(ws);
      },
      async message(ws, raw) {
        if (typeof raw === "string") {
          ws.sendBinary(
            encodeServerControl({
              type: "error",
              code: "TEXT_FRAME_REJECTED",
              message: "Binary frames only",
            }),
          );
          ws.close(1003, "Binary frames only");
          return;
        }
        try {
          const frame = decodeFrame(new Uint8Array(raw));
          switch (frame.type) {
            case FrameType.PtyInput: {
              const copy = new Uint8Array(frame.data.byteLength);
              copy.set(frame.data);
              if (ws.data.ptyReady && ws.data.pty) {
                await ws.data.pty.writeStdin(copy);
              } else {
                queuePendingAction(ws.data, { kind: "input", data: copy });
              }
              break;
            }
            case FrameType.Resize:
              if (ws.data.ptyReady && ws.data.pty) {
                await ws.data.pty.resize(frame.cols, frame.rows);
              } else {
                queuePendingAction(ws.data, {
                  kind: "resize",
                  cols: frame.cols,
                  rows: frame.rows,
                });
              }
              break;
            case FrameType.FlowAck:
              ws.data.flow?.recordAck(frame.consumedBytes);
              break;
            case FrameType.ClientControl:
              if (frame.payload.type === "signal") {
                if (ws.data.ptyReady && ws.data.pty) {
                  await ws.data.pty.signal(frame.payload.signal);
                } else {
                  queuePendingAction(ws.data, {
                    kind: "signal",
                    signal: frame.payload.signal,
                  });
                }
              } else if (frame.payload.type === "kill") {
                if (ws.data.ptyReady && ws.data.pty) {
                  await ws.data.pty.signal("SIGKILL");
                } else {
                  queuePendingAction(ws.data, {
                    kind: "signal",
                    signal: "SIGKILL",
                  });
                }
              } else if (frame.payload.type === "detach") {
                ws.close(1000, "Detached");
              }
              break;
            default:
              throw new ProtocolError(
                "UNEXPECTED_CLIENT_FRAME",
                "Frame type not accepted from client",
              );
          }
        } catch (err) {
          const code = err instanceof ProtocolError ? err.code : "FRAME_ERROR";
          logger.warn("ws.invalid_frame", {
            sandboxId: ws.data.sandboxId,
            code,
          });
          ws.sendBinary(
            encodeServerControl({
              type: "error",
              code,
              message: "Invalid protocol frame",
            }),
          );
          ws.close(1008, code);
        }
      },
      close(ws) {
        ws.data.ptyReady = false;
        ws.data.pendingActions.length = 0;
        ws.data.pendingInputBytes = 0;
        ws.data.abort?.abort();
        ws.data.flow?.close("WebSocket closed");
        void ws.data.pty?.close();
        const owned = ownedSandboxes.get(ws.data.sandboxId);
        if (owned) {
          owned.activeSockets = Math.max(0, owned.activeSockets - 1);
          if (owned.activeSockets === 0) {
            scheduleAbandonedCleanup(ws.data.sandboxId);
          }
        }
        logger.info("ws.closed", { sandboxId: ws.data.sandboxId });
      },
    },
  });

  boundPort = server.port ?? adapter.port;
  const scheme = adapter.secureCookies ? "https" : "http";
  const wsScheme = adapter.secureCookies ? "wss" : "ws";
  const hostDisplay =
    adapter.hostname === "0.0.0.0"
      ? "127.0.0.1"
      : adapter.hostname === "::"
        ? "::1"
        : adapter.hostname;
  const hostPort = formatHostPort(hostDisplay, boundPort);
  const baseUrl = `${scheme}://${hostPort}`;
  const wsBaseUrl = `${wsScheme}://${hostPort}`;

  logger.info("gateway.started", {
    adapter: adapter.name,
    mode: adapter.mode,
    provider: provider.kind,
    port: boundPort,
  });

  return {
    port: boundPort,
    hostname: adapter.hostname,
    baseUrl,
    wsBaseUrl,
    auth,
    provider,
    logger,
    issueBootstrapToken(subject?: string) {
      return auth.issueBootstrapToken(subject);
    },
    async stop() {
      server.stop(true);
      const entries = [...ownedSandboxes.entries()];
      ownedSandboxes.clear();
      for (const [, owned] of entries) {
        clearAbandonedTimer(owned);
      }
      await Promise.allSettled(
        entries.map(([id]) => provider.stopAndRemove(id)),
      );
      logger.info("gateway.stopped");
    },
  };
}
