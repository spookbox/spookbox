import { describe, expect, test } from "bun:test";
import {
  decodeFrame,
  encodeClientControl,
  encodeFlowAck,
  encodePtyInput,
  encodeResize,
  FrameType,
} from "@spookbox/protocol";
import { TestPtyProvider } from "@spookbox/sandbox-provider";
import {
  AuditLogger,
  DockerHostingAdapter,
  type StructuredLogEntry,
  startGatewayServer,
} from "./index.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

async function authenticateClient(
  baseUrl: string,
  token: string,
): Promise<{ cookie: string; csrfToken: string }> {
  const res = await fetch(`${baseUrl}/api/v1/auth/exchange`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: baseUrl,
    },
    body: JSON.stringify({ token }),
  });
  expect(res.status).toBe(200);
  const setCookie = res.headers.get("set-cookie") ?? "";
  expect(setCookie).toContain("HttpOnly");
  expect(setCookie).toContain("SameSite=Strict");
  const cookie = setCookie.split(";")[0] ?? "";
  const body = (await res.json()) as { csrfToken: string };
  expect(body.csrfToken.length).toBe(32);
  return { cookie, csrfToken: body.csrfToken };
}

describe("@spookbox/gateway security & protocol integration", () => {
  test("refuses non-loopback binding in local mode ([WEB R59, R60])", () => {
    expect(
      () =>
        new DockerHostingAdapter({
          mode: "local",
          hostname: "0.0.0.0",
          port: 0,
        }),
    ).toThrow(/non-loopback/);
  });

  test("uses MicrosandboxLocalProvider by default in local mode instead of host shells", () => {
    const adapter = new DockerHostingAdapter({
      mode: "local",
      hostname: "127.0.0.1",
      port: 0,
    });
    expect(adapter.createProvider().kind).toBe("microsandbox-local");
  });

  test("fails closed in self-hosted mode without an explicit isolated provider", () => {
    const adapter = new DockerHostingAdapter({
      mode: "self-hosted",
      hostname: "127.0.0.1",
      port: 0,
    });
    expect(() => adapter.createProvider()).toThrow(/refusing to fall back/i);
  });

  test("brackets IPv6 ::1 literals in Host/Origin allowlists and advertised URLs", async () => {
    const gw = startGatewayServer({
      adapter: new DockerHostingAdapter({
        mode: "local",
        hostname: "::1",
        port: 0,
      }),
      logger: new AuditLogger(() => {}),
    });
    try {
      expect(gw.provider.kind).toBe("microsandbox-local");
      expect(gw.baseUrl).toBe(`http://[::1]:${gw.port}`);
      expect(gw.wsBaseUrl).toBe(`ws://[::1]:${gw.port}`);
      const res = await fetch(`${gw.baseUrl}/api/v1/health`);
      expect(res.status).toBe(200);

      const token = gw.issueBootstrapToken("ipv6-user");
      const authRes = await fetch(`${gw.baseUrl}/api/v1/auth/exchange`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: gw.baseUrl,
        },
        body: JSON.stringify({ token }),
      });
      expect(authRes.status).toBe(200);
    } finally {
      await gw.stop();
    }
  });

  test("retains sandbox ownership on transient delete failure so retry succeeds", async () => {
    let deleteAttempts = 0;
    const flakyProvider = {
      kind: "mock-cloud",
      async createSandbox() {
        return {
          id: "sb_retry_1",
          name: "sb_retry_1",
          provider: "mock-cloud",
          bootMs: 5,
        };
      },
      async openPty() {
        throw new Error("unused");
      },
      async stopAndRemove() {
        deleteAttempts += 1;
        if (deleteAttempts === 1) {
          throw new Error("transient cloud 503");
        }
      },
    };

    const gw = startGatewayServer({
      adapter: new DockerHostingAdapter({
        mode: "local",
        hostname: "127.0.0.1",
        port: 0,
        provider: flakyProvider,
      }),
      logger: new AuditLogger(() => {}),
    });

    try {
      const token = gw.issueBootstrapToken("retry-user");
      const { cookie, csrfToken } = await authenticateClient(gw.baseUrl, token);

      const createRes = await fetch(`${gw.baseUrl}/api/v1/sessions`, {
        method: "POST",
        headers: {
          Origin: gw.baseUrl,
          Cookie: cookie,
          "X-Spookbox-CSRF": csrfToken,
        },
      });
      expect(createRes.status).toBe(201);

      const firstDel = await fetch(`${gw.baseUrl}/api/v1/sessions/sb_retry_1`, {
        method: "DELETE",
        headers: {
          Origin: gw.baseUrl,
          Cookie: cookie,
          "X-Spookbox-CSRF": csrfToken,
        },
      });
      expect(firstDel.status).toBe(502);

      const secondDel = await fetch(
        `${gw.baseUrl}/api/v1/sessions/sb_retry_1`,
        {
          method: "DELETE",
          headers: {
            Origin: gw.baseUrl,
            Cookie: cookie,
            "X-Spookbox-CSRF": csrfToken,
          },
        },
      );
      expect(secondDel.status).toBe(200);
      expect(deleteAttempts).toBe(2);
    } finally {
      await gw.stop();
    }
  });

  test("enforces strict ANSSI CSP, single-use token exchange, cookie session recovery, Origin/CSRF, and IDOR 403 on HTTP & WS", async () => {
    const logs: StructuredLogEntry[] = [];
    const gw = startGatewayServer({
      adapter: new DockerHostingAdapter({
        mode: "local",
        hostname: "127.0.0.1",
        port: 0,
        provider: new TestPtyProvider(),
      }),
      logger: new AuditLogger((entry) => logs.push(entry)),
    });

    try {
      // 1. Strict ANSSI HTTP CSP & security headers on health endpoint
      const healthRes = await fetch(`${gw.baseUrl}/api/v1/health`);
      expect(healthRes.status).toBe(200);
      const csp = healthRes.headers.get("content-security-policy") ?? "";
      expect(csp).toContain("default-src 'none'");
      expect(csp).toContain("script-src 'self' 'wasm-unsafe-eval'");
      expect(csp).not.toContain("'unsafe-inline'");
      expect(csp).not.toContain("'unsafe-eval'");
      expect(csp).not.toContain("data:");
      expect(healthRes.headers.get("x-frame-options")).toBe("DENY");
      expect(healthRes.headers.get("x-content-type-options")).toBe("nosniff");
      expect(healthRes.headers.get("referrer-policy")).toBe("no-referrer");

      // 2. Single-use token exchange (replay returns 401) + cookie session recovery (reload)
      const unauthSession = await fetch(`${gw.baseUrl}/api/v1/auth/session`);
      expect(unauthSession.status).toBe(401);

      const tokenA = gw.issueBootstrapToken("user-a");
      const userA = await authenticateClient(gw.baseUrl, tokenA);
      const replay = await fetch(`${gw.baseUrl}/api/v1/auth/exchange`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: gw.baseUrl },
        body: JSON.stringify({ token: tokenA }),
      });
      expect(replay.status).toBe(401);

      const recovered = await fetch(`${gw.baseUrl}/api/v1/auth/session`, {
        headers: { Cookie: userA.cookie },
      });
      expect(recovered.status).toBe(200);
      const recoveredJson = (await recovered.json()) as {
        authenticated: boolean;
        csrfToken: string;
      };
      expect(recoveredJson.authenticated).toBe(true);
      expect(recoveredJson.csrfToken).toBe(userA.csrfToken);

      // 3. Unauthenticated session creation -> 401; bad origin -> 403
      const unauth = await fetch(`${gw.baseUrl}/api/v1/sessions`, {
        method: "POST",
        headers: { Origin: gw.baseUrl },
      });
      expect(unauth.status).toBe(401);

      const evilOrigin = await fetch(`${gw.baseUrl}/api/v1/sessions`, {
        method: "POST",
        headers: {
          Origin: "https://evil.example",
          Cookie: userA.cookie,
          "X-Spookbox-CSRF": userA.csrfToken,
        },
      });
      expect(evilOrigin.status).toBe(403);

      // 4. User A creates a sandbox; User B cannot delete or WS-attach to it (IDOR -> 403)
      const createRes = await fetch(`${gw.baseUrl}/api/v1/sessions`, {
        method: "POST",
        headers: {
          Origin: gw.baseUrl,
          Cookie: userA.cookie,
          "X-Spookbox-CSRF": userA.csrfToken,
        },
      });
      expect(createRes.status).toBe(201);
      const { sandboxId } = (await createRes.json()) as { sandboxId: string };

      const tokenB = gw.issueBootstrapToken("user-b");
      const userB = await authenticateClient(gw.baseUrl, tokenB);

      const idorDelete = await fetch(
        `${gw.baseUrl}/api/v1/sessions/${sandboxId}`,
        {
          method: "DELETE",
          headers: {
            Origin: gw.baseUrl,
            Cookie: userB.cookie,
            "X-Spookbox-CSRF": userB.csrfToken,
          },
        },
      );
      expect(idorDelete.status).toBe(403);

      // Cross-origin WS upgrade -> 403; unauthenticated WS -> 401; User B IDOR WS -> 403
      const wsBadOrigin = await fetch(
        `${gw.baseUrl}/api/v1/sessions/${sandboxId}/pty`,
        {
          headers: {
            Upgrade: "websocket",
            Connection: "Upgrade",
            Origin: "https://evil.example",
            Cookie: userA.cookie,
          },
        },
      );
      expect(wsBadOrigin.status).toBe(403);

      const wsNoAuth = await fetch(
        `${gw.baseUrl}/api/v1/sessions/${sandboxId}/pty`,
        {
          headers: {
            Upgrade: "websocket",
            Connection: "Upgrade",
            Origin: gw.baseUrl,
          },
        },
      );
      expect(wsNoAuth.status).toBe(401);

      const wsIdor = await fetch(
        `${gw.baseUrl}/api/v1/sessions/${sandboxId}/pty`,
        {
          headers: {
            Upgrade: "websocket",
            Connection: "Upgrade",
            Origin: gw.baseUrl,
            Cookie: userB.cookie,
          },
        },
      );
      expect(wsIdor.status).toBe(403);

      // Confirm zero secrets appear in structured JSON logs
      const serializedLogs = JSON.stringify(logs);
      expect(serializedLogs).not.toContain(tokenA);
      expect(serializedLogs).not.toContain(tokenB);
      expect(serializedLogs).not.toContain(userA.csrfToken);
      expect(serializedLogs).not.toContain(userA.cookie);
    } finally {
      await gw.stop();
    }
  });

  test("streams binary PTY I/O, resize, SIGINT, credit-based backpressure on 200k-line flood, and zero PTY bytes in logs", async () => {
    const logs: StructuredLogEntry[] = [];
    const gw = startGatewayServer({
      adapter: new DockerHostingAdapter({
        mode: "local",
        hostname: "127.0.0.1",
        port: 0,
        provider: new TestPtyProvider(),
      }),
      logger: new AuditLogger((entry) => logs.push(entry)),
      flowControlWindowBytes: 64 * 1024, // 64 KiB window forces frequent real backpressure pauses
    });

    try {
      const token = gw.issueBootstrapToken("flood-tester");
      const { cookie, csrfToken } = await authenticateClient(gw.baseUrl, token);

      const createRes = await fetch(`${gw.baseUrl}/api/v1/sessions`, {
        method: "POST",
        headers: {
          Origin: gw.baseUrl,
          Cookie: cookie,
          "X-Spookbox-CSRF": csrfToken,
        },
      });
      const { sandboxId } = (await createRes.json()) as { sandboxId: string };

      const secretPtyMarker = "SENSITIVE_PTY_SECRET_DO_NOT_LOG_987654";
      const WebSocketCtor = WebSocket as unknown as new (
        url: string,
        opts: { headers: Record<string, string> },
      ) => WebSocket;
      const ws = new WebSocketCtor(
        `${gw.wsBaseUrl}/api/v1/sessions/${sandboxId}/pty?cols=80&rows=24`,
        {
          headers: {
            Origin: gw.baseUrl,
            Cookie: cookie,
          },
        },
      );
      ws.binaryType = "arraybuffer";

      const wsState: {
        consumedBytes: number;
        totalOutputBytes: number;
        outputTail: string;
        readyReceived: boolean;
        exitCode: number | null;
        holdAcks: boolean;
        unackedWhileHeld: number;
      } = {
        consumedBytes: 0,
        totalOutputBytes: 0,
        outputTail: "",
        readyReceived: false,
        exitCode: null,
        holdAcks: false,
        unackedWhileHeld: 0,
      };
      const waiters: Array<() => void> = [];
      const notify = () => {
        for (const fn of waiters.splice(0, waiters.length)) fn();
      };

      const waitFor = async (pred: () => boolean, timeoutMs = 15_000) => {
        const deadline = Date.now() + timeoutMs;
        while (!pred()) {
          if (Date.now() > deadline) {
            throw new Error(
              `waitFor timed out; tail=${JSON.stringify(wsState.outputTail)}`,
            );
          }
          await new Promise<void>((resolve) => {
            const timer = setTimeout(resolve, 25);
            waiters.push(() => {
              clearTimeout(timer);
              resolve();
            });
          });
        }
      };

      ws.addEventListener("message", (event) => {
        const frame = decodeFrame(new Uint8Array(event.data as ArrayBuffer));
        if (frame.type === FrameType.ServerControl) {
          if (frame.payload.type === "ready") {
            wsState.readyReceived = true;
          } else if (frame.payload.type === "exit") {
            wsState.exitCode = frame.payload.code;
          }
        } else if (frame.type === FrameType.PtyOutput) {
          wsState.totalOutputBytes += frame.data.byteLength;
          wsState.consumedBytes =
            (wsState.consumedBytes + frame.data.byteLength) >>> 0;
          wsState.outputTail = (
            wsState.outputTail + decoder.decode(frame.data, { stream: true })
          ).slice(-4096);
          if (wsState.holdAcks) {
            wsState.unackedWhileHeld += frame.data.byteLength;
          } else {
            ws.send(encodeFlowAck(wsState.consumedBytes));
          }
        }
        notify();
      });

      await waitFor(() => wsState.readyReceived);

      // 1. Echo sensitive marker + UTF-8/grapheme + resize
      ws.send(
        encodePtyInput(
          encoder.encode(`printf '${secretPtyMarker}_🦀\\n'; stty size\n`),
        ),
      );
      await waitFor(
        () =>
          wsState.outputTail.includes(`${secretPtyMarker}_🦀`) &&
          wsState.outputTail.includes("24 80"),
      );

      ws.send(encodeResize(120, 40));
      ws.send(encodePtyInput(encoder.encode("stty size\n")));
      await waitFor(() => wsState.outputTail.includes("40 120"));

      // 2. SIGINT control frame (split marker avoids matching PTY command echo)
      ws.send(
        encodePtyInput(
          encoder.encode("printf 'BLOCK_%s\\n' ING; sleep 30; echo NOPE\n"),
        ),
      );
      await waitFor(() => wsState.outputTail.includes("BLOCK_ING"));
      ws.send(encodeClientControl({ type: "signal", signal: "SIGINT" }));
      ws.send(encodePtyInput(encoder.encode("printf 'AFTER_%s\\n' CTRLC\n")));
      await waitFor(() => wsState.outputTail.includes("AFTER_CTRLC"));

      // 3. Deterministic 200,000-line output flood (~3.6 MB):
      // Hold ACKs until the 64 KiB window fills so waitForWindow() deterministically pauses.
      wsState.holdAcks = true;
      wsState.unackedWhileHeld = 0;
      ws.send(
        encodePtyInput(
          encoder.encode(
            "yes 0123456789abcdef | head -n 200000; printf 'FLOOD_%s\\n' COMPLETE\n",
          ),
        ),
      );
      await waitFor(() => wsState.unackedWhileHeld >= 64 * 1024);
      await new Promise((resolve) => setTimeout(resolve, 40));
      wsState.holdAcks = false;
      ws.send(encodeFlowAck(wsState.consumedBytes));
      await waitFor(
        () => wsState.outputTail.includes("FLOOD_COMPLETE"),
        20_000,
      );
      expect(wsState.totalOutputBytes).toBeGreaterThan(3_000_000);

      // 4. Clean exit
      ws.send(encodePtyInput(encoder.encode("exit 0\n")));
      await waitFor(() => wsState.exitCode !== null);
      expect(wsState.exitCode).toBe(0);

      // 5. Verify credit-based flow control paused at least once and zero PTY bytes leaked to logs
      const exitLog = logs.find((entry) => entry.event === "pty.exited");
      expect(exitLog).toBeDefined();
      expect(Number(exitLog?.meta?.pauseCount ?? 0)).toBeGreaterThan(0);

      const serializedLogs = JSON.stringify(logs);
      expect(serializedLogs).not.toContain(secretPtyMarker);
      expect(serializedLogs).not.toContain("0123456789abcdef");
      expect(serializedLogs).not.toContain(token);
      expect(
        logs.every((entry) => /^\d{4}-\d{2}-\d{2}T/.test(entry.timestamp)),
      ).toBe(true);
    } finally {
      await gw.stop();
    }
  });

  test("honors MSB_API_URL environment variable when constructing cloud provider", async () => {
    const seenAuth: Array<string | null> = [];
    const mockCloud = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        seenAuth.push(req.headers.get("authorization"));
        const url = new URL(req.url);
        if (req.method === "POST" && url.pathname === "/v1/sandboxes") {
          return Response.json({
            id: "sb-env-url-1",
            org_id: "org-1",
            name: "env-url",
            slug: "env-url",
            status: "running",
            status_reason: null,
            ephemeral: true,
            created_at: new Date().toISOString(),
            started_at: new Date().toISOString(),
            stopped_at: null,
            last_failure_message: null,
          });
        }
        return Response.json({ message: "ok" });
      },
    });

    const prevKey = process.env.MSB_API_KEY;
    const prevUrl = process.env.MSB_API_URL;
    process.env.MSB_API_KEY = "msb_env_url_test_key";
    process.env.MSB_API_URL = `http://127.0.0.1:${mockCloud.port}`;
    try {
      const adapter = new DockerHostingAdapter({
        mode: "cloud",
        hostname: "127.0.0.1",
        port: 0,
      });
      const provider = adapter.createProvider();
      const handle = await provider.createSandbox();
      expect(handle.id).toBe("sb-env-url-1");
      expect(seenAuth).toContain("Bearer msb_env_url_test_key");
      await provider.stopAndRemove(handle.id);
    } finally {
      if (prevKey === undefined) {
        delete process.env.MSB_API_KEY;
      } else {
        process.env.MSB_API_KEY = prevKey;
      }
      if (prevUrl === undefined) {
        delete process.env.MSB_API_URL;
      } else {
        process.env.MSB_API_URL = prevUrl;
      }
      mockCloud.stop(true);
    }
  });

  test("preserves client resize, stdin, and signal frames sent while provider.openPty() is pending", async () => {
    const events: string[] = [];
    let releaseOpen!: () => void;
    const openGate = new Promise<void>((resolve) => {
      releaseOpen = resolve;
    });
    let closeOutput!: () => void;
    const outputDone = new Promise<null>((resolve) => {
      closeOutput = () => resolve(null);
    });

    let currentCols = 80;
    let currentRows = 24;
    const slowProvider = {
      kind: "slow-mock-cloud",
      async createSandbox() {
        return {
          id: "sb_slow_1",
          name: "sb_slow_1",
          provider: "slow-mock-cloud",
          bootMs: 25,
        };
      },
      async openPty(_sandboxId: string, opts: { cols: number; rows: number }) {
        currentCols = opts.cols;
        currentRows = opts.rows;
        await openGate;
        return {
          id: "pty_slow_1",
          get cols() {
            return currentCols;
          },
          get rows() {
            return currentRows;
          },
          async read() {
            return await outputDone;
          },
          async writeStdin(data: Uint8Array) {
            events.push(`stdin:${decoder.decode(data)}`);
          },
          async resize(cols: number, rows: number) {
            currentCols = cols;
            currentRows = rows;
            events.push(`resize:${cols}x${rows}`);
          },
          async signal(sig: string) {
            events.push(`signal:${sig}`);
          },
          exited: outputDone.then(() => 0),
          async close() {
            closeOutput();
          },
        };
      },
      async stopAndRemove() {
        closeOutput();
      },
    };

    const gw = startGatewayServer({
      adapter: new DockerHostingAdapter({
        mode: "local",
        hostname: "127.0.0.1",
        port: 0,
        provider: slowProvider,
      }),
      logger: new AuditLogger(() => {}),
    });

    try {
      const token = gw.issueBootstrapToken("slow-pty-user");
      const { cookie, csrfToken } = await authenticateClient(gw.baseUrl, token);
      const createRes = await fetch(`${gw.baseUrl}/api/v1/sessions`, {
        method: "POST",
        headers: {
          Origin: gw.baseUrl,
          Cookie: cookie,
          "X-Spookbox-CSRF": csrfToken,
        },
      });
      const { sandboxId } = (await createRes.json()) as { sandboxId: string };

      const WebSocketCtor = WebSocket as unknown as new (
        url: string,
        opts: { headers: Record<string, string> },
      ) => WebSocket;
      const ws = new WebSocketCtor(
        `${gw.wsBaseUrl}/api/v1/sessions/${sandboxId}/pty?cols=80&rows=24`,
        { headers: { Origin: gw.baseUrl, Cookie: cookie } },
      );
      ws.binaryType = "arraybuffer";

      let readyCols = 0;
      let readyRows = 0;
      const readyPromise = new Promise<void>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error("Timed out waiting for ready")),
          5_000,
        );
        ws.addEventListener("message", (event) => {
          const frame = decodeFrame(new Uint8Array(event.data as ArrayBuffer));
          if (
            frame.type === FrameType.ServerControl &&
            frame.payload.type === "ready"
          ) {
            readyCols = frame.payload.cols;
            readyRows = frame.payload.rows;
            clearTimeout(timer);
            resolve();
          }
        });
      });

      await new Promise<void>((resolve) =>
        ws.addEventListener("open", () => resolve(), { once: true }),
      );

      // Send frames BEFORE openPty() resolves.
      ws.send(encodeResize(100, 30));
      ws.send(encodeResize(140, 44));
      ws.send(encodePtyInput(encoder.encode("echo early\n")));
      ws.send(encodeClientControl({ type: "signal", signal: "SIGINT" }));
      await new Promise((resolve) => setTimeout(resolve, 40));

      releaseOpen();
      await readyPromise;

      expect(readyCols).toBe(140);
      expect(readyRows).toBe(44);
      expect(events).toEqual([
        "resize:140x44",
        "stdin:echo early\n",
        "signal:SIGINT",
      ]);

      closeOutput();
      ws.close();
    } finally {
      await gw.stop();
    }
  });

  test("reserves immutable Cache-Control for hashed assets/ and requires revalidation for unhashed WASM", async () => {
    const { mkdtempSync, mkdirSync, writeFileSync, rmSync } = await import(
      "node:fs"
    );
    const { tmpdir } = await import("node:os");
    const path = await import("node:path");

    const dir = mkdtempSync(path.join(tmpdir(), "spookbox-static-"));
    mkdirSync(path.join(dir, "assets"), { recursive: true });
    mkdirSync(path.join(dir, "wasm"), { recursive: true });
    writeFileSync(path.join(dir, "index.html"), "<!doctype html><html/>");
    writeFileSync(path.join(dir, "assets", "app-abc123.js"), "console.log(1);");
    writeFileSync(
      path.join(dir, "wasm", "ghostty-vt.wasm"),
      new Uint8Array([0, 97, 115, 109]),
    );

    const gw = startGatewayServer({
      adapter: new DockerHostingAdapter({
        mode: "local",
        hostname: "127.0.0.1",
        port: 0,
        staticAssetsDir: dir,
      }),
      logger: new AuditLogger(() => {}),
    });

    try {
      const htmlRes = await fetch(`${gw.baseUrl}/`);
      expect(htmlRes.headers.get("cache-control")).toBe("no-store");

      const hashedRes = await fetch(`${gw.baseUrl}/assets/app-abc123.js`);
      expect(hashedRes.headers.get("cache-control")).toBe(
        "public, max-age=31536000, immutable",
      );

      const wasmRes = await fetch(`${gw.baseUrl}/wasm/ghostty-vt.wasm`);
      expect(wasmRes.headers.get("cache-control")).toBe(
        "public, max-age=0, must-revalidate",
      );
    } finally {
      await gw.stop();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("automatically stops and removes abandoned ephemeral sandboxes after last WebSocket closes", async () => {
    const removed: string[] = [];
    let closeOutput!: () => void;
    const outputDone = new Promise<null>((resolve) => {
      closeOutput = () => resolve(null);
    });
    const trackingProvider = {
      kind: "tracking-mock",
      async createSandbox() {
        return {
          id: "sb_abandoned_1",
          name: "sb_abandoned_1",
          provider: "tracking-mock",
          bootMs: 5,
        };
      },
      async openPty() {
        return {
          id: "pty_abandoned_1",
          cols: 80,
          rows: 24,
          async read() {
            return await outputDone;
          },
          async writeStdin() {},
          async resize() {},
          async signal() {},
          exited: outputDone.then(() => 0),
          async close() {
            closeOutput();
          },
        };
      },
      async stopAndRemove(id: string) {
        removed.push(id);
        closeOutput();
      },
    };

    const gw = startGatewayServer({
      adapter: new DockerHostingAdapter({
        mode: "local",
        hostname: "127.0.0.1",
        port: 0,
        provider: trackingProvider,
      }),
      logger: new AuditLogger(() => {}),
      abandonedSandboxGraceMs: 60,
    });

    try {
      const token = gw.issueBootstrapToken("abandon-user");
      const { cookie, csrfToken } = await authenticateClient(gw.baseUrl, token);
      const createRes = await fetch(`${gw.baseUrl}/api/v1/sessions`, {
        method: "POST",
        headers: {
          Origin: gw.baseUrl,
          Cookie: cookie,
          "X-Spookbox-CSRF": csrfToken,
        },
      });
      const { sandboxId } = (await createRes.json()) as { sandboxId: string };

      const WebSocketCtor = WebSocket as unknown as new (
        url: string,
        opts: { headers: Record<string, string> },
      ) => WebSocket;
      const ws = new WebSocketCtor(
        `${gw.wsBaseUrl}/api/v1/sessions/${sandboxId}/pty?cols=80&rows=24`,
        { headers: { Origin: gw.baseUrl, Cookie: cookie } },
      );
      ws.binaryType = "arraybuffer";

      await new Promise<void>((resolve) => {
        ws.addEventListener("message", (event) => {
          const frame = decodeFrame(new Uint8Array(event.data as ArrayBuffer));
          if (
            frame.type === FrameType.ServerControl &&
            frame.payload.type === "ready"
          ) {
            resolve();
          }
        });
      });

      // While connected, sandbox must NOT be cleaned up even beyond grace period.
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(removed).toEqual([]);

      // Simulate abrupt browser reload/close without explicit DELETE.
      ws.close();
      await new Promise((resolve) => setTimeout(resolve, 160));
      expect(removed).toEqual(["sb_abandoned_1"]);
    } finally {
      await gw.stop();
    }
  });
});
