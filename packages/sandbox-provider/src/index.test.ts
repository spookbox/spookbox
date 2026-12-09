import { describe, expect, test } from "bun:test";
import {
  AgentEnvelopeCodec,
  encodePayload,
  typedMessage,
} from "@microsandbox/agent-client";
import {
  MicrosandboxCloudProvider,
  type MicrosandboxExecEvent,
  type MicrosandboxLocalModule,
  MicrosandboxLocalProvider,
  probeMicrosandboxNative,
  TestPtyProvider,
} from "./index.ts";

const decoder = new TextDecoder();
const encoder = new TextEncoder();

async function readUntil(
  read: () => Promise<Uint8Array | null>,
  predicate: (accumulated: string) => boolean,
  timeoutMs = 5_000,
): Promise<string> {
  let acc = "";
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const chunk = await Promise.race([
      read(),
      new Promise<"timeout">((resolve) =>
        setTimeout(
          () => resolve("timeout"),
          Math.max(10, deadline - Date.now()),
        ),
      ),
    ]);
    if (chunk === "timeout") {
      throw new Error(
        `Timed out waiting for PTY output. Accumulated: ${JSON.stringify(acc)}`,
      );
    }
    if (chunk === null) break;
    acc += decoder.decode(chunk, { stream: true });
    if (predicate(acc)) return acc;
  }
  throw new Error(
    `Predicate not satisfied. Accumulated: ${JSON.stringify(acc)}`,
  );
}

function packAgentFrame(
  id: number,
  flags: number,
  body: Uint8Array,
): Uint8Array {
  const out = new Uint8Array(4 + 5 + body.byteLength);
  const view = new DataView(out.buffer);
  view.setUint32(0, 5 + body.byteLength, false);
  view.setUint32(4, id, false);
  out[8] = flags;
  out.set(body, 9);
  return out;
}

describe("TestPtyProvider (test-only harness for CI without /dev/kvm)", () => {
  test("spawns interactive PTY, echoes UTF-8/graphemes, resizes via SIGWINCH, and exits cleanly", async () => {
    const provider = new TestPtyProvider({ defaultShell: "/bin/sh" });
    const sandbox = await provider.createSandbox();
    const pty = await provider.openPty(sandbox.id, {
      command: "/bin/sh",
      cols: 80,
      rows: 24,
    });

    try {
      await pty.writeStdin(
        encoder.encode("printf 'OK_UTF8:héllo_🦀\\n'; stty size\n"),
      );
      const first = await readUntil(
        () => pty.read(),
        (text) => text.includes("OK_UTF8:héllo_🦀") && text.includes("24 80"),
      );
      expect(first).toContain("OK_UTF8:héllo_🦀");
      expect(first).toContain("24 80");

      await pty.resize(132, 43);
      await pty.writeStdin(encoder.encode("stty size\n"));
      const resized = await readUntil(
        () => pty.read(),
        (text) => text.includes("43 132"),
      );
      expect(resized).toContain("43 132");

      await pty.writeStdin(encoder.encode("exit 0\n"));
      expect(await pty.exited).toBe(0);
    } finally {
      await pty.close();
      await provider.stopAndRemove(sandbox.id);
    }
  });

  test("delivers SIGINT to interrupt a blocking command", async () => {
    const provider = new TestPtyProvider({ defaultShell: "/bin/sh" });
    const sandbox = await provider.createSandbox();
    const pty = await provider.openPty(sandbox.id, {
      command: "/bin/sh",
      cols: 80,
      rows: 24,
    });

    try {
      await pty.writeStdin(
        encoder.encode("echo READY; sleep 30; echo AFTER\n"),
      );
      await readUntil(
        () => pty.read(),
        (text) => text.includes("READY"),
      );

      await pty.signal("SIGINT");
      await pty.writeStdin(encoder.encode("echo INTERRUPTED_OK\n"));
      const out = await readUntil(
        () => pty.read(),
        (text) => text.includes("INTERRUPTED_OK"),
      );
      expect(out).toContain("INTERRUPTED_OK");
    } finally {
      await pty.close();
      await provider.stopAndRemove(sandbox.id);
    }
  });

  test("pauses interactive bash foreground job via kernel tcflow without WIFSTOPPED or dropped lines when reader stalls", async () => {
    const provider = new TestPtyProvider({
      defaultShell: "/bin/bash",
      maxQueuedBytes: 128 * 1024, // 32 KiB high-water forces multiple pauses over ~440 KiB output
    });
    const sandbox = await provider.createSandbox();
    const pty = await provider.openPty(sandbox.id, {
      command: "/bin/bash",
      args: ["-i"],
      cols: 80,
      rows: 24,
    });

    try {
      // Disable software IXON and run a multi-process foreground pipeline producing ~440 KiB while reader stalls.
      await pty.writeStdin(
        encoder.encode(
          "stty -ixon; seq -f 'LINE_%06g_0123456789' 1 20000 | cat; printf 'BOUND_%s\\n' OK; exit 0\n",
        ),
      );
      await new Promise((resolve) => setTimeout(resolve, 250));

      let full = "";
      const deadline = Date.now() + 15_000;
      while (Date.now() < deadline) {
        const chunk = await pty.read();
        if (chunk === null) break;
        full += decoder.decode(chunk, { stream: true });
      }
      expect(full).toContain("LINE_000001_0123456789");
      expect(full).toContain("LINE_010000_0123456789");
      expect(full).toContain("LINE_020000_0123456789");
      expect(full).toContain("BOUND_OK");
      expect(full).not.toContain("Stopped");
      expect(await pty.exited).toBe(0);
    } finally {
      await pty.close();
      await provider.stopAndRemove(sandbox.id);
    }
  });
});

describe("MicrosandboxCloudProvider (CBOR WebSocket relay contract)", () => {
  test("creates sandbox, authenticates WS upgrade, streams CBOR PTY exec/stdin/resize/signal/exit, and cleans up", async () => {
    const expectedKey = "msb_test_secret_contract_key";
    const codec = new AgentEnvelopeCodec();
    const receivedEvents: string[] = [];
    let stopped = false;
    let deleted = false;
    let recvBuffer = new Uint8Array(0);
    let activeStreamId = 0;
    const observed: {
      resize: { rows: number; cols: number } | null;
      signal: number | null;
    } = { resize: null, signal: null };

    const server = Bun.serve<{ auth: string }>({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req, srv) {
        const auth = req.headers.get("authorization");
        if (auth !== `Bearer ${expectedKey}`) {
          return new Response("unauthorized", { status: 401 });
        }
        const url = new URL(req.url);
        if (req.method === "POST" && url.pathname === "/v1/sandboxes") {
          return Response.json({
            id: "sb-mock-1",
            org_id: "org-1",
            name: "spookbox-test",
            slug: "spookbox-test",
            status: "running",
            status_reason: null,
            ephemeral: true,
            created_at: new Date().toISOString(),
            started_at: new Date().toISOString(),
            stopped_at: null,
            last_failure_message: null,
          });
        }
        if (
          req.method === "GET" &&
          url.pathname === "/v1/sandboxes/sb-mock-1/agent"
        ) {
          const upgraded = srv.upgrade(req, { data: { auth } });
          if (upgraded) return undefined;
          return new Response("upgrade failed", { status: 400 });
        }
        if (
          req.method === "POST" &&
          url.pathname === "/v1/sandboxes/sb-mock-1/stop"
        ) {
          stopped = true;
          return Response.json({ id: "sb-mock-1", status: "stopped" });
        }
        if (
          req.method === "DELETE" &&
          url.pathname === "/v1/sandboxes/sb-mock-1"
        ) {
          deleted = true;
          return Response.json({ message: "deleted" });
        }
        return new Response("not found", { status: 404 });
      },
      websocket: {
        open(ws) {
          // Send microsandbox current relay prologue [start=1, endExclusive=1024] + core.ready
          const prologue = new Uint8Array(8);
          const pv = new DataView(prologue.buffer);
          pv.setUint32(0, 1, false);
          pv.setUint32(4, 1024, false);
          const readyBody = codec.encode(
            5,
            "core.ready",
            encodePayload(
              typedMessage("core.ready", { agent_version: "0.8.3" }),
            ),
          );
          const readyFrame = packAgentFrame(0, 0, readyBody);
          const combined = new Uint8Array(
            prologue.byteLength + readyFrame.byteLength,
          );
          combined.set(prologue, 0);
          combined.set(readyFrame, prologue.byteLength);
          ws.sendBinary(combined);
        },
        message(ws, message) {
          const chunk =
            typeof message === "string"
              ? encoder.encode(message)
              : new Uint8Array(message);
          const merged = new Uint8Array(
            recvBuffer.byteLength + chunk.byteLength,
          );
          merged.set(recvBuffer, 0);
          merged.set(chunk, recvBuffer.byteLength);
          recvBuffer = merged;

          while (recvBuffer.byteLength >= 4) {
            const view = new DataView(
              recvBuffer.buffer,
              recvBuffer.byteOffset,
              recvBuffer.byteLength,
            );
            const frameLen = view.getUint32(0, false);
            if (recvBuffer.byteLength < 4 + frameLen) break;
            const id = view.getUint32(4, false);
            const flags = recvBuffer[8] ?? 0;
            const body = recvBuffer.subarray(9, 4 + frameLen);
            recvBuffer = recvBuffer.subarray(4 + frameLen);

            const inbound = codec.decode({ id, flags, body });
            receivedEvents.push(inbound.type);

            if (inbound.type === "core.exec.request") {
              activeStreamId = id;
              const started = codec.encode(
                5,
                "core.exec.started",
                encodePayload(typedMessage("core.exec.started", { pid: 42 })),
              );
              ws.sendBinary(packAgentFrame(id, 0, started));
              const banner = codec.encode(
                5,
                "core.exec.stdout",
                encodePayload(
                  typedMessage("core.exec.stdout", {
                    data: encoder.encode("CBOR_READY\n"),
                  }),
                ),
              );
              ws.sendBinary(packAgentFrame(id, 0, banner));
            } else if (inbound.type === "core.exec.stdin") {
              const payload = inbound.decodePayload() as { data: Uint8Array };
              const echoed = codec.encode(
                5,
                "core.exec.stdout",
                encodePayload(
                  typedMessage("core.exec.stdout", { data: payload.data }),
                ),
              );
              ws.sendBinary(packAgentFrame(activeStreamId, 0, echoed));
            } else if (inbound.type === "core.exec.resize") {
              observed.resize = inbound.decodePayload() as {
                rows: number;
                cols: number;
              };
            } else if (inbound.type === "core.exec.signal") {
              const payload = inbound.decodePayload() as { signal: number };
              observed.signal = payload.signal;
              const exited = codec.encode(
                5,
                "core.exec.exited",
                encodePayload(typedMessage("core.exec.exited", { code: 130 })),
              );
              ws.sendBinary(packAgentFrame(activeStreamId, 1, exited));
            }
          }
        },
      },
    });

    try {
      const provider = new MicrosandboxCloudProvider({
        apiKey: expectedKey,
        apiUrl: `http://127.0.0.1:${server.port}`,
      });
      const sb = await provider.createSandbox();
      expect(sb.id).toBe("sb-mock-1");

      const pty = await provider.openPty(sb.id, {
        command: "/bin/sh",
        cols: 80,
        rows: 24,
      });

      const first = await readUntil(
        () => pty.read(),
        (s) => s.includes("CBOR_READY"),
      );
      expect(first).toContain("CBOR_READY");

      await pty.writeStdin(encoder.encode("hello_cbor_🦀"));
      const echoed = await readUntil(
        () => pty.read(),
        (s) => s.includes("hello_cbor_🦀"),
      );
      expect(echoed).toContain("hello_cbor_🦀");

      await pty.resize(120, 40);
      await pty.signal("SIGINT");

      // Drain to EOF after core.exec.exited
      expect(await pty.read()).toBeNull();
      expect(await pty.exited).toBe(130);
      expect(observed.resize).toEqual({ rows: 40, cols: 120 });
      expect(observed.signal).toBe(2);
      expect(receivedEvents).toEqual([
        "core.exec.request",
        "core.exec.stdin",
        "core.exec.resize",
        "core.exec.signal",
      ]);

      await pty.close();
      await provider.stopAndRemove(sb.id);
      expect(stopped).toBe(true);
      expect(deleted).toBe(true);
    } finally {
      server.stop(true);
    }
  });
});

describe("MicrosandboxLocalProvider (@microsandbox/local contract)", () => {
  test("creates local microVM via LocalContext, opens TTY stream, resizes (rows, cols), delivers signals, and retries transient destroy failure", async () => {
    const builderCalls: Record<string, unknown> = {};
    const execConfig: Record<string, unknown> = {};
    const resizes: Array<{ rows: number; cols: number }> = [];
    const signals: number[] = [];
    const writes: string[] = [];
    let killCalled = false;
    let destroyAttempts = 0;

    const events: Array<MicrosandboxExecEvent | null> = [
      { kind: "started", pid: 7 },
      { kind: "stdout", data: encoder.encode("LOCAL_MICROVM_READY\n") },
      { kind: "stderr", data: encoder.encode("ERR_CHUNK\n") },
      { kind: "exited", code: 130 },
      null,
    ];

    const fakeModule: MicrosandboxLocalModule = {
      isRuntimeInstalled: () => true,
      LocalContext: class FakeLocalContext {
        constructor(opts?: { home?: string; configPath?: string }) {
          builderCalls.contextOpts = opts;
        }
        sandboxes = {
          builder(name: string) {
            builderCalls.name = name;
            const b = {
              image(v: string) {
                builderCalls.image = v;
                return b;
              },
              cpus(v: number) {
                builderCalls.cpus = v;
                return b;
              },
              memory(v: number) {
                builderCalls.memory = v;
                return b;
              },
              rootDisk(v: number) {
                builderCalls.rootDisk = v;
                return b;
              },
              ephemeral(v: boolean) {
                builderCalls.ephemeral = v;
                return b;
              },
              maxDurationSeconds(v: number) {
                builderCalls.maxDurationSeconds = v;
                return b;
              },
              idleTimeoutSeconds(v: number) {
                builderCalls.idleTimeoutSeconds = v;
                return b;
              },
              deploymentProfile(v: string) {
                builderCalls.deploymentProfile = v;
                return b;
              },
              replace() {
                builderCalls.replace = true;
                return b;
              },
              async create() {
                return {
                  id: "msb_local_vm_1",
                  name,
                  async execStreamWith(
                    cmd: string,
                    configure: Parameters<
                      MicrosandboxLocalModule["LocalContext"] extends new (
                        ...a: never[]
                      ) => infer C
                        ? C extends {
                            sandboxes: {
                              builder(n: string): {
                                create(): Promise<infer S>;
                              };
                            };
                          }
                          ? S extends { execStreamWith: infer F }
                            ? F
                            : never
                          : never
                        : never
                    >[1],
                  ) {
                    execConfig.cmd = cmd;
                    const eb = {
                      args(a: string[]) {
                        execConfig.args = a;
                        return eb;
                      },
                      cwd(c: string) {
                        execConfig.cwd = c;
                        return eb;
                      },
                      envs(e: Record<string, string>) {
                        execConfig.envs = e;
                        return eb;
                      },
                      stdinPipe() {
                        execConfig.stdinPipe = true;
                        return eb;
                      },
                      tty(t: boolean) {
                        execConfig.tty = t;
                        return eb;
                      },
                    };
                    configure(eb);
                    return {
                      async recv() {
                        return events.shift() ?? null;
                      },
                      async takeStdin() {
                        return {
                          async write(data: Uint8Array | string) {
                            writes.push(
                              typeof data === "string"
                                ? data
                                : decoder.decode(data),
                            );
                          },
                          async close() {},
                        };
                      },
                      async wait() {
                        return { code: 130, success: false };
                      },
                      async signal(sig: number) {
                        signals.push(sig);
                      },
                      async kill() {
                        killCalled = true;
                      },
                      async resize(rows: number, cols: number) {
                        resizes.push({ rows, cols });
                      },
                    };
                  },
                  async destroy() {
                    destroyAttempts += 1;
                    if (destroyAttempts === 1) {
                      throw new Error("transient destroy timeout");
                    }
                  },
                };
              },
            };
            return b;
          },
        };
      },
    };

    const provider = new MicrosandboxLocalProvider({
      defaultImage: "alpine:3.21",
      home: "/tmp/msb-home-test",
      loadModule: async () => fakeModule,
    });

    const handle = await provider.createSandbox({
      name: "local-vm-test",
      vcpus: 2,
      memoryMib: 1024,
      diskSizeMib: 2048,
      ephemeral: true,
    });
    expect(handle.id).toBe("msb_local_vm_1");
    expect(handle.provider).toBe("microsandbox-local");
    expect(builderCalls.image).toBe("alpine:3.21");
    expect(builderCalls.cpus).toBe(2);
    expect(builderCalls.memory).toBe(1024);
    expect(builderCalls.rootDisk).toBe(2048);
    expect(builderCalls.ephemeral).toBe(true);
    expect(builderCalls.deploymentProfile).toBe("single-tenant");
    expect(builderCalls.contextOpts).toEqual({ home: "/tmp/msb-home-test" });

    const pty = await provider.openPty(handle.id, {
      command: "/bin/sh",
      args: ["-l"],
      cwd: "/workspace",
      cols: 80,
      rows: 24,
    });
    expect(execConfig.cmd).toBe("/bin/sh");
    expect(execConfig.args).toEqual(["-l"]);
    expect(execConfig.cwd).toBe("/workspace");
    expect(execConfig.tty).toBe(true);
    expect(execConfig.stdinPipe).toBe(true);
    // Initial resize passes (rows=24, cols=80)
    expect(resizes).toEqual([{ rows: 24, cols: 80 }]);

    await pty.writeStdin(encoder.encode("hello_local_vm\n"));
    expect(writes).toEqual(["hello_local_vm\n"]);

    await pty.resize(132, 43);
    expect(resizes[1]).toEqual({ rows: 43, cols: 132 });

    await pty.signal("SIGINT");
    await pty.signal("SIGKILL");
    expect(signals).toEqual([2]);
    expect(killCalled).toBe(true);

    const first = await pty.read();
    expect(decoder.decode(first ?? new Uint8Array())).toBe(
      "LOCAL_MICROVM_READY\n",
    );
    const second = await pty.read();
    expect(decoder.decode(second ?? new Uint8Array())).toBe("ERR_CHUNK\n");
    expect(await pty.read()).toBeNull();
    expect(await pty.exited).toBe(130);

    // Transient destroy failure retains tracking so retry succeeds.
    await expect(provider.stopAndRemove(handle.id)).rejects.toThrow(
      /transient destroy timeout/,
    );
    await provider.stopAndRemove(handle.id);
    expect(destroyAttempts).toBe(2);
  });

  test("fails closed with clear instructions when msb runtime is not installed and autoInstallRuntime is false", async () => {
    const provider = new MicrosandboxLocalProvider({
      autoInstallRuntime: false,
      loadModule: async () => ({
        isRuntimeInstalled: () => false,
        LocalContext: class UnusedContext {
          sandboxes = {
            builder() {
              throw new Error("should not reach builder");
            },
          };
        },
      }),
    });

    await expect(provider.createSandbox()).rejects.toThrow(
      /Local microsandbox runtime.*not installed/i,
    );
  });

  test("streams real-time image pull and VM startup progress via createWithProgress() and cancels on AbortSignal", async () => {
    const progressLog: Array<{ stage: string; message: string }> = [];
    let cancelCalled = false;

    const fakeModule: MicrosandboxLocalModule = {
      isRuntimeInstalled: () => true,
      resolveRuntime: () => ({
        msbPath: "/Users/dev/.microsandbox/msb",
        libkrunfwPath: "/Users/dev/.microsandbox/libkrunfw.dylib",
        origin: "home",
      }),
      LocalContext: class ProgressContext {
        sandboxes = {
          builder(name: string) {
            const b = {
              image: () => b,
              cpus: () => b,
              memory: () => b,
              rootDisk: () => b,
              ephemeral: () => b,
              maxDurationSeconds: () => b,
              idleTimeoutSeconds: () => b,
              deploymentProfile: () => b,
              replace: () => b,
              async create() {
                throw new Error(
                  "should use createWithProgress() when available",
                );
              },
              async createWithProgress() {
                return {
                  cancel() {
                    cancelCalled = true;
                  },
                  async *[Symbol.asyncIterator]() {
                    yield { kind: "resolving", reference: "alpine:latest" };
                    yield {
                      kind: "layerDownloadProgress",
                      layerIndex: 0,
                      downloadedBytes: 1024 * 1024,
                      totalBytes: 2 * 1024 * 1024,
                    };
                    yield { kind: "stitchWritingVmdk" };
                    yield { kind: "startup", phase: "activating" };
                  },
                  async awaitSandbox() {
                    return {
                      id: "msb_prog_1",
                      name,
                      async execStreamWith() {
                        throw new Error("unused");
                      },
                      async destroy() {},
                    };
                  },
                };
              },
            };
            return b;
          },
        };
      },
    };

    const provider = new MicrosandboxLocalProvider({
      loadModule: async () => fakeModule,
    });
    const ac = new AbortController();
    const handle = await provider.createSandbox({
      onProgress: (ev) =>
        progressLog.push({ stage: ev.stage, message: ev.message }),
      signal: ac.signal,
    });
    expect(handle.id).toBe("msb_prog_1");
    expect(cancelCalled).toBe(false);
    expect(progressLog.some((e) => e.stage === "runtime")).toBe(true);
    expect(
      progressLog.some((e) => e.stage === "image" && e.message.includes("50%")),
    ).toBe(true);
    expect(
      progressLog.some(
        (e) => e.stage === "image" && e.message.includes("VMDK"),
      ),
    ).toBe(true);
    expect(
      progressLog.some(
        (e) => e.stage === "startup" && e.message.includes("activating"),
      ),
    ).toBe(true);
    expect(progressLog[progressLog.length - 1]?.stage).toBe("ready");

    // Verify pre-aborted signal calls creation.cancel().
    const aborted = new AbortController();
    aborted.abort();
    await provider.createSandbox({ signal: aborted.signal });
    expect(cancelCalled).toBe(true);
  });
});

describe("probeMicrosandboxNative", () => {
  test("loads real @microsandbox/local N-API binding under Bun without throwing", async () => {
    const result = await probeMicrosandboxNative();
    expect(result.runtime).toStartWith("bun@");
    expect(result.available).toBe(true);
    expect(result.exportCount).toBeGreaterThan(0);
    expect(result.hasContextApi).toBe(true);
    expect(result.hasSandboxApi).toBe(true);
    expect(typeof result.runtimeInstalled).toBe("boolean");
  });
});
