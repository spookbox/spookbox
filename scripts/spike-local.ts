#!/usr/bin/env bun
import {
  MicrosandboxLocalProvider,
  probeMicrosandboxNative,
  type SandboxProgressEvent,
} from "../packages/sandbox-provider/src/index.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function formatElapsed(startedAt: number): string {
  const ms = performance.now() - startedAt;
  return ms >= 1000 ? `+${(ms / 1000).toFixed(1)}s` : `+${Math.round(ms)}ms`;
}

async function readUntil(
  read: () => Promise<Uint8Array | null>,
  predicate: (acc: string) => boolean,
  timeoutMs = 20_000,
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
        `Timed out waiting for local microVM PTY output. Tail=${JSON.stringify(acc.slice(-256))}`,
      );
    }
    if (chunk === null) break;
    acc += decoder.decode(chunk, { stream: true });
    if (predicate(acc)) return acc;
  }
  throw new Error(
    `Local microVM PTY predicate unmet. Tail=${JSON.stringify(acc.slice(-256))}`,
  );
}

function parseLogLevel(
  raw: string | undefined,
): "trace" | "debug" | "info" | "warn" | "error" | undefined {
  if (
    raw === "trace" ||
    raw === "debug" ||
    raw === "info" ||
    raw === "warn" ||
    raw === "error"
  ) {
    return raw;
  }
  return undefined;
}

async function main(): Promise<void> {
  const startedAt = performance.now();
  const log = (msg: string) => {
    process.stdout.write(`[${formatElapsed(startedAt)}] ${msg}\n`);
  };

  const probe = await probeMicrosandboxNative();
  log(`Local @microsandbox/local probe: ${JSON.stringify(probe)}`);
  if (!probe.available) {
    throw new Error(
      `Native @microsandbox/local addon failed to load: ${probe.error ?? "unknown error"}`,
    );
  }
  if (
    probe.runtimeInstalled &&
    probe.runtimeVersion &&
    probe.runtimeVersion !== "0.8.3"
  ) {
    log(
      `WARNING: resolved msb runtime version (${probe.runtimeVersion}) differs from SDK 0.8.3 (${probe.msbPath ?? "unknown path"})`,
    );
  }

  const logLevel = parseLogLevel(process.env.SPOOKBOX_LOCAL_LOG_LEVEL);
  const provider = new MicrosandboxLocalProvider({
    defaultImage: process.env.SPOOKBOX_LOCAL_IMAGE ?? "alpine:latest",
    ...(process.env.MSB_HOME ? { home: process.env.MSB_HOME } : {}),
    autoInstallRuntime: process.env.SPOOKBOX_LOCAL_AUTO_INSTALL === "true",
    ...(logLevel ? { logLevel } : {}),
  });

  const bootTimeoutMs = Number.parseInt(
    process.env.SPOOKBOX_LOCAL_BOOT_TIMEOUT_MS ?? "120000",
    10,
  );
  const abortController = new AbortController();
  const onSigint = () => {
    log("SIGINT received — cancelling local microVM creation...");
    abortController.abort();
  };
  process.once("SIGINT", onSigint);

  let lastProgressAt = performance.now();
  let lastByteLogAt = 0;
  let lastStatus = "initializing";
  const onProgress = (event: SandboxProgressEvent) => {
    const now = performance.now();
    lastProgressAt = now;
    lastStatus = `${event.stage}: ${event.message}`;
    // Throttle high-frequency byte progress lines to 4/sec while always printing phase changes.
    if (event.completedBytes !== undefined && now - lastByteLogAt < 250) {
      return;
    }
    if (event.completedBytes !== undefined) {
      lastByteLogAt = now;
    }
    log(`${event.stage}: ${event.message}`);
  };

  const heartbeat = setInterval(() => {
    if (performance.now() - lastProgressAt >= 4_500) {
      log(
        `still working (last: ${lastStatus}; set SPOOKBOX_LOCAL_LOG_LEVEL=debug for VM runtime logs)...`,
      );
    }
  }, 5_000);
  const bootTimer = setTimeout(() => {
    log(
      `Timed out after ${bootTimeoutMs}ms waiting for local microVM creation (last: ${lastStatus}); cancelling...`,
    );
    abortController.abort();
  }, bootTimeoutMs);

  let sandbox: Awaited<ReturnType<typeof provider.createSandbox>>;
  try {
    sandbox = await provider.createSandbox({
      ephemeral: true,
      maxDurationSecs: 300,
      idleTimeoutSecs: 180,
      onProgress,
      signal: abortController.signal,
    });
  } finally {
    clearInterval(heartbeat);
    clearTimeout(bootTimer);
    process.off("SIGINT", onSigint);
  }
  log(
    `Created ephemeral local microVM ${sandbox.id} (${sandbox.name}) in ${sandbox.bootMs}ms`,
  );

  try {
    log("Opening interactive /bin/sh PTY (80x24)...");
    const pty = await provider.openPty(sandbox.id, {
      command: "/bin/sh",
      cols: 80,
      rows: 24,
    });
    try {
      await pty.writeStdin(
        encoder.encode("printf 'LOCAL_VM_UTF8_%s\\n' 'héllo_🦀'; stty size\n"),
      );
      await readUntil(
        () => pty.read(),
        (s) => s.includes("LOCAL_VM_UTF8_héllo_🦀") && s.includes("24 80"),
      );
      log("1. Interactive local microVM PTY echo + UTF-8 + initial size: PASS");

      await pty.resize(132, 43);
      await pty.writeStdin(encoder.encode("stty size\n"));
      await readUntil(
        () => pty.read(),
        (s) => s.includes("43 132"),
      );
      log("2. Live SIGWINCH resize (132x43): PASS");

      await pty.writeStdin(
        encoder.encode("printf 'WAIT_%s\\n' SIG; sleep 30; echo NOPE\n"),
      );
      await readUntil(
        () => pty.read(),
        (s) => s.includes("WAIT_SIG"),
      );
      await pty.signal("SIGINT");
      await pty.writeStdin(encoder.encode("printf 'SIG_%s\\n' OK\n"));
      await readUntil(
        () => pty.read(),
        (s) => s.includes("SIG_OK"),
      );
      log("3. SIGINT signal delivery: PASS");

      const floodStart = performance.now();
      await pty.writeStdin(
        encoder.encode(
          "yes 0123456789abcdef | head -n 200000; printf 'FLOOD_%s\\n' DONE\n",
        ),
      );
      let floodBytes = 0;
      let tail = "";
      const deadline = Date.now() + 30_000;
      while (Date.now() < deadline) {
        const chunk = await pty.read();
        if (chunk === null) break;
        floodBytes += chunk.byteLength;
        tail = (tail + decoder.decode(chunk, { stream: true })).slice(-256);
        if (tail.includes("FLOOD_DONE")) break;
      }
      if (!tail.includes("FLOOD_DONE") || floodBytes < 3_000_000) {
        throw new Error(`Local microVM flood incomplete: bytes=${floodBytes}`);
      }
      log(
        `4. Flood 200k lines: PASS (${floodBytes} bytes in ${Math.round(performance.now() - floodStart)}ms)`,
      );

      await pty.writeStdin(encoder.encode("exit 0\n"));
      const exitDeadline = Date.now() + 10_000;
      while (Date.now() < exitDeadline) {
        const chunk = await Promise.race([
          pty.read(),
          new Promise<"timeout">((resolve) =>
            setTimeout(
              () => resolve("timeout"),
              Math.max(10, exitDeadline - Date.now()),
            ),
          ),
        ]);
        if (chunk === "timeout") {
          throw new Error(
            "Timed out draining local microVM PTY stream to EOF on exit",
          );
        }
        if (chunk === null) break;
      }
      const code = await pty.exited;
      log(`5. Clean exit: PASS (code=${code})`);
    } finally {
      await pty.close();
    }
  } finally {
    await provider.stopAndRemove(sandbox.id);
    log(`Destroyed ephemeral local microVM ${sandbox.id}`);
  }
}

await main();
