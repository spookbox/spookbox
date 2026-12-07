#!/usr/bin/env bun
import {
  MicrosandboxLocalProvider,
  probeMicrosandboxNative,
} from "../packages/sandbox-provider/src/index.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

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

async function main(): Promise<void> {
  const probe = await probeMicrosandboxNative();
  process.stdout.write(
    `Local @microsandbox/local probe: ${JSON.stringify(probe)}\n`,
  );
  if (!probe.available) {
    throw new Error(
      `Native @microsandbox/local addon failed to load: ${probe.error ?? "unknown error"}`,
    );
  }

  const provider = new MicrosandboxLocalProvider({
    defaultImage: process.env.SPOOKBOX_LOCAL_IMAGE ?? "alpine:latest",
    ...(process.env.MSB_HOME ? { home: process.env.MSB_HOME } : {}),
    autoInstallRuntime: process.env.SPOOKBOX_LOCAL_AUTO_INSTALL === "true",
  });

  const sandbox = await provider.createSandbox({
    ephemeral: true,
    maxDurationSecs: 300,
    idleTimeoutSecs: 180,
  });
  process.stdout.write(
    `Created ephemeral local microVM ${sandbox.id} (${sandbox.name}) in ${sandbox.bootMs}ms\n`,
  );

  try {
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
      process.stdout.write(
        "1. Interactive local microVM PTY echo + UTF-8 + initial size: PASS\n",
      );

      await pty.resize(132, 43);
      await pty.writeStdin(encoder.encode("stty size\n"));
      await readUntil(
        () => pty.read(),
        (s) => s.includes("43 132"),
      );
      process.stdout.write("2. Live SIGWINCH resize (132x43): PASS\n");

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
      process.stdout.write("3. SIGINT signal delivery: PASS\n");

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
      process.stdout.write(
        `4. Flood 200k lines: PASS (${floodBytes} bytes in ${Math.round(performance.now() - floodStart)}ms)\n`,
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
      process.stdout.write(`5. Clean exit: PASS (code=${code})\n`);
    } finally {
      await pty.close();
    }
  } finally {
    await provider.stopAndRemove(sandbox.id);
    process.stdout.write(`Destroyed ephemeral local microVM ${sandbox.id}\n`);
  }
}

await main();
