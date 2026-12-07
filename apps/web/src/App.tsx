import type { ServerControlMessage } from "@spookbox/protocol";
import {
  mountTerminal,
  type TerminalDimensions,
  type TerminalEngine,
  type TerminalSurface,
} from "@spookbox/terminal-adapter";
import { useEffect, useRef, useState } from "react";
import { BinaryPtyClient, extractAndStripBootstrapToken } from "./ws-client.ts";

function resolveEngineFromQuery(): TerminalEngine {
  const params = new URLSearchParams(window.location.search);
  return params.get("engine") === "ghostty-web" ? "ghostty-web" : "restty";
}

function buildWsUrl(sandboxId: string, dims: TerminalDimensions): string {
  const scheme = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${scheme}//${window.location.host}/api/v1/sessions/${encodeURIComponent(sandboxId)}/pty?cols=${dims.cols}&rows=${dims.rows}`;
}

let cachedCsrfToken: string | null = null;
let inFlightAuth: Promise<string> | null = null;

async function ensureCsrfToken(): Promise<string> {
  if (cachedCsrfToken) {
    return cachedCsrfToken;
  }
  if (inFlightAuth) {
    return await inFlightAuth;
  }

  inFlightAuth = (async () => {
    const token = extractAndStripBootstrapToken(
      window.location,
      window.history,
    );
    if (token) {
      const authRes = await fetch("/api/v1/auth/exchange", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      if (authRes.ok) {
        const authJson = (await authRes.json()) as { csrfToken: string };
        cachedCsrfToken = authJson.csrfToken;
        return cachedCsrfToken;
      }
      // Fall through to cookie session recovery in case a stale URL with an
      // already-consumed #token= was reopened in an authenticated browser.
    }

    const sessionRes = await fetch("/api/v1/auth/session", {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    if (sessionRes.ok) {
      const sessionJson = (await sessionRes.json()) as { csrfToken: string };
      cachedCsrfToken = sessionJson.csrfToken;
      return cachedCsrfToken;
    }

    throw new Error(
      "Missing or expired session; launch via the spookbox gateway bootstrap URL",
    );
  })();

  try {
    return await inFlightAuth;
  } finally {
    inFlightAuth = null;
  }
}

export function App() {
  const [engine, setEngine] = useState<TerminalEngine>(resolveEngineFromQuery);
  const [backend, setBackend] = useState<string>("initializing");
  const [status, setStatus] = useState<string>("booting");
  const [provider, setProvider] = useState<string>("—");
  const [bootMs, setBootMs] = useState<number | null>(null);
  const [dims, setDims] = useState<TerminalDimensions>({ cols: 80, rows: 24 });
  const [rxBytes, setRxBytes] = useState<number>(0);
  const [ackedBytes, setAckedBytes] = useState<number>(0);
  const [cspViolations, setCspViolations] = useState<number>(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const clientRef = useRef<BinaryPtyClient | null>(null);

  useEffect(() => {
    const onViolation = () => {
      setCspViolations((count) => count + 1);
    };
    document.addEventListener("securitypolicyviolation", onViolation);
    return () => {
      document.removeEventListener("securitypolicyviolation", onViolation);
    };
  }, []);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    let cancelled = false;
    let surface: TerminalSurface | null = null;
    let ptyClient: BinaryPtyClient | null = null;
    let effectSandboxId: string | null = null;
    let effectCsrfToken: string | null = null;

    const deleteSandbox = async (sbId: string, csrf: string) => {
      try {
        await fetch(`/api/v1/sessions/${encodeURIComponent(sbId)}`, {
          method: "DELETE",
          credentials: "same-origin",
          keepalive: true,
          headers: { "X-Spookbox-CSRF": csrf },
        });
      } catch {
        // Best-effort cleanup on unmount/engine swap/pagehide.
      }
    };

    const cleanupEffectSandbox = () => {
      const sbId = effectSandboxId;
      const csrf = effectCsrfToken;
      effectSandboxId = null;
      if (sbId && csrf) {
        void deleteSandbox(sbId, csrf);
      }
    };

    window.addEventListener("pagehide", cleanupEffectSandbox);

    const boot = async () => {
      setStatus("mounting");
      setErrorMsg(null);
      setRxBytes(0);
      setAckedBytes(0);

      try {
        // 1. Exchange one-time #token once (shared across StrictMode remounts) or recover from cookie on reload.
        const csrfToken = await ensureCsrfToken();
        if (cancelled) return;
        effectCsrfToken = csrfToken;

        // 2. Mount selected terminal engine behind TerminalSurface.
        container.innerHTML = "";
        surface = await mountTerminal(engine, {
          container,
          fontUrl: "/fonts/jetbrains-mono-400.woff2",
          wasmUrl: "/wasm/ghostty-vt.wasm",
          fontSize: 14,
        });
        if (cancelled) {
          surface.dispose();
          return;
        }
        setBackend(surface.backend);
        const initialDims = surface.fit();
        setDims(initialDims);

        // 3. Create sandbox via authenticated CSRF-protected endpoint.
        setStatus("creating-sandbox");
        const createRes = await fetch("/api/v1/sessions", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json",
            "X-Spookbox-CSRF": csrfToken,
          },
          body: JSON.stringify({
            cols: initialDims.cols,
            rows: initialDims.rows,
          }),
        });
        if (!createRes.ok) {
          throw new Error(`Sandbox creation failed (${createRes.status})`);
        }
        const created = (await createRes.json()) as {
          sandboxId: string;
          provider: string;
          bootMs: number;
        };
        if (cancelled) {
          await deleteSandbox(created.sandboxId, csrfToken);
          surface.dispose();
          return;
        }

        effectSandboxId = created.sandboxId;
        setProvider(created.provider);
        setBootMs(created.bootMs);

        // 4. Refresh terminal dimensions after async sandbox creation, then connect WS PTY.
        const currentDims = surface.fit();
        setDims(currentDims);
        setStatus("connecting");
        ptyClient = new BinaryPtyClient(
          buildWsUrl(created.sandboxId, currentDims),
          {
            onOutput(chunk) {
              surface?.write(chunk);
            },
            onControl(msg: ServerControlMessage) {
              if (msg.type === "ready") {
                setStatus("ready");
                setDims({ cols: msg.cols, rows: msg.rows });
                if (surface) {
                  setBackend(surface.backend);
                  surface.focus();
                }
              } else if (msg.type === "exit") {
                setStatus(`exited(${msg.code})`);
              } else if (msg.type === "error") {
                setErrorMsg(`${msg.code}: ${msg.message}`);
                setStatus("error");
              }
            },
            onClose(code) {
              setStatus((prev) =>
                prev.startsWith("exited(") ? prev : `closed(${code})`,
              );
            },
            onStats(stats) {
              setRxBytes(stats.rxBytes);
              setAckedBytes(stats.ackedBytes);
            },
          },
        );
        clientRef.current = ptyClient;

        surface.onInput((bytes) => {
          ptyClient?.sendInput(bytes);
        });
        surface.onResize((nextDims) => {
          setDims(nextDims);
          ptyClient?.resize(nextDims.cols, nextDims.rows);
        });
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(err instanceof Error ? err.message : String(err));
          setStatus("error");
        }
      }
    };

    void boot();

    return () => {
      cancelled = true;
      window.removeEventListener("pagehide", cleanupEffectSandbox);
      if (clientRef.current === ptyClient) {
        clientRef.current = null;
      }
      ptyClient?.close();
      surface?.dispose();
      cleanupEffectSandbox();
    };
  }, [engine]);

  const sendTestCommand = (cmd: string) => {
    clientRef.current?.sendInput(new TextEncoder().encode(cmd));
  };

  return (
    <div className="flex h-full flex-col bg-slate-950 text-slate-100">
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/90 px-3 py-2 text-xs">
        <div className="flex items-center gap-3">
          <span className="font-semibold tracking-wide text-cyan-400">
            SPOOKBOX
          </span>
          <span
            data-testid="status-badge"
            className="rounded bg-slate-800 px-2 py-0.5 text-slate-200"
          >
            {status}
          </span>
          <span
            data-testid="engine-badge"
            className="rounded bg-slate-800 px-2 py-0.5 text-sky-300"
          >
            {engine} ({backend})
          </span>
          <span
            data-testid="provider-badge"
            className="rounded bg-slate-800 px-2 py-0.5 text-emerald-300"
          >
            {provider}
            {bootMs !== null ? ` · ${bootMs}ms` : ""}
          </span>
          <span
            data-testid="dims-badge"
            className="rounded bg-slate-800 px-2 py-0.5 text-slate-300"
          >
            {dims.cols}x{dims.rows}
          </span>
          <span
            data-testid="flow-badge"
            className="rounded bg-slate-800 px-2 py-0.5 text-slate-400"
          >
            rx {rxBytes}B / ack {ackedBytes}B
          </span>
          <span
            data-testid="csp-badge"
            className="rounded bg-slate-800 px-2 py-0.5 text-amber-300"
          >
            csp-violations:{cspViolations}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            data-testid="switch-restty"
            onClick={() => setEngine("restty")}
            className={`rounded px-2 py-1 ${engine === "restty" ? "bg-cyan-600 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"}`}
          >
            restty
          </button>
          <button
            type="button"
            data-testid="switch-ghostty-web"
            onClick={() => setEngine("ghostty-web")}
            className={`rounded px-2 py-1 ${engine === "ghostty-web" ? "bg-cyan-600 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"}`}
          >
            ghostty-web
          </button>
          <button
            type="button"
            data-testid="btn-sigint"
            onClick={() => clientRef.current?.signal("SIGINT")}
            className="rounded bg-rose-700 px-2 py-1 text-white hover:bg-rose-600"
          >
            Ctrl-C
          </button>
          <button
            type="button"
            data-testid="btn-flood"
            onClick={() =>
              sendTestCommand(
                "yes 0123456789abcdef | head -n 200000; printf 'UI_FLOOD_%s\\n' DONE\n",
              )
            }
            className="rounded bg-slate-800 px-2 py-1 text-slate-200 hover:bg-slate-700"
          >
            Flood 200k
          </button>
        </div>
      </header>

      {errorMsg ? (
        <div
          data-testid="error-banner"
          className="border-b border-rose-800 bg-rose-950/80 px-3 py-1.5 text-xs text-rose-200"
        >
          {errorMsg}
        </div>
      ) : null}

      <main className="min-h-0 flex-1 p-1">
        <div
          ref={containerRef}
          data-testid="terminal-container"
          className="spookbox-terminal-host rounded border border-slate-800"
        />
      </main>
    </div>
  );
}
