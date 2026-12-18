import {
  type FormEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  ApiError,
  type AuthState,
  bootstrapAuthSession,
  type CreateSessionRequest,
  createSession,
  exchangeOneTimeToken,
  fetchHealth,
  fetchWorkspaceDiff,
  type HealthResponse,
  listSessions,
  listTemplates,
  logoutSession,
  removeSession,
  resetAuthBootstrapCache,
  type SessionSummary,
  stopSession,
  type TemplateSpec,
  type WorkspaceDiffResponse,
} from "./api/client.ts";
import { loadProtocolWasm, type ProtocolWasm } from "./index.ts";
import type { TerminalDimensions, TerminalSurface } from "./terminal/types.ts";
import {
  type ControlMessage,
  type PtyConnectionState,
  type PtyTelemetry,
  PtyWsClient,
} from "./ws/pty-client.ts";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function statusDotClass(status: SessionSummary["status"]): string {
  switch (status) {
    case "running":
      return "bg-[#3fb950]";
    case "starting":
      return "bg-[#e5a93c]";
    case "failed":
      return "bg-[#f85149]";
    default:
      return "bg-[#6e7681]";
  }
}

export function App() {
  const [protocol, setProtocol] = useState<ProtocolWasm | null>(null);
  const [protocolError, setProtocolError] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);

  const [auth, setAuth] = useState<AuthState | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [authError, setAuthError] = useState<string | null>(null);
  const [manualToken, setManualToken] = useState("");
  const [submittingAuth, setSubmittingAuth] = useState(false);

  const [templates, setTemplates] = useState<TemplateSpec[]>([]);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);

  // Launcher form state
  const [launcherOpen, setLauncherOpen] = useState(true);
  const [selectedTemplateId, setSelectedTemplateId] = useState<string>("");
  const [sessionName, setSessionName] = useState("");
  const [workspaceKind, setWorkspaceKind] = useState<"scratch" | "git_clone">(
    "scratch",
  );
  const [gitUrl, setGitUrl] = useState("");
  const [gitRef, setGitRef] = useState("");
  const [gitSecret, setGitSecret] = useState("");
  const [launching, setLaunching] = useState(false);
  const [launcherError, setLauncherError] = useState<string | null>(null);

  // Live terminal state
  const [readOnly, setReadOnly] = useState(false);
  const [wsState, setWsState] = useState<PtyConnectionState>("closed");
  const [wsDetail, setWsDetail] = useState<string | null>(null);
  const [dims, setDims] = useState<TerminalDimensions>({ cols: 80, rows: 24 });
  const [peers, setPeers] = useState<{ writers: number; observers: number }>({
    writers: 0,
    observers: 0,
  });
  const [telemetry, setTelemetry] = useState<PtyTelemetry>({
    receivedBytes: 0,
    ackedBytes: 0,
    osc52BlockedReads: 0,
    reconnectAttempt: 0,
  });
  const [controlNotice, setControlNotice] = useState<string | null>(null);

  // Diff modal state
  const [diffOpen, setDiffOpen] = useState(false);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState<string | null>(null);
  const [diffData, setDiffData] = useState<WorkspaceDiffResponse | null>(null);

  const terminalContainerRef = useRef<HTMLDivElement | null>(null);
  const surfaceRef = useRef<TerminalSurface | null>(null);
  const ptyClientRef = useRef<PtyWsClient | null>(null);

  const activeSession = useMemo(
    () => sessions.find((s) => s.id === activeSessionId) ?? null,
    [sessions, activeSessionId],
  );

  const selectedTemplate = useMemo(
    () => templates.find((t) => t.id === selectedTemplateId) ?? null,
    [templates, selectedTemplateId],
  );

  // 1. Load compiled spookbox-protocol.wasm + health on mount.
  useEffect(() => {
    let cancelled = false;
    loadProtocolWasm()
      .then((api) => {
        if (!cancelled) setProtocol(api);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setProtocolError(
            err instanceof Error
              ? err.message
              : "Failed to initialize protocol WASM",
          );
        }
      });

    fetchHealth()
      .then((res) => {
        if (!cancelled) setHealth(res);
      })
      .catch(() => {
        // Health indicator remains subtle if unreachable.
      });

    return () => {
      cancelled = true;
    };
  }, []);

  // 2. Bootstrap auth via shared in-flight promise so React StrictMode effect replays
  //    never lose an already-stripped single-use #token= exchange.
  useEffect(() => {
    let cancelled = false;
    setAuthLoading(true);
    setAuthError(null);

    bootstrapAuthSession()
      .then((result) => {
        if (cancelled) return;
        setAuth(result.auth);
        setAuthError(result.error);
      })
      .finally(() => {
        if (!cancelled) {
          setAuthLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const refreshWorkspaceLists = useCallback(async () => {
    if (!auth) return;
    try {
      const [tpls, sess] = await Promise.all([listTemplates(), listSessions()]);
      setTemplates(tpls);
      setSessions(sess);
      setSelectedTemplateId((prev) => {
        if (prev && tpls.some((t) => t.id === prev)) return prev;
        return tpls[0]?.id ?? "";
      });
      setActiveSessionId((prev) => {
        if (prev && sess.some((s) => s.id === prev)) return prev;
        const firstRunning = sess.find((s) => s.status === "running");
        return firstRunning?.id ?? sess[0]?.id ?? null;
      });
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        resetAuthBootstrapCache();
        setAuth(null);
      }
    }
  }, [auth]);

  useEffect(() => {
    if (!auth) return;
    void refreshWorkspaceLists();
  }, [auth, refreshWorkspaceLists]);

  // 3. Dynamically load restty surface & mount binary WS PTY bridge whenever active session or readOnly changes.
  useEffect(() => {
    const container = terminalContainerRef.current;
    if (!auth || !protocol || !activeSessionId || !container) {
      return;
    }

    setControlNotice(null);
    setWsDetail(null);
    setWsState("connecting");
    setTelemetry({
      receivedBytes: 0,
      ackedBytes: 0,
      osc52BlockedReads: 0,
      reconnectAttempt: 0,
    });

    let cancelled = false;
    let activeSurface: TerminalSurface | null = null;
    let unsubInput: (() => void) | null = null;
    let unsubResize: (() => void) | null = null;
    let client: PtyWsClient | null = null;
    let lastKnownDims: TerminalDimensions = { cols: 80, rows: 24 };
    let telemetryTimer: ReturnType<typeof setTimeout> | null = null;
    let pendingTelemetry: PtyTelemetry | null = null;

    void (async () => {
      let mountResttySurface: typeof import("./terminal/restty-surface.ts").mountResttySurface;
      try {
        const mod = await import("./terminal/restty-surface.ts");
        mountResttySurface = mod.mountResttySurface;
      } catch (err: unknown) {
        if (!cancelled) {
          setWsState("closed");
          setControlNotice(
            err instanceof Error
              ? err.message
              : "Failed to load terminal renderer",
          );
        }
        return;
      }

      if (cancelled) return;

      const mountFreshSurface = () => {
        unsubInput?.();
        unsubResize?.();
        unsubInput = null;
        unsubResize = null;
        activeSurface?.dispose();
        activeSurface = null;
        container.replaceChildren();

        const nextSurface = mountResttySurface({
          container,
          fontSize: 14,
          initialCols: lastKnownDims.cols,
          initialRows: lastKnownDims.rows,
        });
        activeSurface = nextSurface;
        surfaceRef.current = nextSurface;
        setDims(nextSurface.getDimensions());

        unsubInput = nextSurface.onInput((bytes) => {
          client?.sendInput(bytes);
        });
        unsubResize = nextSurface.onResize((nextDims) => {
          lastKnownDims = nextDims;
          setDims(nextDims);
          client?.sendResize(nextDims.cols, nextDims.rows);
        });
      };

      mountFreshSurface();

      client = new PtyWsClient({
        protocol,
        sessionId: activeSessionId,
        readOnly,
        onStreamReset: () => {
          if (cancelled) return;
          // Recreate a pristine terminal surface before consuming the server's full replay snapshot.
          mountFreshSurface();
        },
        onOutput: (chunk) => {
          activeSurface?.write(chunk);
        },
        onControl: (msg: ControlMessage) => {
          if (cancelled) return;
          if (msg.type === "ready") {
            const currentDims = activeSurface?.fit();
            if (currentDims) {
              setDims(currentDims);
              if (!readOnly) {
                client?.sendResize(currentDims.cols, currentDims.rows);
              }
            }
            activeSurface?.focus();
          } else if (msg.type === "peer_count") {
            setPeers({
              writers: msg.active_writers,
              observers: msg.observers,
            });
            setSessions((prev) =>
              prev.map((s) =>
                s.id === activeSessionId
                  ? {
                      ...s,
                      active_writers: msg.active_writers,
                      observers: msg.observers,
                    }
                  : s,
              ),
            );
          } else if (msg.type === "exit") {
            const detail =
              msg.code !== undefined && msg.code !== null
                ? `Process exited with status ${msg.code}`
                : msg.signal !== undefined && msg.signal !== null
                  ? `Process terminated by signal ${msg.signal}`
                  : "Process exited";
            setControlNotice(detail);
            void refreshWorkspaceLists();
          } else if (msg.type === "resync_required") {
            setControlNotice(`Stream resync required: ${msg.reason}`);
          } else if (msg.type === "secret_violation") {
            setControlNotice(
              `Blocked unauthorized secret egress to ${msg.host} (${msg.action})`,
            );
          } else if (msg.type === "error") {
            setControlNotice(`${msg.code}: ${msg.message}`);
          }
        },
        onStateChange: (state, detail) => {
          if (cancelled) return;
          setWsState(state);
          setWsDetail(detail ?? null);
        },
        onTelemetry: (next) => {
          if (cancelled) return;
          pendingTelemetry = next;
          if (telemetryTimer === null) {
            telemetryTimer = setTimeout(() => {
              telemetryTimer = null;
              if (!cancelled && pendingTelemetry) {
                setTelemetry(pendingTelemetry);
                pendingTelemetry = null;
              }
            }, 60);
          }
        },
      });
      ptyClientRef.current = client;

      client.connect();
    })();

    return () => {
      cancelled = true;
      if (telemetryTimer !== null) {
        clearTimeout(telemetryTimer);
        telemetryTimer = null;
      }
      unsubInput?.();
      unsubResize?.();
      client?.dispose();
      activeSurface?.dispose();
      ptyClientRef.current = null;
      surfaceRef.current = null;
      container.replaceChildren();
    };
  }, [auth, protocol, activeSessionId, readOnly, refreshWorkspaceLists]);

  const handleManualExchange = async (event: FormEvent) => {
    event.preventDefault();
    const token = manualToken.trim();
    if (!token) return;
    setSubmittingAuth(true);
    setAuthError(null);
    try {
      const state = await exchangeOneTimeToken(token);
      resetAuthBootstrapCache();
      setManualToken("");
      setAuth(state);
    } catch (err: unknown) {
      setAuthError(
        err instanceof Error ? err.message : "Token exchange failed",
      );
    } finally {
      setSubmittingAuth(false);
    }
  };

  const handleLogout = async () => {
    if (!auth) return;
    try {
      await logoutSession(auth.csrf_token);
    } finally {
      resetAuthBootstrapCache();
      setAuth(null);
      setSessions([]);
      setActiveSessionId(null);
    }
  };

  const handleLaunchSession = async (event: FormEvent) => {
    event.preventDefault();
    if (!auth || !protocol) return;
    setLaunching(true);
    setLauncherError(null);

    try {
      const req: CreateSessionRequest = {
        cols: dims.cols || 80,
        rows: dims.rows || 24,
      };
      if (selectedTemplateId) {
        req.template_id = selectedTemplateId;
      }
      const cleanName = sessionName.trim();
      if (cleanName) {
        req.name = cleanName;
      }
      if (workspaceKind === "git_clone") {
        const url = gitUrl.trim();
        const ref = gitRef.trim();
        const secret = gitSecret.trim();
        req.workspace = {
          kind: "git_clone",
          url,
          ...(ref ? { git_ref: ref } : {}),
          ...(secret ? { credential_secret: secret } : {}),
        };
      } else {
        req.workspace = { kind: "scratch" };
      }

      // Validate locally via Rust-compiled spookbox-protocol.wasm before sending.
      protocol.validateCreateSessionRequest(JSON.stringify(req));

      const created = await createSession(req, auth.csrf_token);
      setSessions((prev) => [
        created,
        ...prev.filter((s) => s.id !== created.id),
      ]);
      setActiveSessionId(created.id);
      setSessionName("");
      setGitUrl("");
      setGitRef("");
      setGitSecret("");
      setLauncherOpen(false);
    } catch (err: unknown) {
      setLauncherError(
        err instanceof Error ? err.message : "Failed to launch sandbox session",
      );
    } finally {
      setLaunching(false);
    }
  };

  const handleStopSession = async (sessionId: string) => {
    if (!auth) return;
    try {
      await stopSession(sessionId, auth.csrf_token);
      await refreshWorkspaceLists();
    } catch (err: unknown) {
      setControlNotice(
        err instanceof Error ? err.message : "Failed to stop session",
      );
    }
  };

  const handleRemoveSession = async (sessionId: string) => {
    if (!auth) return;
    try {
      await removeSession(sessionId, auth.csrf_token);
      if (activeSessionId === sessionId) {
        setActiveSessionId(null);
      }
      await refreshWorkspaceLists();
    } catch (err: unknown) {
      setControlNotice(
        err instanceof Error ? err.message : "Failed to remove session",
      );
    }
  };

  const handleOpenDiff = async () => {
    if (!activeSessionId) return;
    setDiffOpen(true);
    setDiffLoading(true);
    setDiffError(null);
    try {
      const res = await fetchWorkspaceDiff(activeSessionId);
      setDiffData(res);
    } catch (err: unknown) {
      setDiffError(
        err instanceof Error ? err.message : "Failed to load workspace diff",
      );
    } finally {
      setDiffLoading(false);
    }
  };

  if (protocolError) {
    return (
      <main className="flex h-full w-full items-center justify-center p-6">
        <section className="sbx-surface w-full max-w-md rounded-lg border p-6">
          <h1 className="font-mono-sbx text-lg font-semibold tracking-tight">
            Spookbox Protocol Error
          </h1>
          <p className="mt-2 text-sm text-[#f85149]">{protocolError}</p>
        </section>
      </main>
    );
  }

  if (authLoading || !protocol) {
    return (
      <main className="flex h-full w-full items-center justify-center p-6">
        <section className="flex flex-col items-center gap-3 text-center">
          <h1 className="font-mono-sbx text-base font-semibold tracking-tight text-[#e6edf3]">
            Spookbox
          </h1>
          <p className="font-mono-sbx text-xs text-[#8b96a6]">
            Initializing WASM wire protocol and session state...
          </p>
        </section>
      </main>
    );
  }

  if (!auth) {
    return (
      <main className="flex h-full w-full items-center justify-center p-6">
        <section className="sbx-surface w-full max-w-md rounded-lg border p-6 shadow-2xl">
          <div className="flex items-center justify-between border-b border-[#232c3a] pb-4">
            <div>
              <h1 className="font-mono-sbx text-lg font-semibold tracking-tight text-[#e6edf3]">
                Spookbox
              </h1>
              <p className="mt-0.5 text-xs text-[#8b96a6]">
                Isolated microVM terminal workspace
              </p>
            </div>
            {health && (
              <span className="font-mono-sbx rounded border border-[#232c3a] bg-[#0b0e13] px-2 py-0.5 text-[11px] text-[#8b96a6]">
                {health.backend} · v{health.version}
              </span>
            )}
          </div>

          <form onSubmit={handleManualExchange} className="mt-5 space-y-4">
            <div>
              <label
                htmlFor="sbx-token-input"
                className="block text-xs font-medium text-[#c9d1d9]"
              >
                Single-use access token
              </label>
              <input
                id="sbx-token-input"
                type="password"
                autoComplete="off"
                spellCheck={false}
                value={manualToken}
                onChange={(e) => setManualToken(e.target.value)}
                placeholder="Paste 64-char hex token from spookbox serve"
                className="sbx-input font-mono-sbx mt-1.5 w-full"
              />
              <p className="mt-1.5 text-[11px] leading-relaxed text-[#8b96a6]">
                Exchanged once for an{" "}
                <span className="font-mono-sbx text-[#c9d1d9]">
                  HttpOnly; SameSite=Strict
                </span>{" "}
                cookie. Zero credentials are stored in browser storage.
              </p>
            </div>

            {authError && (
              <p
                id="sbx-auth-error"
                role="alert"
                className="rounded border border-[#f85149]/40 bg-[#f85149]/10 px-3 py-2 text-xs text-[#ff7b72]"
              >
                {authError}
              </p>
            )}

            <button
              id="sbx-auth-submit"
              type="submit"
              disabled={submittingAuth || !manualToken.trim()}
              className="sbx-btn sbx-btn-primary w-full"
            >
              {submittingAuth ? "Verifying token..." : "Sign in to workspace"}
            </button>
          </form>
        </section>
      </main>
    );
  }

  return (
    <div className="flex h-full w-full overflow-hidden bg-[#0b0e13] text-[#e6edf3]">
      {/* Left Navigation & Launcher Sidebar */}
      <aside className="sbx-surface flex h-full w-72 shrink-0 flex-col border-r">
        <header className="flex items-center justify-between border-b border-[#232c3a] px-4 py-3">
          <div className="min-w-0">
            <h1 className="font-mono-sbx truncate text-sm font-semibold tracking-tight text-[#e6edf3]">
              Spookbox
            </h1>
            <p className="font-mono-sbx truncate text-[11px] text-[#8b96a6]">
              {auth.display_name}
              {health ? ` · ${health.backend}` : ""}
            </p>
          </div>
          <button
            id="sbx-logout-btn"
            type="button"
            onClick={() => void handleLogout()}
            className="sbx-btn px-2 py-1 text-[11px]"
          >
            Sign out
          </button>
        </header>

        {/* Active Sessions */}
        <section
          aria-label="Active sessions"
          className="sbx-scroll flex-1 overflow-y-auto px-3 py-3"
        >
          <div className="mb-2 flex items-center justify-between px-1">
            <h2 className="text-[11px] font-semibold uppercase tracking-wider text-[#8b96a6]">
              Sessions ({sessions.length})
            </h2>
            <button
              id="sbx-toggle-launcher-btn"
              type="button"
              onClick={() => setLauncherOpen((v) => !v)}
              className="font-mono-sbx text-[11px] font-medium text-[#e5a93c] hover:underline"
            >
              {launcherOpen ? "Hide launcher" : "+ New"}
            </button>
          </div>

          {sessions.length === 0 ? (
            <p className="rounded border border-dashed border-[#232c3a] px-3 py-4 text-center text-xs text-[#8b96a6]">
              No active sandboxes. Launch one below.
            </p>
          ) : (
            <ul id="sbx-session-list" className="space-y-1">
              {sessions.map((session) => {
                const isSelected = session.id === activeSessionId;
                return (
                  <li key={session.id}>
                    <button
                      type="button"
                      data-session-id={session.id}
                      onClick={() => setActiveSessionId(session.id)}
                      className={`group flex w-full items-start justify-between rounded-md border px-2.5 py-2 text-left transition-colors ${
                        isSelected
                          ? "border-[#e5a93c]/60 bg-[#171e28]"
                          : "border-transparent hover:border-[#232c3a] hover:bg-[#141a23]"
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span
                            className={`h-2 w-2 shrink-0 rounded-full ${statusDotClass(session.status)}`}
                          />
                          <span className="font-mono-sbx truncate text-xs font-medium text-[#e6edf3]">
                            {session.name}
                          </span>
                        </div>
                        <div className="font-mono-sbx mt-1 flex items-center gap-2 text-[10px] text-[#8b96a6]">
                          <span className="truncate">
                            {session.template_id ?? session.image}
                          </span>
                          <span>·</span>
                          <span>
                            {session.active_writers}W/{session.observers}R
                          </span>
                        </div>
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}

          {/* Declarative Template Launcher */}
          {launcherOpen && (
            <form
              id="sbx-launcher-form"
              onSubmit={handleLaunchSession}
              className="mt-4 space-y-3 border-t border-[#232c3a] pt-4"
            >
              <h2 className="px-1 text-[11px] font-semibold uppercase tracking-wider text-[#8b96a6]">
                Launch Sandbox
              </h2>

              <div>
                <label
                  htmlFor="sbx-template-select"
                  className="block text-[11px] text-[#8b96a6]"
                >
                  Template
                </label>
                <select
                  id="sbx-template-select"
                  value={selectedTemplateId}
                  onChange={(e) => setSelectedTemplateId(e.target.value)}
                  className="sbx-input font-mono-sbx mt-1 w-full"
                >
                  {templates.map((tpl) => (
                    <option key={tpl.id} value={tpl.id}>
                      {tpl.name} ({tpl.net_mode})
                    </option>
                  ))}
                </select>
                {selectedTemplate && (
                  <p className="font-mono-sbx mt-1 truncate text-[10px] text-[#8b96a6]">
                    {selectedTemplate.image}
                  </p>
                )}
              </div>

              <div>
                <label
                  htmlFor="sbx-session-name"
                  className="block text-[11px] text-[#8b96a6]"
                >
                  Session name (optional)
                </label>
                <input
                  id="sbx-session-name"
                  type="text"
                  value={sessionName}
                  onChange={(e) => setSessionName(e.target.value)}
                  placeholder="e.g. review-api"
                  className="sbx-input font-mono-sbx mt-1 w-full"
                />
              </div>

              <fieldset className="space-y-2">
                <legend className="text-[11px] text-[#8b96a6]">
                  Workspace
                </legend>
                <div className="grid grid-cols-2 gap-1.5">
                  <button
                    id="sbx-ws-scratch-btn"
                    type="button"
                    onClick={() => setWorkspaceKind("scratch")}
                    className={`sbx-btn py-1 text-xs ${
                      workspaceKind === "scratch" ? "sbx-btn-active" : ""
                    }`}
                  >
                    Scratch
                  </button>
                  <button
                    id="sbx-ws-git-btn"
                    type="button"
                    onClick={() => setWorkspaceKind("git_clone")}
                    className={`sbx-btn py-1 text-xs ${
                      workspaceKind === "git_clone" ? "sbx-btn-active" : ""
                    }`}
                  >
                    Git clone
                  </button>
                </div>

                {workspaceKind === "git_clone" && (
                  <div className="space-y-2 pt-1">
                    <input
                      id="sbx-git-url"
                      type="url"
                      required
                      value={gitUrl}
                      onChange={(e) => setGitUrl(e.target.value)}
                      placeholder="https://github.com/org/repo.git"
                      className="sbx-input font-mono-sbx w-full"
                    />
                    <div className="grid grid-cols-2 gap-1.5">
                      <input
                        id="sbx-git-ref"
                        type="text"
                        value={gitRef}
                        onChange={(e) => setGitRef(e.target.value)}
                        placeholder="branch / ref"
                        className="sbx-input font-mono-sbx w-full"
                      />
                      <input
                        id="sbx-git-secret"
                        type="text"
                        value={gitSecret}
                        onChange={(e) => setGitSecret(e.target.value)}
                        placeholder="secret name"
                        className="sbx-input font-mono-sbx w-full"
                      />
                    </div>
                    <p className="text-[10px] leading-snug text-[#8b96a6]">
                      HTTPS only; host proxy injects Git credentials without
                      exposing plaintext tokens in the microVM.
                    </p>
                  </div>
                )}
              </fieldset>

              {launcherError && (
                <p
                  id="sbx-launcher-error"
                  role="alert"
                  className="rounded border border-[#f85149]/40 bg-[#f85149]/10 px-2.5 py-1.5 text-[11px] text-[#ff7b72]"
                >
                  {launcherError}
                </p>
              )}

              <button
                id="sbx-launch-btn"
                type="submit"
                disabled={launching || templates.length === 0}
                className="sbx-btn sbx-btn-primary w-full"
              >
                {launching ? "Booting microVM..." : "Launch sandbox"}
              </button>
            </form>
          )}
        </section>

        {/* Bottom Protocol & CSP Status Footer */}
        <footer className="font-mono-sbx border-t border-[#232c3a] px-4 py-2.5 text-[10px] text-[#8b96a6]">
          <div className="flex items-center justify-between">
            <span>WASM proto v{protocol.version}</span>
            <span>OSC 52 blocked: {telemetry.osc52BlockedReads}</span>
          </div>
          <div className="mt-1 flex items-center justify-between text-[#6e7681]">
            <span>RX {formatBytes(telemetry.receivedBytes)}</span>
            <span>ACK {formatBytes(telemetry.ackedBytes)}</span>
          </div>
        </footer>
      </aside>

      {/* Main Live Terminal Stage */}
      <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <header className="sbx-surface flex h-11 shrink-0 items-center justify-between border-b px-4">
          <div className="flex min-w-0 items-center gap-3">
            {activeSession ? (
              <>
                <span
                  className={`h-2 w-2 shrink-0 rounded-full ${statusDotClass(activeSession.status)}`}
                />
                <span
                  id="sbx-active-session-name"
                  className="font-mono-sbx truncate text-xs font-semibold text-[#e6edf3]"
                >
                  {activeSession.name}
                </span>
                <span
                  id="sbx-terminal-dims"
                  className="font-mono-sbx rounded bg-[#0b0e13] px-1.5 py-0.5 text-[11px] text-[#8b96a6]"
                >
                  {dims.cols}×{dims.rows}
                </span>
                <span className="font-mono-sbx hidden text-[11px] text-[#8b96a6] sm:inline">
                  {peers.writers}W · {peers.observers}R
                </span>
                <span
                  id="sbx-ws-state"
                  className="font-mono-sbx text-[11px] text-[#8b96a6]"
                >
                  {wsState}
                </span>
              </>
            ) : (
              <span className="font-mono-sbx text-xs text-[#8b96a6]">
                No session attached
              </span>
            )}
          </div>

          {activeSession && (
            <div className="flex items-center gap-1.5">
              <button
                id="sbx-readonly-toggle"
                type="button"
                aria-pressed={readOnly}
                onClick={() => setReadOnly((v) => !v)}
                className={`sbx-btn px-2.5 py-1 text-xs ${
                  readOnly ? "sbx-btn-active" : ""
                }`}
              >
                {readOnly ? "Read-only" : "Interactive"}
              </button>
              <button
                id="sbx-diff-btn"
                type="button"
                onClick={() => void handleOpenDiff()}
                className="sbx-btn px-2.5 py-1 text-xs"
              >
                Diff
              </button>
              <button
                id="sbx-reconnect-btn"
                type="button"
                onClick={() => ptyClientRef.current?.reconnectNow()}
                className="sbx-btn px-2.5 py-1 text-xs"
              >
                Reconnect
              </button>
              {activeSession.status === "running" && (
                <button
                  id="sbx-stop-btn"
                  type="button"
                  onClick={() => void handleStopSession(activeSession.id)}
                  className="sbx-btn px-2.5 py-1 text-xs"
                >
                  Stop
                </button>
              )}
              <button
                id="sbx-remove-btn"
                type="button"
                onClick={() => void handleRemoveSession(activeSession.id)}
                className="sbx-btn sbx-btn-danger px-2.5 py-1 text-xs"
              >
                Remove
              </button>
            </div>
          )}
        </header>

        {/* Connection / Control Banner */}
        {(wsState === "reconnecting" || controlNotice) && (
          <div
            id="sbx-status-banner"
            role="status"
            className="flex items-center justify-between border-b border-[#e5a93c]/30 bg-[#e5a93c]/10 px-4 py-1.5 text-xs text-[#f0c674]"
          >
            <span className="font-mono-sbx truncate">
              {controlNotice ?? wsDetail ?? "Reconnecting to PTY stream..."}
            </span>
            {wsState === "reconnecting" && (
              <button
                type="button"
                onClick={() => ptyClientRef.current?.reconnectNow()}
                className="sbx-btn ml-3 px-2 py-0.5 text-[11px]"
              >
                Retry now
              </button>
            )}
          </div>
        )}

        {/* Full-bleed restty Terminal Container */}
        <div className="relative min-h-0 flex-1 overflow-hidden bg-[#0b0e13] p-3">
          {activeSession ? (
            <div
              id="sbx-terminal-root"
              ref={terminalContainerRef}
              className="sbx-terminal-host restty-pane-root"
            />
          ) : (
            <div className="flex h-full w-full flex-col items-center justify-center p-8 text-center">
              <p className="font-mono-sbx text-sm text-[#c9d1d9]">
                Select or launch an isolated sandbox session
              </p>
              <p className="mt-1.5 max-w-md text-xs text-[#8b96a6]">
                Each microVM runs with strict host-allowlisted egress,
                zero-plaintext guest credentials, and credit-paced binary PTY
                streaming.
              </p>
            </div>
          )}
        </div>
      </main>

      {/* Sealed Workspace Diff Overlay */}
      {diffOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Workspace diff"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-6"
        >
          <section className="sbx-surface flex max-h-[82vh] w-full max-w-3xl flex-col rounded-lg border shadow-2xl">
            <header className="flex items-center justify-between border-b border-[#232c3a] px-4 py-3">
              <h2 className="font-mono-sbx text-xs font-semibold text-[#e6edf3]">
                Workspace Diff
                {diffData ? ` (${diffData.entries.length} changed)` : ""}
              </h2>
              <button
                id="sbx-diff-close-btn"
                type="button"
                onClick={() => setDiffOpen(false)}
                className="sbx-btn px-2 py-1 text-xs"
              >
                Close
              </button>
            </header>
            <div className="sbx-scroll flex-1 overflow-y-auto p-4">
              {diffLoading ? (
                <p className="font-mono-sbx text-xs text-[#8b96a6]">
                  Computing diff against baseline...
                </p>
              ) : diffError ? (
                <p className="text-xs text-[#ff7b72]">{diffError}</p>
              ) : diffData && diffData.entries.length === 0 ? (
                <p className="font-mono-sbx text-xs text-[#8b96a6]">
                  Workspace matches baseline (no changes).
                </p>
              ) : diffData ? (
                <pre className="font-mono-sbx overflow-x-auto rounded border border-[#232c3a] bg-[#0b0e13] p-3 text-xs leading-relaxed text-[#c9d1d9]">
                  {diffData.patch || "(binary-only changes)"}
                </pre>
              ) : null}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
