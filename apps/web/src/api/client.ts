export interface HealthResponse {
  status: string;
  version: string;
  protocol_version: number;
  backend: string;
}

export interface AuthState {
  principal_id: string;
  display_name: string;
  csrf_token: string;
}

export type NetMode = "allowlist" | "public" | "none";

export interface SecretMappingSpec {
  name: string;
  env_var: string;
  allowed_hosts: string[];
  header_fields?: string[];
  required?: boolean;
  violation_action?: "block_and_log" | "block" | "block_and_terminate";
}

export interface TemplateSpec {
  id: string;
  name: string;
  description: string;
  image: string;
  command: string[];
  workdir: string;
  net_mode: NetMode;
  allowed_hosts: string[];
  env: Record<string, string>;
  secrets: SecretMappingSpec[];
  cpus?: number;
  memory_mib?: number;
}

export type WorkspaceSource =
  | { kind: "scratch" }
  | {
      kind: "git_clone";
      url: string;
      git_ref?: string;
      credential_secret?: string;
    };

export interface CreateSessionRequest {
  template_id?: string;
  name?: string;
  image?: string;
  command?: string[];
  net_mode?: NetMode;
  allow_hosts?: string[];
  workspace?: WorkspaceSource;
  env?: Record<string, string>;
  cols?: number;
  rows?: number;
}

export type SessionStatus = "starting" | "running" | "stopped" | "failed";

export interface SessionSummary {
  id: string;
  name: string;
  owner_id: string;
  template_id?: string;
  image: string;
  net_mode: NetMode;
  status: SessionStatus;
  created_at: string;
  active_writers: number;
  observers: number;
  exit_code?: number;
}

export interface WorkspaceDiffEntry {
  path: string;
  kind: "added" | "modified" | "deleted";
  baseline_sha256?: string;
  guest_sha256?: string;
  baseline_mode?: number;
  guest_mode?: number;
  unified_diff?: string;
  binary: boolean;
}

export interface WorkspaceDiffResponse {
  session_id: string;
  baseline_digest: string;
  entries: WorkspaceDiffEntry[];
  patch: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

interface ErrorEnvelope {
  code?: string;
  message?: string;
}

async function parseError(res: Response): Promise<ApiError> {
  try {
    const body = (await res.json()) as ErrorEnvelope;
    return new ApiError(
      res.status,
      body.code ?? "request_failed",
      body.message ?? `HTTP ${res.status}`,
    );
  } catch {
    return new ApiError(res.status, "request_failed", `HTTP ${res.status}`);
  }
}

async function requestJson<T>(
  path: string,
  options: {
    method?: string;
    csrfToken?: string;
    body?: unknown;
  } = {},
): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (options.csrfToken) {
    headers["X-Spookbox-CSRF"] = options.csrfToken;
  }
  const init: RequestInit = {
    method: options.method ?? "GET",
    credentials: "same-origin",
    headers,
  };
  if (options.body !== undefined) {
    init.body = JSON.stringify(options.body);
  }
  const res = await fetch(path, init);
  if (!res.ok) {
    throw await parseError(res);
  }
  return (await res.json()) as T;
}

/**
 * Extracts `#token=<hex>` from a URL hash string without touching Web Storage.
 */
export function extractHashToken(hash: string): string | null {
  const clean = hash.startsWith("#") ? hash.slice(1) : hash;
  if (!clean) return null;
  const params = new URLSearchParams(clean);
  const token = params.get("token")?.trim() ?? "";
  return token.length > 0 ? token : null;
}

export async function fetchHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/api/v1/health");
}

export async function exchangeOneTimeToken(token: string): Promise<AuthState> {
  return requestJson<AuthState>("/api/v1/auth/exchange", {
    method: "POST",
    body: { token },
  });
}

export async function fetchCurrentAuth(): Promise<AuthState | null> {
  const res = await fetch("/api/v1/auth/me", {
    method: "GET",
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  if (res.status === 401) {
    return null;
  }
  if (!res.ok) {
    throw await parseError(res);
  }
  return (await res.json()) as AuthState;
}

export interface AuthBootstrapResult {
  auth: AuthState | null;
  error: string | null;
}

export interface AuthBootstrapDeps {
  getHash: () => string;
  stripHash: () => void;
  exchange: (token: string) => Promise<AuthState>;
  fetchCurrent: () => Promise<AuthState | null>;
}

let inflightAuthBootstrap: Promise<AuthBootstrapResult> | null = null;

/**
 * Runs single-use `#token=` exchange (stripping the URL fragment immediately) or `/api/v1/auth/me`
 * recovery at most once across concurrent or replayed mounts (such as React StrictMode).
 */
export function bootstrapAuthSession(
  deps: AuthBootstrapDeps = {
    getHash: () => window.location.hash,
    stripHash: () => {
      window.history.replaceState(
        null,
        "",
        `${window.location.pathname}${window.location.search}`,
      );
    },
    exchange: exchangeOneTimeToken,
    fetchCurrent: fetchCurrentAuth,
  },
): Promise<AuthBootstrapResult> {
  if (inflightAuthBootstrap) {
    return inflightAuthBootstrap;
  }

  const promise = (async (): Promise<AuthBootstrapResult> => {
    let exchangeError: string | null = null;
    const hashToken = extractHashToken(deps.getHash());

    if (hashToken) {
      // Strip single-use #token= immediately so it never stays in history or screenshots.
      deps.stripHash();
      try {
        const auth = await deps.exchange(hashToken);
        return { auth, error: null };
      } catch (err: unknown) {
        exchangeError =
          err instanceof Error ? err.message : "One-time token exchange failed";
      }
    }

    try {
      const existing = await deps.fetchCurrent();
      if (existing) {
        return { auth: existing, error: null };
      }
      return { auth: null, error: exchangeError };
    } catch (err: unknown) {
      return {
        auth: null,
        error:
          exchangeError ??
          (err instanceof Error ? err.message : "Authentication check failed"),
      };
    }
  })();

  inflightAuthBootstrap = promise;
  return promise;
}

/** Clears the cached initial auth bootstrap promise (used on sign-out and tests). */
export function resetAuthBootstrapCache(): void {
  inflightAuthBootstrap = null;
}

export async function logoutSession(csrfToken: string): Promise<void> {
  const res = await fetch("/api/v1/auth/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: csrfToken ? { "X-Spookbox-CSRF": csrfToken } : {},
  });
  if (!res.ok && res.status !== 401) {
    throw await parseError(res);
  }
}

export async function listTemplates(): Promise<TemplateSpec[]> {
  return requestJson<TemplateSpec[]>("/api/v1/templates");
}

export async function listSessions(): Promise<SessionSummary[]> {
  return requestJson<SessionSummary[]>("/api/v1/sessions");
}

export async function createSession(
  req: CreateSessionRequest,
  csrfToken: string,
): Promise<SessionSummary> {
  return requestJson<SessionSummary>("/api/v1/sessions", {
    method: "POST",
    csrfToken,
    body: req,
  });
}

export async function stopSession(
  sessionId: string,
  csrfToken: string,
): Promise<void> {
  const res = await fetch(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/stop`,
    {
      method: "POST",
      credentials: "same-origin",
      headers: csrfToken ? { "X-Spookbox-CSRF": csrfToken } : {},
    },
  );
  if (!res.ok) {
    throw await parseError(res);
  }
}

export async function removeSession(
  sessionId: string,
  csrfToken: string,
): Promise<void> {
  const res = await fetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: csrfToken ? { "X-Spookbox-CSRF": csrfToken } : {},
  });
  if (!res.ok) {
    throw await parseError(res);
  }
}

export async function fetchWorkspaceDiff(
  sessionId: string,
): Promise<WorkspaceDiffResponse> {
  return requestJson<WorkspaceDiffResponse>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/workspace/diff`,
  );
}
