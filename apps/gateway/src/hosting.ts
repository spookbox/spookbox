import {
  MicrosandboxCloudProvider,
  MicrosandboxLocalProvider,
  type SandboxProvider,
} from "@spookbox/sandbox-provider";

export type GatewayMode = "local" | "cloud" | "self-hosted";

export interface SecurityHeaderPolicy {
  readonly contentSecurityPolicy: string;
  readonly frameOptions: string;
  readonly contentTypeOptions: string;
  readonly referrerPolicy: string;
}

/**
 * Pluggable hosting-provider boundary decoupling core gateway routes from
 * deployment targets (Docker/Node, Cloudflare Containers, GCP Cloud Run, SecNumCloud KVM).
 */
export interface HostingAdapter {
  readonly name: string;
  readonly mode: GatewayMode;
  readonly hostname: string;
  readonly port: number;
  readonly secureCookies: boolean;
  readonly staticAssetsDir: string | null;
  readonly allowedOrigins: ReadonlySet<string> | null;
  readonly allowedHosts: ReadonlySet<string> | null;
  createProvider(): SandboxProvider;
  securityHeaders(wsOrigin?: string): SecurityHeaderPolicy;
}

export interface DockerHostingAdapterOptions {
  mode?: GatewayMode;
  hostname?: string;
  port?: number;
  secureCookies?: boolean;
  staticAssetsDir?: string | null;
  provider?: SandboxProvider;
  cloudApiKey?: string;
  cloudApiUrl?: string;
  cloudImage?: string;
  localImage?: string;
  localHome?: string;
  localConfigPath?: string;
  localAutoInstall?: boolean;
  localLogLevel?: "trace" | "debug" | "info" | "warn" | "error";
  allowedOrigins?: string[];
  allowedHosts?: string[];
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

export function buildStrictCsp(connectWsOrigin?: string): string {
  const connectSources = ["'self'"];
  if (connectWsOrigin) {
    connectSources.push(connectWsOrigin);
  }
  return [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self'",
    "img-src 'self' blob:",
    "font-src 'self'",
    `connect-src ${connectSources.join(" ")}`,
    "worker-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
  ].join("; ");
}

/**
 * Primary portable HostingAdapter for hardened Docker images and local CLI runs.
 * Enforces loopback-only binding when running in `local` mode ([WEB R59, R60])
 * and runs local microsandbox microVMs via `MicrosandboxLocalProvider` (never
 * falling back to unisolated host shells).
 */
export class DockerHostingAdapter implements HostingAdapter {
  readonly name = "docker-node";
  readonly mode: GatewayMode;
  readonly hostname: string;
  readonly port: number;
  readonly secureCookies: boolean;
  readonly staticAssetsDir: string | null;
  readonly allowedOrigins: ReadonlySet<string> | null;
  readonly allowedHosts: ReadonlySet<string> | null;
  private readonly explicitProvider?: SandboxProvider;
  private readonly cloudApiKey?: string;
  private readonly cloudApiUrl?: string;
  private readonly cloudImage?: string;
  private readonly localImage?: string;
  private readonly localHome?: string;
  private readonly localConfigPath?: string;
  private readonly localAutoInstall?: boolean;
  private readonly localLogLevel?:
    | "trace"
    | "debug"
    | "info"
    | "warn"
    | "error";

  constructor(options: DockerHostingAdapterOptions = {}) {
    this.mode = options.mode ?? "local";
    this.hostname = options.hostname ?? "127.0.0.1";
    this.port = options.port ?? 8787;
    this.secureCookies = options.secureCookies ?? this.mode !== "local";
    this.staticAssetsDir = options.staticAssetsDir ?? null;
    this.allowedOrigins = options.allowedOrigins
      ? new Set(options.allowedOrigins)
      : null;
    this.allowedHosts = options.allowedHosts
      ? new Set(options.allowedHosts)
      : null;
    if (options.provider) this.explicitProvider = options.provider;
    if (options.cloudApiKey) this.cloudApiKey = options.cloudApiKey;
    if (options.cloudApiUrl) this.cloudApiUrl = options.cloudApiUrl;
    if (options.cloudImage) this.cloudImage = options.cloudImage;
    if (options.localImage) this.localImage = options.localImage;
    if (options.localHome) this.localHome = options.localHome;
    if (options.localConfigPath) this.localConfigPath = options.localConfigPath;
    if (options.localAutoInstall !== undefined) {
      this.localAutoInstall = options.localAutoInstall;
    }
    if (options.localLogLevel) this.localLogLevel = options.localLogLevel;

    // Hard block non-loopback binding in local developer profile ([WEB R59, R60]).
    if (
      this.mode === "local" &&
      this.hostname !== "127.0.0.1" &&
      this.hostname !== "localhost" &&
      this.hostname !== "::1"
    ) {
      throw new Error(
        `Refusing to bind local dev profile on non-loopback interface: ${this.hostname}`,
      );
    }
  }

  createProvider(): SandboxProvider {
    if (this.explicitProvider) {
      return this.explicitProvider;
    }
    if (this.mode === "cloud") {
      const apiKey = this.cloudApiKey ?? process.env.MSB_API_KEY;
      if (!apiKey) {
        throw new Error("MSB_API_KEY is required in cloud mode");
      }
      const apiUrl = this.cloudApiUrl ?? process.env.MSB_API_URL;
      return new MicrosandboxCloudProvider({
        apiKey,
        ...(apiUrl ? { apiUrl } : {}),
        ...(this.cloudImage ? { defaultImage: this.cloudImage } : {}),
      });
    }
    if (this.mode === "self-hosted") {
      throw new Error(
        "Self-hosted KVM multi-tenant microsandbox provider is not implemented in Phase 0; refusing to fall back to unisolated host shells.",
      );
    }
    const localImage = this.localImage ?? process.env.SPOOKBOX_LOCAL_IMAGE;
    const localHome = this.localHome ?? process.env.MSB_HOME;
    const autoInstall =
      this.localAutoInstall ??
      process.env.SPOOKBOX_LOCAL_AUTO_INSTALL === "true";
    const logLevel =
      this.localLogLevel ?? parseLogLevel(process.env.SPOOKBOX_LOCAL_LOG_LEVEL);
    return new MicrosandboxLocalProvider({
      ...(localImage ? { defaultImage: localImage } : {}),
      ...(localHome ? { home: localHome } : {}),
      ...(this.localConfigPath ? { configPath: this.localConfigPath } : {}),
      ...(logLevel ? { logLevel } : {}),
      autoInstallRuntime: autoInstall,
    });
  }

  securityHeaders(wsOrigin?: string): SecurityHeaderPolicy {
    return {
      contentSecurityPolicy: buildStrictCsp(wsOrigin),
      frameOptions: "DENY",
      contentTypeOptions: "nosniff",
      referrerPolicy: "no-referrer",
    };
  }
}
