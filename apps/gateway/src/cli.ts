#!/usr/bin/env bun
import { existsSync } from "node:fs";
import path from "node:path";
import { DockerHostingAdapter, type GatewayMode } from "./hosting.ts";
import { startGatewayServer } from "./server.ts";

function resolveMode(): GatewayMode {
  const argModeIndex = process.argv.indexOf("--mode");
  const raw =
    (argModeIndex !== -1 ? process.argv[argModeIndex + 1] : undefined) ??
    (process.argv[2] === "local" ? "local" : undefined) ??
    process.env.SPOOKBOX_MODE ??
    "local";
  if (raw === "local" || raw === "cloud" || raw === "self-hosted") {
    return raw;
  }
  throw new Error(`Unsupported SPOOKBOX_MODE: ${raw}`);
}

function resolveStaticDir(): string | null {
  const explicit = process.env.SPOOKBOX_STATIC_DIR;
  if (explicit && existsSync(explicit)) {
    return explicit;
  }
  const defaultDist = path.resolve(import.meta.dir, "..", "..", "web", "dist");
  return existsSync(defaultDist) ? defaultDist : null;
}

function parseCsvEnv(value: string | undefined): string[] | undefined {
  if (!value) return undefined;
  const items = value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

const mode = resolveMode();
const hostname =
  process.env.SPOOKBOX_HOST ?? (mode === "local" ? "127.0.0.1" : "0.0.0.0");
const port = Number.parseInt(process.env.SPOOKBOX_PORT ?? "8787", 10);
const staticAssetsDir = resolveStaticDir();
const allowedHosts = parseCsvEnv(process.env.SPOOKBOX_ALLOWED_HOSTS);
const allowedOrigins = parseCsvEnv(process.env.SPOOKBOX_ALLOWED_ORIGINS);

const adapter = new DockerHostingAdapter({
  mode,
  hostname,
  port,
  secureCookies: process.env.SPOOKBOX_SECURE_COOKIES === "true",
  staticAssetsDir,
  ...(process.env.MSB_API_URL ? { cloudApiUrl: process.env.MSB_API_URL } : {}),
  ...(process.env.SPOOKBOX_LOCAL_IMAGE
    ? { localImage: process.env.SPOOKBOX_LOCAL_IMAGE }
    : {}),
  ...(process.env.MSB_HOME ? { localHome: process.env.MSB_HOME } : {}),
  localAutoInstall: process.env.SPOOKBOX_LOCAL_AUTO_INSTALL === "true",
  ...(allowedHosts ? { allowedHosts } : {}),
  ...(allowedOrigins ? { allowedOrigins } : {}),
});

const gateway = startGatewayServer({ adapter });
const bootstrapToken = gateway.issueBootstrapToken("local-cli");

// Print the one-time interactive URL to stderr/terminal only (never into JSON audit logs).
process.stderr.write(
  `Spookbox gateway ready (${mode}/${gateway.provider.kind}): ${gateway.baseUrl}/#token=${bootstrapToken}\n`,
);

const shutdown = async () => {
  await gateway.stop();
  process.exit(0);
};
process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());
