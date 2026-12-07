export interface MicrosandboxNativeProbeResult {
  available: boolean;
  runtime: string;
  exportCount: number;
  hasContextApi: boolean;
  hasSandboxApi: boolean;
  error?: string;
}

/**
 * Isolated probe for the optional microsandbox N-API native addon.
 * Kept strictly separated from MicrosandboxCloudProvider so Cloud deployments
 * and lean containers never depend on native bindings or /dev/kvm.
 */
export async function probeMicrosandboxNative(): Promise<MicrosandboxNativeProbeResult> {
  const runtime =
    typeof Bun !== "undefined"
      ? `bun@${Bun.version}`
      : `node@${process.version}`;
  try {
    const mod = (await import("microsandbox")) as Record<string, unknown>;
    const keys = Object.keys(mod);
    return {
      available: true,
      runtime,
      exportCount: keys.length,
      hasContextApi:
        typeof mod.Context === "function" || typeof mod.Context === "object",
      hasSandboxApi:
        typeof mod.Sandbox === "function" || typeof mod.Sandbox === "object",
    };
  } catch (err) {
    return {
      available: false,
      runtime,
      exportCount: 0,
      hasContextApi: false,
      hasSandboxApi: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
