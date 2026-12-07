const REDACTED_KEYS = new Set([
  "authorization",
  "cookie",
  "token",
  "apikey",
  "api_key",
  "secret",
  "password",
  "stdin",
  "stdout",
  "stderr",
  "pty",
  "payload",
]);

export type LogLevel = "info" | "warn" | "error";

export interface StructuredLogEntry {
  timestamp: string;
  level: LogLevel;
  event: string;
  meta?: Record<string, string | number | boolean | null>;
}

export type LogSink = (entry: StructuredLogEntry) => void;

/**
 * Metadata-only structured JSON logger aligned with ANSSI [LOG §2.1]:
 * - ISO 8601 UTC timestamps
 * - Strictly drops sensitive keys and raw PTY payloads
 */
export class AuditLogger {
  private readonly sink: LogSink;

  constructor(sink?: LogSink) {
    this.sink =
      sink ??
      ((entry) => {
        process.stdout.write(`${JSON.stringify(entry)}\n`);
      });
  }

  info(event: string, meta?: Record<string, unknown>): void {
    this.emit("info", event, meta);
  }

  warn(event: string, meta?: Record<string, unknown>): void {
    this.emit("warn", event, meta);
  }

  error(event: string, meta?: Record<string, unknown>): void {
    this.emit("error", event, meta);
  }

  private emit(
    level: LogLevel,
    event: string,
    meta?: Record<string, unknown>,
  ): void {
    const safeMeta: Record<string, string | number | boolean | null> = {};
    if (meta) {
      for (const [key, value] of Object.entries(meta)) {
        if (REDACTED_KEYS.has(key.toLowerCase())) {
          continue;
        }
        if (
          typeof value === "string" ||
          typeof value === "number" ||
          typeof value === "boolean" ||
          value === null
        ) {
          safeMeta[key] = value;
        }
      }
    }
    this.sink({
      timestamp: new Date().toISOString(),
      level,
      event,
      ...(Object.keys(safeMeta).length > 0 ? { meta: safeMeta } : {}),
    });
  }
}
