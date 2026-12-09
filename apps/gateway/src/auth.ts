import { timingSafeEqual } from "node:crypto";

export interface SessionRecord {
  readonly sessionId: string;
  readonly subject: string;
  readonly csrfToken: string;
  readonly createdAtMs: number;
}

export const SESSION_COOKIE_NAME = "spookbox_session";

function randomHex(byteLength: number): string {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return Buffer.from(buf).toString("hex");
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.byteLength !== bufB.byteLength) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Loopback / Phase 0 session manager implementing ANSSI [WEB R23, R29-R33, R38]:
 * - 256-bit CSPRNG one-time bootstrap tokens (never persisted in Web Storage)
 * - Exchanged once for an HttpOnly; SameSite=Strict session cookie + 128-bit CSRF token
 */
export class LoopbackAuthManager {
  private readonly oneTimeTokens = new Map<string, string>();
  private readonly sessions = new Map<string, SessionRecord>();

  issueBootstrapToken(subject = "local-dev"): string {
    const token = randomHex(32); // 256-bit CSPRNG
    this.oneTimeTokens.set(token, subject);
    return token;
  }

  exchangeBootstrapToken(candidate: string): SessionRecord | null {
    if (!candidate || candidate.length !== 64) {
      return null;
    }
    let matchedKey: string | null = null;
    let matchedSubject: string | null = null;
    for (const [token, subject] of this.oneTimeTokens.entries()) {
      if (constantTimeStringEqual(token, candidate)) {
        matchedKey = token;
        matchedSubject = subject;
      }
    }
    if (!matchedKey || !matchedSubject) {
      return null;
    }
    // Single-use consumption
    this.oneTimeTokens.delete(matchedKey);
    const sessionId = randomHex(32);
    const csrfToken = randomHex(16); // 128-bit anti-CSRF token
    const record: SessionRecord = {
      sessionId,
      subject: matchedSubject,
      csrfToken,
      createdAtMs: Date.now(),
    };
    this.sessions.set(sessionId, record);
    return record;
  }

  getSessionFromCookieHeader(
    cookieHeader: string | null,
  ): SessionRecord | null {
    if (!cookieHeader) return null;
    for (const part of cookieHeader.split(";")) {
      const idx = part.indexOf("=");
      if (idx === -1) continue;
      const name = part.slice(0, idx).trim();
      if (name !== SESSION_COOKIE_NAME) continue;
      const value = part.slice(idx + 1).trim();
      const record = this.sessions.get(value);
      return record ?? null;
    }
    return null;
  }

  verifyCsrf(session: SessionRecord, headerValue: string | null): boolean {
    if (!headerValue) return false;
    return constantTimeStringEqual(session.csrfToken, headerValue);
  }

  buildSetCookieHeader(session: SessionRecord, secure: boolean): string {
    const attrs = [
      `${SESSION_COOKIE_NAME}=${session.sessionId}`,
      "HttpOnly",
      "SameSite=Strict",
      "Path=/",
    ];
    if (secure) {
      attrs.push("Secure");
    }
    return attrs.join("; ");
  }
}
