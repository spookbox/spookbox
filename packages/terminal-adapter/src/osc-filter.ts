const OSC_52_PREFIX = "\x1b]52;";
const MAX_OSC_BUFFER_CHARS = 8192;

/**
 * Streaming filter that unconditionally strips OSC 52 clipboard read queries
 * (`ESC ] 52 ; <selection> ; ? (BEL | ESC \)`) while preserving normal terminal
 * output, ANSI/truecolor escape sequences, and UTF-8 graphemes across chunk boundaries.
 */
export class Osc52Filter {
  private pending = "";

  /**
   * Filter decoded terminal output text. Any incomplete ESC/OSC 52 prefix at the
   * end of the chunk is held until the next chunk arrives (or flushed via `flush()`).
   */
  filter(chunk: string): string {
    if (chunk.length === 0) return "";
    const input = this.pending + chunk;
    this.pending = "";

    let output = "";
    let cursor = 0;

    while (cursor < input.length) {
      const escIndex = input.indexOf("\x1b", cursor);
      if (escIndex === -1) {
        output += input.slice(cursor);
        break;
      }

      output += input.slice(cursor, escIndex);
      const rest = input.slice(escIndex);

      if (
        OSC_52_PREFIX.startsWith(rest) &&
        rest.length < OSC_52_PREFIX.length
      ) {
        // Incomplete prefix (`\x1b`, `\x1b]`, `\x1b]5`, `\x1b]52`) at chunk boundary.
        this.pending = rest;
        break;
      }

      if (!rest.startsWith(OSC_52_PREFIX)) {
        output += "\x1b";
        cursor = escIndex + 1;
        continue;
      }

      // Found start of an OSC 52 sequence: locate BEL (\x07) or ST (\x1b\\).
      const term = findOscTerminator(rest, OSC_52_PREFIX.length);
      if (!term) {
        if (rest.length > MAX_OSC_BUFFER_CHARS) {
          // Bound memory on malformed unterminated OSC 52 payloads by dropping the prefix.
          cursor = escIndex + OSC_52_PREFIX.length;
          continue;
        }
        this.pending = rest;
        break;
      }

      const body = rest.slice(OSC_52_PREFIX.length, term.bodyEnd);
      const seqLen = term.seqEnd;
      if (isOsc52ReadQuery(body)) {
        // Drop clipboard read query silently.
        cursor = escIndex + seqLen;
        continue;
      }

      // Preserve non-read OSC 52 sequences (e.g., writes if gated elsewhere) unchanged.
      output += rest.slice(0, seqLen);
      cursor = escIndex + seqLen;
    }

    return output;
  }

  flush(): string {
    const rest = this.pending;
    this.pending = "";
    return rest;
  }
}

function findOscTerminator(
  text: string,
  fromIndex: number,
): { bodyEnd: number; seqEnd: number } | null {
  for (let i = fromIndex; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "\x07") {
      return { bodyEnd: i, seqEnd: i + 1 };
    }
    if (ch === "\x1b") {
      if (i + 1 >= text.length) {
        return null;
      }
      if (text[i + 1] === "\\") {
        return { bodyEnd: i, seqEnd: i + 2 };
      }
    }
  }
  return null;
}

function isOsc52ReadQuery(body: string): boolean {
  const semi = body.indexOf(";");
  if (semi === -1) return false;
  const payload = body.slice(semi + 1).trim();
  return payload === "?";
}
