//! Streaming byte-level OSC 52 clipboard-read filter.
//!
//! Drops terminal clipboard read queries (`ESC ] 52 ; <selection> ; ? BEL` and
//! `ESC ] 52 ; <selection> ; ? ESC \`, including leading-zero OSC codes like
//! `052`) even when split across arbitrary PTY output chunk boundaries.
//!
//! Preserves:
//! - OSC 52 clipboard writes (`ESC ] 52 ; <selection> ; <base64> (BEL | ST)`)
//! - Unrelated OSC sequences (`ESC ] 0 ; title BEL`, `ESC ] 8 ; ... ST`, etc.)
//! - Normal ANSI CSI escape sequences and valid UTF-8 byte streams.
//!
//! Note on 8-bit C1 OSC (`0x9D`): UTF-8 uses `0x9D` as a valid continuation
//! byte (for example, right double quotation mark `”` = `E2 80 9D`), so raw
//! `0x9D` is intentionally NOT treated as an OSC introducer in UTF-8 streams.

const ESC: u8 = 0x1B;
const BEL: u8 = 0x07;
const MAX_PARAM_BYTES: usize = 16;
const MAX_SELECTION_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Ground,
    Esc,
    OscParam { param_len: usize },
    Osc52Selection { selection_len: usize },
    Osc52DataStart,
    Osc52QueryAfterQuestion,
    Osc52QueryEsc,
}

/// Stateful streaming filter that removes OSC 52 clipboard read queries from PTY output.
#[derive(Debug, Clone)]
pub struct Osc52Filter {
    state: State,
    pending: Vec<u8>,
    param_digits: Vec<u8>,
    blocked_reads: u64,
}

impl Default for Osc52Filter {
    fn default() -> Self {
        Self::new()
    }
}

impl Osc52Filter {
    /// Creates a new filter starting in the ground state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: State::Ground,
            pending: Vec::with_capacity(96),
            param_digits: Vec::with_capacity(MAX_PARAM_BYTES),
            blocked_reads: 0,
        }
    }

    /// Number of OSC 52 clipboard read queries dropped so far.
    #[must_use]
    pub const fn blocked_reads(&self) -> u64 {
        self.blocked_reads
    }

    /// Filters a chunk of PTY output bytes, buffering any partial OSC 52 prefix
    /// until enough bytes arrive to classify it safely.
    pub fn filter_chunk(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        self.filter_into(input, &mut out);
        out
    }

    /// Appends filtered bytes from `input` into `out`.
    pub fn filter_into(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &byte in input {
            self.step(byte, out);
        }
    }

    /// Flushes any trailing buffered non-query bytes at stream EOF.
    ///
    /// Incomplete clipboard read queries (`ESC ] 52 ; <sel> ; ?...`) are
    /// dropped instead of emitted so a truncated query cannot leak through.
    pub fn flush(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        match self.state {
            State::Osc52QueryAfterQuestion | State::Osc52QueryEsc => {
                self.pending.clear();
                self.param_digits.clear();
                self.blocked_reads = self.blocked_reads.saturating_add(1);
            }
            _ => {
                out.append(&mut self.pending);
                self.param_digits.clear();
            }
        }
        self.state = State::Ground;
        out
    }

    fn step(&mut self, byte: u8, out: &mut Vec<u8>) {
        match self.state {
            State::Ground => {
                if byte == ESC {
                    self.pending.clear();
                    self.pending.push(ESC);
                    self.state = State::Esc;
                } else {
                    out.push(byte);
                }
            }
            State::Esc => {
                if byte == b']' {
                    self.pending.push(b']');
                    self.param_digits.clear();
                    self.state = State::OscParam { param_len: 0 };
                } else if byte == ESC {
                    // Emit previous lone ESC and start a new ESC candidate.
                    out.append(&mut self.pending);
                    self.pending.push(ESC);
                    self.state = State::Esc;
                } else {
                    out.append(&mut self.pending);
                    out.push(byte);
                    self.state = State::Ground;
                }
            }
            State::OscParam { param_len } => {
                if byte.is_ascii_digit() && param_len < MAX_PARAM_BYTES {
                    self.pending.push(byte);
                    self.param_digits.push(byte);
                    self.state = State::OscParam {
                        param_len: param_len.saturating_add(1),
                    };
                } else if byte == b';' {
                    self.pending.push(b';');
                    if is_osc_52_code(&self.param_digits) {
                        self.param_digits.clear();
                        self.state = State::Osc52Selection { selection_len: 0 };
                    } else {
                        self.flush_to_ground(out);
                    }
                } else {
                    self.flush_to_ground(out);
                    self.step(byte, out);
                }
            }
            State::Osc52Selection { selection_len } => {
                if byte == b';' {
                    self.pending.push(b';');
                    self.state = State::Osc52DataStart;
                } else if byte == BEL {
                    self.pending.push(BEL);
                    self.flush_to_ground(out);
                } else if byte == ESC {
                    // Incomplete OSC 52 without data field; emit it and re-enter Esc.
                    self.flush_to_ground(out);
                    self.pending.push(ESC);
                    self.state = State::Esc;
                } else if selection_len < MAX_SELECTION_BYTES {
                    self.pending.push(byte);
                    self.state = State::Osc52Selection {
                        selection_len: selection_len.saturating_add(1),
                    };
                } else {
                    self.pending.push(byte);
                    self.flush_to_ground(out);
                }
            }
            State::Osc52DataStart => {
                if byte == b'?' {
                    self.pending.push(b'?');
                    self.state = State::Osc52QueryAfterQuestion;
                } else {
                    // Clipboard write or clear (non-'?'): release immediately and re-process byte.
                    self.flush_to_ground(out);
                    self.step(byte, out);
                }
            }
            State::Osc52QueryAfterQuestion => {
                if byte == BEL {
                    self.drop_query();
                } else if byte == ESC {
                    self.state = State::Osc52QueryEsc;
                } else {
                    // Not an exact `?` query payload; flush buffered bytes and re-process.
                    self.flush_to_ground(out);
                    self.step(byte, out);
                }
            }
            State::Osc52QueryEsc => {
                if byte == b'\\' {
                    self.drop_query();
                } else {
                    // Terminal aborts an OSC on unexpected ESC; drop the aborted `?` query
                    // and process the new escape sequence cleanly.
                    self.drop_query();
                    self.pending.push(ESC);
                    self.state = State::Esc;
                    self.step(byte, out);
                }
            }
        }
    }

    fn flush_to_ground(&mut self, out: &mut Vec<u8>) {
        out.append(&mut self.pending);
        self.param_digits.clear();
        self.state = State::Ground;
    }

    fn drop_query(&mut self) {
        self.pending.clear();
        self.param_digits.clear();
        self.state = State::Ground;
        self.blocked_reads = self.blocked_reads.saturating_add(1);
    }
}

fn is_osc_52_code(digits: &[u8]) -> bool {
    if digits.is_empty() {
        return false;
    }
    let mut trimmed = digits;
    while let Some((&b'0', rest)) = trimmed.split_first() {
        trimmed = rest;
    }
    trimmed == b"52"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_osc52_bel_and_st_queries_and_leading_zeros() {
        let mut filter = Osc52Filter::new();
        let input = concat!(
            "before",
            "\x1b]52;c;?\x07",
            "middle",
            "\x1b]52;p;?\x1b\\",
            "zero",
            "\x1b]0052;c;?\x07",
            "after"
        );
        let mut out = filter.filter_chunk(input.as_bytes());
        out.extend_from_slice(&filter.flush());

        assert_eq!(out, b"beforemiddlezeroafter");
        assert_eq!(filter.blocked_reads(), 3);
    }

    #[test]
    fn drops_queries_across_every_single_byte_split() {
        let payload = b"hi\x1b]52;c;?\x07ok\x1b]52;;?\x1b\\done";
        let mut filter = Osc52Filter::new();
        let mut out = Vec::new();
        for chunk in payload.chunks(1) {
            out.extend_from_slice(&filter.filter_chunk(chunk));
        }
        out.extend_from_slice(&filter.flush());

        assert_eq!(out, b"hiokdone");
        assert_eq!(filter.blocked_reads(), 2);
    }

    #[test]
    fn preserves_osc52_writes_other_osc_csi_and_utf8_with_0x9d() {
        let mut filter = Osc52Filter::new();
        // U+201D right double quote encodes as E2 80 9D (contains 0x9D continuation byte).
        let input = concat!(
            "\x1b[32mgreen\x1b[0m ",
            "\x1b]0;Window Title\x07",
            "\x1b]52;c;aGVsbG8=\x07",
            "\x1b]52;c;d29ybGQ=\x1b\\",
            "\x1b]520;c;?\x07",
            "quoted \u{201d} text"
        );

        let mut out = Vec::new();
        for chunk in input.as_bytes().chunks(3) {
            out.extend_from_slice(&filter.filter_chunk(chunk));
        }
        out.extend_from_slice(&filter.flush());

        assert_eq!(out, input.as_bytes());
        assert_eq!(filter.blocked_reads(), 0);
    }

    #[test]
    fn aborted_query_followed_by_csi_drops_query_and_preserves_csi() {
        let mut filter = Osc52Filter::new();
        let input = b"A\x1b]52;c;?\x1b[31mred\x1b[0m";
        let mut out = filter.filter_chunk(input);
        out.extend_from_slice(&filter.flush());

        assert_eq!(out, b"A\x1b[31mred\x1b[0m");
        assert_eq!(filter.blocked_reads(), 1);
    }
}
