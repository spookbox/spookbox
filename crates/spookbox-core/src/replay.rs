//! Terminal scrollback replay trait and Phase 1 bounded pure-Rust ring buffer.
//!
//! Phase 2 can slot server-side `libghostty-vt 1.x` screen-state rehydration
//! behind the same [`TerminalReplay`] trait without changing `SessionHub`.

use std::collections::VecDeque;

/// Default per-session scrollback ring buffer capacity (512 KiB).
pub const DEFAULT_REPLAY_CAPACITY_BYTES: usize = 512 * 1024;

/// Replay payload handed to a newly attached or reconnected terminal client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaySnapshot {
    /// Raw ANSI/UTF-8 bytes to emit immediately before live output resumes.
    pub bytes: Vec<u8>,
    /// `true` when older scrollback was evicted because output exceeded buffer capacity.
    pub truncated: bool,
    /// `true` when the hub should nudge the guest PTY (`SIGWINCH` / resize)
    /// so full-screen TUIs redraw cleanly on top of the replayed bytes.
    pub request_sigwinch: bool,
}

/// Strategy for recording PTY output and producing reconnect replay snapshots.
pub trait TerminalReplay: Send + Sync {
    /// Records newly produced PTY output bytes (already OSC-52-filtered).
    fn push(&mut self, data: &[u8]);

    /// Captures a snapshot suitable for replaying to a newly attached client.
    fn snapshot(&self) -> ReplaySnapshot;

    /// Clears all buffered replay state.
    fn clear(&mut self);

    /// Current buffered byte length.
    fn len(&self) -> usize;

    /// Returns `true` when no bytes are buffered.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Bounded pure-Rust byte ring buffer for Phase 1 reconnect replay.
#[derive(Debug, Clone)]
pub struct RingBufferReplay {
    capacity: usize,
    buffer: VecDeque<u8>,
    truncated: bool,
}

impl Default for RingBufferReplay {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_CAPACITY_BYTES)
    }
}

impl RingBufferReplay {
    /// Creates a bounded ring buffer retaining at most `capacity` bytes.
    ///
    /// A `capacity` of `0` disables replay buffering cleanly.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            buffer: VecDeque::with_capacity(capacity.min(64 * 1024)),
            truncated: false,
        }
    }

    /// Configured maximum byte capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
}

impl TerminalReplay for RingBufferReplay {
    fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.capacity == 0 {
            self.truncated = true;
            return;
        }

        if data.len() >= self.capacity {
            let skip = data.len().saturating_sub(self.capacity);
            let tail = data.get(skip..).unwrap_or(&[]);
            self.buffer.clear();
            self.buffer.extend(tail.iter().copied());
            self.truncated = true;
            return;
        }

        let needed = self.buffer.len().saturating_add(data.len());
        if needed > self.capacity {
            let overflow = needed.saturating_sub(self.capacity);
            let drop_count = overflow.min(self.buffer.len());
            self.buffer.drain(..drop_count);
            self.truncated = true;
        }
        self.buffer.extend(data.iter().copied());
    }

    fn snapshot(&self) -> ReplaySnapshot {
        let mut bytes = Vec::with_capacity(self.buffer.len());
        let (first, second) = self.buffer.as_slices();
        bytes.extend_from_slice(first);
        bytes.extend_from_slice(second);
        ReplaySnapshot {
            request_sigwinch: !bytes.is_empty(),
            bytes,
            truncated: self.truncated,
        }
    }

    fn clear(&mut self) {
        self.buffer.clear();
        self.truncated = false;
    }

    fn len(&self) -> usize {
        self.buffer.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_retains_tail_within_capacity_and_marks_truncation() {
        let mut replay = RingBufferReplay::new(8);
        assert!(replay.is_empty());
        assert!(!replay.snapshot().request_sigwinch);

        replay.push(b"abcd");
        let snap1 = replay.snapshot();
        assert_eq!(snap1.bytes, b"abcd");
        assert!(!snap1.truncated);
        assert!(snap1.request_sigwinch);

        replay.push(b"efghij");
        let snap2 = replay.snapshot();
        assert_eq!(snap2.bytes, b"cdefghij");
        assert!(snap2.truncated);

        // Single chunk larger than capacity keeps exact tail without overflowing.
        replay.push(b"0123456789ABCDEF");
        let snap3 = replay.snapshot();
        assert_eq!(snap3.bytes, b"89ABCDEF");
        assert!(snap3.truncated);
    }
}
