//! Credit-based `FlowAck` backpressure controllers for server senders and client receivers.
//!
//! Default window is 256 KiB ([`DEFAULT_FLOW_WINDOW_BYTES`]), with receivers
//! emitting a `FlowAck` (`0x03`) once at least 64 KiB ([`DEFAULT_ACK_THRESHOLD_BYTES`])
//! of `Output` (`0x00`) bytes have been processed.

use crate::error::ProtocolError;

/// Default credit-based flow-control window (256 KiB).
pub const DEFAULT_FLOW_WINDOW_BYTES: u32 = 256 * 1024;

/// Default receiver acknowledgement batch threshold (64 KiB = 1/4 window).
pub const DEFAULT_ACK_THRESHOLD_BYTES: u32 = 64 * 1024;

/// Maximum permitted flow-control window (16 MiB) to bound memory allocation.
pub const MAX_FLOW_WINDOW_BYTES: u32 = 16 * 1024 * 1024;

/// Server-side credit tracker for a single attached client stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderFlowControl {
    window_bytes: u32,
    available_credits: u32,
    paused: bool,
    pause_count: u64,
    total_sent_bytes: u64,
    total_acked_bytes: u64,
}

impl SenderFlowControl {
    /// Creates a new sender credit tracker initialized with full `window_bytes` credits.
    pub fn new(window_bytes: u32) -> Result<Self, ProtocolError> {
        if window_bytes == 0 || window_bytes > MAX_FLOW_WINDOW_BYTES {
            return Err(ProtocolError::InvalidFlowConfig(format!(
                "window_bytes must be within 1..={MAX_FLOW_WINDOW_BYTES}, got {window_bytes}"
            )));
        }
        Ok(Self {
            window_bytes,
            available_credits: window_bytes,
            paused: false,
            pause_count: 0,
            total_sent_bytes: 0,
            total_acked_bytes: 0,
        })
    }

    /// Creates a sender tracker using [`DEFAULT_FLOW_WINDOW_BYTES`] (256 KiB).
    #[must_use]
    pub const fn with_default_window() -> Self {
        Self {
            window_bytes: DEFAULT_FLOW_WINDOW_BYTES,
            available_credits: DEFAULT_FLOW_WINDOW_BYTES,
            paused: false,
            pause_count: 0,
            total_sent_bytes: 0,
            total_acked_bytes: 0,
        }
    }

    /// Configured window ceiling in bytes.
    #[must_use]
    pub const fn window_bytes(&self) -> u32 {
        self.window_bytes
    }

    /// Remaining send credits in bytes.
    #[must_use]
    pub const fn available_credits(&self) -> u32 {
        self.available_credits
    }

    /// Bytes currently in flight awaiting a client `FlowAck`.
    #[must_use]
    pub const fn in_flight_bytes(&self) -> u32 {
        self.window_bytes.saturating_sub(self.available_credits)
    }

    /// Returns `true` while the sender has zero remaining credit and must pause.
    #[must_use]
    pub const fn is_paused(&self) -> bool {
        self.paused
    }

    /// Number of times this client transitioned from active to paused due to backpressure.
    #[must_use]
    pub const fn pause_count(&self) -> u64 {
        self.pause_count
    }

    /// Total payload bytes authorized for sending.
    #[must_use]
    pub const fn total_sent_bytes(&self) -> u64 {
        self.total_sent_bytes
    }

    /// Total payload bytes acknowledged by the client.
    #[must_use]
    pub const fn total_acked_bytes(&self) -> u64 {
        self.total_acked_bytes
    }

    /// Consumes up to `requested_bytes` of available credit and returns how many
    /// bytes the caller may emit now.
    ///
    /// If `requested_bytes > 0` and credits reach `0` (or were already `0`), the
    /// controller marks itself paused and increments [`Self::pause_count`] on the
    /// active-to-paused transition.
    pub fn take_credits(&mut self, requested_bytes: usize) -> usize {
        if requested_bytes == 0 {
            return 0;
        }
        let avail = usize::try_from(self.available_credits).unwrap_or(usize::MAX);
        let granted = requested_bytes.min(avail);
        let granted_u32 = u32::try_from(granted).unwrap_or(u32::MAX);

        self.available_credits = self.available_credits.saturating_sub(granted_u32);
        self.total_sent_bytes = self.total_sent_bytes.saturating_add(u64::from(granted_u32));

        if self.available_credits == 0 {
            self.mark_paused();
        }
        granted
    }

    /// Applies a client `FlowAck` credit replenishment, clamped to `window_bytes` so
    /// an untrusted peer cannot inflate credits above the configured ceiling.
    ///
    /// Returns `Ok(true)` if the stream transitioned from paused back to active.
    pub fn apply_ack(&mut self, acked_bytes: u32) -> Result<bool, ProtocolError> {
        if acked_bytes == 0 {
            return Err(ProtocolError::ZeroFlowAck);
        }
        self.available_credits = self
            .available_credits
            .saturating_add(acked_bytes)
            .min(self.window_bytes);
        self.total_acked_bytes = self
            .total_acked_bytes
            .saturating_add(u64::from(acked_bytes));

        if self.paused && self.available_credits > 0 {
            self.paused = false;
            return Ok(true);
        }
        Ok(false)
    }

    fn mark_paused(&mut self) {
        if !self.paused {
            self.paused = true;
            self.pause_count = self.pause_count.saturating_add(1);
        }
    }
}

/// Client-side receiver accumulator that batches `FlowAck` frames once enough
/// `Output` bytes have been consumed by the terminal renderer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverFlowControl {
    window_bytes: u32,
    ack_threshold_bytes: u32,
    unacked_bytes: u32,
    total_received_bytes: u64,
    total_acked_bytes: u64,
}

impl ReceiverFlowControl {
    /// Creates a receiver flow controller with explicit window and ack batch threshold.
    pub fn new(window_bytes: u32, ack_threshold_bytes: u32) -> Result<Self, ProtocolError> {
        if window_bytes == 0 || window_bytes > MAX_FLOW_WINDOW_BYTES {
            return Err(ProtocolError::InvalidFlowConfig(format!(
                "window_bytes must be within 1..={MAX_FLOW_WINDOW_BYTES}, got {window_bytes}"
            )));
        }
        if ack_threshold_bytes == 0 || ack_threshold_bytes > window_bytes {
            return Err(ProtocolError::InvalidFlowConfig(format!(
                "ack_threshold_bytes must be within 1..={window_bytes}, got {ack_threshold_bytes}"
            )));
        }
        Ok(Self {
            window_bytes,
            ack_threshold_bytes,
            unacked_bytes: 0,
            total_received_bytes: 0,
            total_acked_bytes: 0,
        })
    }

    /// Creates a receiver flow controller with default 256 KiB window and 64 KiB ack threshold.
    #[must_use]
    pub const fn with_defaults() -> Self {
        Self {
            window_bytes: DEFAULT_FLOW_WINDOW_BYTES,
            ack_threshold_bytes: DEFAULT_ACK_THRESHOLD_BYTES,
            unacked_bytes: 0,
            total_received_bytes: 0,
            total_acked_bytes: 0,
        }
    }

    /// Configured window ceiling in bytes.
    #[must_use]
    pub const fn window_bytes(&self) -> u32 {
        self.window_bytes
    }

    /// Threshold at which [`Self::on_received`] emits a `FlowAck` count.
    #[must_use]
    pub const fn ack_threshold_bytes(&self) -> u32 {
        self.ack_threshold_bytes
    }

    /// Unacknowledged bytes accumulated so far.
    #[must_use]
    pub const fn unacked_bytes(&self) -> u32 {
        self.unacked_bytes
    }

    /// Total bytes recorded via [`Self::on_received`].
    #[must_use]
    pub const fn total_received_bytes(&self) -> u64 {
        self.total_received_bytes
    }

    /// Total bytes returned to the caller for `FlowAck` emission.
    #[must_use]
    pub const fn total_acked_bytes(&self) -> u64 {
        self.total_acked_bytes
    }

    /// Records `bytes` processed from an `Output` (`0x00`) frame.
    ///
    /// Returns `Some(ack_bytes)` once accumulated unacknowledged bytes reach
    /// [`Self::ack_threshold_bytes`].
    pub fn on_received(&mut self, bytes: u32) -> Option<u32> {
        if bytes == 0 {
            return None;
        }
        self.total_received_bytes = self.total_received_bytes.saturating_add(u64::from(bytes));
        self.unacked_bytes = self.unacked_bytes.saturating_add(bytes);
        if self.unacked_bytes >= self.ack_threshold_bytes {
            let ack = self.unacked_bytes;
            self.unacked_bytes = 0;
            self.total_acked_bytes = self.total_acked_bytes.saturating_add(u64::from(ack));
            Some(ack)
        } else {
            None
        }
    }

    /// Flushes any pending unacknowledged bytes immediately.
    pub fn flush_ack(&mut self) -> Option<u32> {
        if self.unacked_bytes == 0 {
            return None;
        }
        let ack = self.unacked_bytes;
        self.unacked_bytes = 0;
        self.total_acked_bytes = self.total_acked_bytes.saturating_add(u64::from(ack));
        Some(ack)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_pauses_on_exhaustion_and_resumes_on_ack() {
        let mut sender = SenderFlowControl::with_default_window();
        assert_eq!(sender.window_bytes(), 262_144);
        assert!(!sender.is_paused());

        // Drain the full 256 KiB window across two chunks.
        assert_eq!(sender.take_credits(200_000), 200_000);
        assert!(!sender.is_paused());
        assert_eq!(sender.pause_count(), 0);

        assert_eq!(sender.take_credits(100_000), 62_144);
        assert!(sender.is_paused());
        assert_eq!(sender.pause_count(), 1);
        assert_eq!(sender.available_credits(), 0);
        assert_eq!(sender.in_flight_bytes(), 262_144);

        // Additional attempts while paused grant 0 and do not double-count the same pause.
        assert_eq!(sender.take_credits(1024), 0);
        assert_eq!(sender.pause_count(), 1);

        // Ack restores credits and resumes.
        let resumed = match sender.apply_ack(65_536) {
            Ok(flag) => flag,
            Err(err) => panic!("unexpected ack error: {err}"),
        };
        assert!(resumed);
        assert!(!sender.is_paused());
        assert_eq!(sender.available_credits(), 65_536);

        // Over-acking is clamped to window_bytes.
        let resumed_again = match sender.apply_ack(u32::MAX) {
            Ok(flag) => flag,
            Err(err) => panic!("unexpected clamp ack error: {err}"),
        };
        assert!(!resumed_again);
        assert_eq!(sender.available_credits(), 262_144);
    }

    #[test]
    fn receiver_batches_acks_at_threshold_and_flushes() {
        let mut rx = ReceiverFlowControl::with_defaults();
        assert_eq!(rx.on_received(30_000), None);
        assert_eq!(rx.on_received(30_000), None);
        assert_eq!(rx.on_received(10_000), Some(70_000));
        assert_eq!(rx.unacked_bytes(), 0);

        assert_eq!(rx.on_received(1_024), None);
        assert_eq!(rx.flush_ack(), Some(1_024));
        assert_eq!(rx.flush_ack(), None);
        assert_eq!(rx.total_received_bytes(), 71_024);
        assert_eq!(rx.total_acked_bytes(), 71_024);
    }

    #[test]
    fn rejects_invalid_flow_configs_and_zero_ack() {
        assert!(SenderFlowControl::new(0).is_err());
        assert!(SenderFlowControl::new(MAX_FLOW_WINDOW_BYTES + 1).is_err());
        assert!(ReceiverFlowControl::new(1024, 0).is_err());
        assert!(ReceiverFlowControl::new(1024, 2048).is_err());

        let mut sender = SenderFlowControl::with_default_window();
        assert_eq!(sender.apply_ack(0), Err(ProtocolError::ZeroFlowAck));
    }
}
