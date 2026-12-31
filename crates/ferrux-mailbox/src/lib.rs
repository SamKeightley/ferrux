// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation Linux mailbox framework channel & TX/RX queue
//! model (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - Bounded [`MailboxMsg`] payloads up to [`MBOX_MAX_MSG_LEN`] bytes.
//! - Fixed-capacity [`MailboxChan`] with FIFO ring queues for TX and RX,
//!   explicit `in_flight` TX state machine (`send_message`, `start_tx`,
//!   `tx_done`, `peek_head`, `receive_message`, `dequeue_rx`), and
//!   `tx_done_count` / `rx_count` / `dropped_count` accounting.
//! - Deterministic [`MailboxChan::hash_state`] and
//!   [`MailboxChan::verify_invariants`] helpers for deterministic simulation
//!   testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum payload length of a single mailbox message in bytes.
pub const MBOX_MAX_MSG_LEN: usize = 64;
/// Fixed TX FIFO queue capacity.
pub const MBOX_TX_QUEUE_CAP: usize = 16;
/// Fixed RX FIFO queue capacity.
pub const MBOX_RX_QUEUE_CAP: usize = 16;

/// Bounded mailbox message payload.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MailboxMsg {
    len: usize,
    data: [u8; MBOX_MAX_MSG_LEN],
}

impl MailboxMsg {
    /// Creates an empty zero-length mailbox message.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            len: 0,
            data: [0u8; MBOX_MAX_MSG_LEN],
        }
    }

    /// Constructs a mailbox message from `bytes`, rejecting payloads longer
    /// than [`MBOX_MAX_MSG_LEN`] with `Errno::Einval`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() > MBOX_MAX_MSG_LEN {
            return Err(Errno::Einval);
        }
        let mut msg = Self::empty();
        let target = msg.data.get_mut(..bytes.len()).ok_or(Errno::Einval)?;
        target.copy_from_slice(bytes);
        msg.len = bytes.len();
        Ok(msg)
    }

    /// Returns the valid payload bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.data.get(..self.len).unwrap_or(&[])
    }

    /// Returns the payload length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the payload is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Fixed-capacity FIFO ring buffer of [`MailboxMsg`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct MailboxRing<const CAP: usize> {
    slots: [MailboxMsg; CAP],
    head: usize,
    tail: usize,
    count: usize,
}

impl<const CAP: usize> MailboxRing<CAP> {
    const fn new() -> Self {
        Self {
            slots: [MailboxMsg::empty(); CAP],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    const fn len(&self) -> usize {
        self.count
    }

    const fn is_full(&self) -> bool {
        self.count == CAP
    }

    fn push(&mut self, msg: MailboxMsg) -> bool {
        if self.is_full() || CAP == 0 {
            return false;
        }
        let Some(slot) = self.slots.get_mut(self.tail) else {
            return false;
        };
        *slot = msg;
        self.tail = self.tail.saturating_add(1).checked_rem(CAP).unwrap_or(0);
        self.count = self.count.saturating_add(1);
        true
    }

    fn peek(&self) -> Option<&MailboxMsg> {
        if self.count == 0 {
            return None;
        }
        self.slots.get(self.head)
    }

    fn pop(&mut self) -> Option<MailboxMsg> {
        if self.count == 0 || CAP == 0 {
            return None;
        }
        let msg = self.slots.get(self.head).copied()?;
        self.head = self.head.saturating_add(1).checked_rem(CAP).unwrap_or(0);
        self.count = self.count.saturating_sub(1);
        Some(msg)
    }

    fn verify_invariants(&self) -> bool {
        CAP > 0 && self.head < CAP && self.tail < CAP && self.count <= CAP
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.head as u64);
        hasher.write_u64(self.tail as u64);
        hasher.write_u64(self.count as u64);
        for i in 0..self.count {
            let idx = self.head.saturating_add(i).checked_rem(CAP).unwrap_or(0);
            if let Some(msg) = self.slots.get(idx) {
                hasher.write_u64(msg.len as u64);
                hasher.write_bytes(msg.as_bytes());
            }
        }
    }
}

/// Deterministic, fixed-capacity Linux mailbox channel model.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MailboxChan {
    tx_queue: MailboxRing<MBOX_TX_QUEUE_CAP>,
    rx_queue: MailboxRing<MBOX_RX_QUEUE_CAP>,
    in_flight: bool,
    tx_done_count: u64,
    rx_count: u64,
    dropped_count: u64,
}

impl Default for MailboxChan {
    fn default() -> Self {
        Self::new()
    }
}

impl MailboxChan {
    /// Creates an empty mailbox channel with no message in flight.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tx_queue: MailboxRing::new(),
            rx_queue: MailboxRing::new(),
            in_flight: false,
            tx_done_count: 0,
            rx_count: 0,
            dropped_count: 0,
        }
    }

    /// Enqueues an outbound message payload into the TX FIFO ring.
    ///
    /// Returns `Err(Errno::Einval)` if `payload.len() > MBOX_MAX_MSG_LEN`, or
    /// increments `dropped_count` and returns `Err(Errno::Eagain)` when full.
    pub fn send_message(&mut self, payload: &[u8]) -> Result<(), Errno> {
        let msg = MailboxMsg::from_slice(payload)?;
        if !self.tx_queue.push(msg) {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return Err(Errno::Eagain);
        }
        Ok(())
    }

    /// Peeks at the head message of the TX queue without removing it.
    #[must_use]
    pub fn peek_head(&self) -> Option<&MailboxMsg> {
        self.tx_queue.peek()
    }

    /// Starts transmission by popping the TX queue head if no message is
    /// currently in flight.
    ///
    /// Returns `Err(Errno::Ebusy)` if a transmission is already in flight,
    /// `Ok(None)` if the TX queue is empty, or `Ok(Some(msg))` and sets
    /// `in_flight = true`.
    pub fn start_tx(&mut self) -> Result<Option<MailboxMsg>, Errno> {
        if self.in_flight {
            return Err(Errno::Ebusy);
        }
        let Some(msg) = self.tx_queue.pop() else {
            return Ok(None);
        };
        self.in_flight = true;
        Ok(Some(msg))
    }

    /// Completes the in-flight transmission, clearing `in_flight` and
    /// incrementing `tx_done_count`.
    ///
    /// Returns `Err(Errno::Einval)` if no transmission is in flight.
    pub fn tx_done(&mut self) -> Result<(), Errno> {
        if !self.in_flight {
            return Err(Errno::Einval);
        }
        self.in_flight = false;
        self.tx_done_count = self.tx_done_count.saturating_add(1);
        Ok(())
    }

    /// Enqueues an inbound message payload into the RX FIFO ring.
    ///
    /// Returns `Err(Errno::Einval)` if `payload.len() > MBOX_MAX_MSG_LEN`, or
    /// increments `dropped_count` and returns `Err(Errno::Enospc)` when full.
    pub fn receive_message(&mut self, payload: &[u8]) -> Result<(), Errno> {
        let msg = MailboxMsg::from_slice(payload)?;
        if !self.rx_queue.push(msg) {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return Err(Errno::Enospc);
        }
        self.rx_count = self.rx_count.saturating_add(1);
        Ok(())
    }

    /// Dequeues the oldest inbound message from the RX FIFO ring.
    pub fn dequeue_rx(&mut self) -> Option<MailboxMsg> {
        self.rx_queue.pop()
    }

    /// Returns `true` if a TX message is currently in flight.
    #[must_use]
    pub const fn in_flight(&self) -> bool {
        self.in_flight
    }

    /// Returns the number of queued outbound messages waiting to start TX.
    #[must_use]
    pub const fn tx_len(&self) -> usize {
        self.tx_queue.len()
    }

    /// Returns the number of queued inbound messages waiting to be dequeued.
    #[must_use]
    pub const fn rx_len(&self) -> usize {
        self.rx_queue.len()
    }

    /// Returns the total count of completed TX messages.
    #[must_use]
    pub const fn tx_done_count(&self) -> u64 {
        self.tx_done_count
    }

    /// Returns the total count of accepted RX messages.
    #[must_use]
    pub const fn rx_count(&self) -> u64 {
        self.rx_count
    }

    /// Returns the total count of messages dropped due to full queues.
    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    /// Verifies internal ring buffer bounds invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        self.tx_queue.verify_invariants() && self.rx_queue.verify_invariants()
    }

    /// Computes a deterministic 64-bit FNV-1a state digest.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.tx_queue.hash_into(&mut hasher);
        self.rx_queue.hash_into(&mut hasher);
        hasher.write_u32(u32::from(self.in_flight));
        hasher.write_u64(self.tx_done_count);
        hasher.write_u64(self.rx_count);
        hasher.write_u64(self.dropped_count);
        hasher.finish()
    }
}
