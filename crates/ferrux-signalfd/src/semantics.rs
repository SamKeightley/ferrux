//! Linux `signalfd4(2)` uncatchable-signal filtering and standard-vs-RT coalescing semantics.

use ferrux_types::Errno;

use crate::{MAX_SIGNO, SignalMask, Signalfd, SignalfdSiginfo};

/// Linux `SIGKILL` signal number (uncatchable; ignored by `signalfd`).
pub const SIGKILL: u32 = 9;
/// Linux `SIGSTOP` signal number (uncatchable; ignored by `signalfd`).
pub const SIGSTOP: u32 = 19;
/// First Linux real-time signal number (`SIGRTMIN`).
pub const SIGRTMIN: u32 = 32;

/// Bitmask of signals that Linux `signalfd4(2)` silently strips from the mask (`SIGKILL | SIGSTOP`).
pub const UNCATCHABLE_MASK_BITS: u64 = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));

impl SignalMask {
    /// Returns a copy of this mask with uncatchable signals (`SIGKILL`, `SIGSTOP`) cleared,
    /// matching Linux `signalfd4(2)` mask sanitization.
    #[must_use]
    pub const fn without_uncatchable(self) -> Self {
        Self(self.0 & !UNCATCHABLE_MASK_BITS)
    }

    /// Returns `true` if `signo` is a Linux real-time signal (`32..=64`).
    #[must_use]
    pub const fn is_rt_signal(signo: u32) -> bool {
        signo >= SIGRTMIN && signo <= MAX_SIGNO
    }

    /// Returns `true` if `signo` is uncatchable (`SIGKILL` or `SIGSTOP`).
    #[must_use]
    pub const fn is_uncatchable(signo: u32) -> bool {
        signo == SIGKILL || signo == SIGSTOP
    }
}

impl<const MAX_PENDING: usize> Signalfd<MAX_PENDING> {
    /// Enqueues `info` following Linux signal semantics:
    /// - Rejects `ssi_signo` outside `1..=64` with [`Errno::Einval`].
    /// - Silently ignores uncatchable signals (`SIGKILL`, `SIGSTOP`), returning `Ok(false)`.
    /// - Silently ignores signals not selected by `self.mask`, returning `Ok(false)`.
    /// - Coalesces **standard** signals (`1..=31`): if an identical standard signal is already
    ///   queued, returns `Ok(false)` without duplicating it.
    /// - Queues **real-time** signals (`32..=64`) as distinct FIFO entries.
    pub fn enqueue_linux(&mut self, info: SignalfdSiginfo) -> Result<bool, Errno> {
        let signo = info.ssi_signo;
        if signo == 0 || signo > MAX_SIGNO {
            return Err(Errno::Einval);
        }
        if SignalMask::is_uncatchable(signo) || !self.mask.contains(signo) {
            return Ok(false);
        }
        if !SignalMask::is_rt_signal(signo) && self.contains_pending_signo(signo) {
            return Ok(false);
        }
        self.enqueue(info)
    }

    /// Returns `true` if `signo` is currently present in the pending queue.
    #[must_use]
    pub fn contains_pending_signo(&self, signo: u32) -> bool {
        if MAX_PENDING == 0 || self.len == 0 {
            return false;
        }
        for offset in 0..self.len {
            let idx = self
                .head
                .checked_add(offset)
                .and_then(|s| s.checked_rem(MAX_PENDING));
            if let Some(i) = idx
                && let Some(Some(info)) = self.queue.get(i)
                && info.ssi_signo == signo
            {
                return true;
            }
        }
        false
    }

    /// Drops any queued entries that are uncatchable or no longer selected by `self.mask`,
    /// preserving FIFO order of retained entries. Returns the number of dropped entries.
    pub fn retain_masked(&mut self) -> usize {
        if MAX_PENDING == 0 || self.len == 0 {
            return 0;
        }
        let mut kept: [Option<SignalfdSiginfo>; MAX_PENDING] = [None; MAX_PENDING];
        let mut kept_len = 0usize;
        let mut dropped = 0usize;

        for offset in 0..self.len {
            let idx = self
                .head
                .checked_add(offset)
                .and_then(|s| s.checked_rem(MAX_PENDING));
            if let Some(i) = idx
                && let Some(Some(info)) = self.queue.get(i)
            {
                let keep = !SignalMask::is_uncatchable(info.ssi_signo)
                    && self.mask.contains(info.ssi_signo);
                if keep && let Some(dst) = kept.get_mut(kept_len) {
                    *dst = Some(*info);
                    kept_len = kept_len.saturating_add(1);
                } else {
                    dropped = dropped.saturating_add(1);
                }
            }
        }

        self.queue = kept;
        self.head = 0;
        self.len = kept_len;
        dropped
    }
}
