//! Real-time signal numbering (`32..=64`), `siginfo_t` metadata, FIFO RT queuing,
//! and unified standard+RT delivery planning (`kernel/signal.c`).

use ferrux_types::{DeterministicHasher, Errno, Pid, VirtAddr};

use crate::{DefaultAction, SigSet, Signal};

/// First Linux kernel real-time signal number.
pub const SIGRTMIN: u32 = 32;

/// Last Linux kernel real-time signal number.
pub const SIGRTMAX: u32 = 64;

/// Number of real-time signal slots (`32..=64` inclusive).
pub const NUM_RT_SIGNALS: usize = 33;

/// Fixed capacity of each process's FIFO real-time pending signal queue.
pub const MAX_RT_PENDING_SIGNALS: usize = 32;

/// Validated Linux signal number covering both standard (`1..=31`) and real-time (`32..=64`) signals.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct SignalNum(u8);

impl SignalNum {
    /// Validates and wraps a raw Linux signal number (`1..=64`).
    pub const fn from_num(num: u32) -> Result<Self, Errno> {
        if num >= 1 && num <= SIGRTMAX {
            Ok(Self(num as u8))
        } else {
            Err(Errno::Einval)
        }
    }

    /// Wraps a standard POSIX [`Signal`] (`1..=31`).
    #[must_use]
    pub const fn from_standard(sig: Signal) -> Self {
        Self(sig as u8)
    }

    /// Validates and wraps a real-time signal number (`32..=64`).
    pub const fn from_realtime(num: u32) -> Result<Self, Errno> {
        if num >= SIGRTMIN && num <= SIGRTMAX {
            Ok(Self(num as u8))
        } else {
            Err(Errno::Einval)
        }
    }

    /// Returns the numeric Linux signal number (`1..=64`).
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0 as u32
    }

    /// Returns the zero-based bit index (`0..=63`) in a 64-bit `sigset_t`.
    #[must_use]
    pub const fn as_index(self) -> usize {
        (self.0 as usize).saturating_sub(1)
    }

    /// Returns the zero-based index (`0..=32`) into the RT action table, or `None` for standard signals.
    #[must_use]
    pub const fn rt_index(self) -> Option<usize> {
        if self.0 as u32 >= SIGRTMIN && self.0 as u32 <= SIGRTMAX {
            Some((self.0 as usize).saturating_sub(SIGRTMIN as usize))
        } else {
            None
        }
    }

    /// Returns the single-bit mask representing this signal in a 64-bit [`SigSet`].
    #[must_use]
    pub const fn bit(self) -> u64 {
        let shift = (self.0 as u32).saturating_sub(1);
        match 1u64.checked_shl(shift) {
            Some(mask) => mask,
            None => 0,
        }
    }

    /// Returns `true` if this is a standard POSIX signal (`1..=31`).
    #[must_use]
    pub const fn is_standard(self) -> bool {
        self.0 >= 1 && (self.0 as u32) < SIGRTMIN
    }

    /// Returns `true` if this is a real-time signal (`32..=64`).
    #[must_use]
    pub const fn is_realtime(self) -> bool {
        (self.0 as u32) >= SIGRTMIN && (self.0 as u32) <= SIGRTMAX
    }

    /// Returns `true` for uncatchable signals (`SIGKILL = 9`, `SIGSTOP = 19`).
    #[must_use]
    pub const fn is_uncatchable(self) -> bool {
        self.0 == Signal::Sigkill as u8 || self.0 == Signal::Sigstop as u8
    }

    /// Converts to [`Signal`] if this is a standard signal (`1..=31`).
    #[must_use]
    pub const fn as_standard(self) -> Option<Signal> {
        match Signal::from_num(self.0 as u32) {
            Ok(sig) => Some(sig),
            Err(_) => None,
        }
    }

    /// Returns the Linux default action for this signal (real-time signals default to `Terminate`).
    #[must_use]
    pub const fn default_action(self) -> DefaultAction {
        match self.as_standard() {
            Some(sig) => sig.default_action(),
            None => DefaultAction::Terminate,
        }
    }
}

/// Linux `si_code` origin values for `siginfo_t`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
#[repr(i32)]
pub enum SigCode {
    /// Sent by `kill(2)` or `raise(3)`.
    #[default]
    SiUser = 0,
    /// Sent by `sigqueue(3)` / `rt_sigqueueinfo(2)`.
    SiQueue = -1,
    /// Sent by POSIX timer expiration.
    SiTimer = -2,
    /// Sent by `tkill(2)` / `tgkill(2)`.
    SiTkill = -6,
    /// Sent by the kernel.
    SiKernel = 128,
}

/// Payload carried by `sigqueue(3)` / `rt_sigqueueinfo(2)` (`union sigval`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum SigVal {
    Int(i32),
    Ptr(u64),
}

impl Default for SigVal {
    fn default() -> Self {
        Self::Int(0)
    }
}

/// Simplified Linux `siginfo_t` metadata attached to queued signals.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SigInfo {
    pub signal: SignalNum,
    pub errno: i32,
    pub code: SigCode,
    pub sender_pid: Pid,
    pub sender_uid: u32,
    pub value: SigVal,
    pub seq: u64,
}

impl SigInfo {
    /// Constructs a `SI_USER` `siginfo_t` record.
    #[must_use]
    pub const fn user(signal: SignalNum, sender_pid: Pid, seq: u64) -> Self {
        Self {
            signal,
            errno: 0,
            code: SigCode::SiUser,
            sender_pid,
            sender_uid: 0,
            value: SigVal::Int(0),
            seq,
        }
    }

    /// Constructs a `SI_QUEUE` `siginfo_t` record carrying a [`SigVal`] payload.
    #[must_use]
    pub const fn queued(
        signal: SignalNum,
        sender_pid: Pid,
        sender_uid: u32,
        value: SigVal,
        seq: u64,
    ) -> Self {
        Self {
            signal,
            errno: 0,
            code: SigCode::SiQueue,
            sender_pid,
            sender_uid,
            value,
            seq,
        }
    }

    /// Feeds this `SigInfo` into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.signal.as_u32());
        hasher.write_u32(self.errno as u32);
        hasher.write_u32((self.code as i32) as u32);
        hasher.write_u32(self.sender_pid.0);
        hasher.write_u32(self.sender_uid);
        match self.value {
            SigVal::Int(v) => {
                hasher.write_u32(0);
                hasher.write_u64((v as i64) as u64);
            }
            SigVal::Ptr(p) => {
                hasher.write_u32(1);
                hasher.write_u64(p);
            }
        }
        hasher.write_u64(self.seq);
    }
}

/// Fixed-capacity FIFO queue for pending real-time signals (`32..=64`).
///
/// Unlike standard POSIX signals (`1..=31`), real-time signals **never coalesce**:
/// multiple instances of the same signal number are retained and delivered in
/// ascending `seq` (FIFO) order within the lowest-numbered deliverable signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRtQueue {
    entries: [Option<SigInfo>; MAX_RT_PENDING_SIGNALS],
    len: usize,
    mask: SigSet,
}

impl Default for PendingRtQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingRtQueue {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_RT_PENDING_SIGNALS],
            len: 0,
            mask: SigSet::EMPTY,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_RT_PENDING_SIGNALS
    }

    /// Returns the 64-bit mask of all RT signals that have at least one pending entry.
    #[must_use]
    pub const fn mask(&self) -> SigSet {
        self.mask
    }

    /// Returns how many queued instances of `sig` are currently pending.
    #[must_use]
    pub fn count_for(&self, sig: SignalNum) -> usize {
        self.entries
            .iter()
            .flatten()
            .filter(|item| item.signal == sig)
            .count()
    }

    /// Enqueues a real-time signal instance without coalescing.
    ///
    /// Rejects non-real-time signals with `Errno::Einval` and returns `Errno::Eagain`
    /// when the queue has reached `MAX_RT_PENDING_SIGNALS`.
    pub fn enqueue(&mut self, info: SigInfo) -> Result<(), Errno> {
        if !info.signal.is_realtime() {
            return Err(Errno::Einval);
        }
        for slot in &mut self.entries {
            if slot.is_none() {
                *slot = Some(info);
                self.mask.insert_num(info.signal);
                self.len = self.len.saturating_add(1);
                return Ok(());
            }
        }
        Err(Errno::Eagain)
    }

    /// Removes and returns the earliest (`min seq`) instance of the lowest-numbered
    /// unblocked pending real-time signal.
    pub fn dequeue_lowest_fifo(&mut self, blocked: SigSet) -> Option<SigInfo> {
        let mut effective_blocked = blocked;
        effective_blocked.strip_uncatchable();
        let deliverable = self.mask.difference_full(effective_blocked);
        let sig = deliverable.lowest_num()?;
        self.dequeue_signal_fifo(sig)
    }

    /// Removes and returns the earliest (`min seq`) instance of `sig`.
    pub fn dequeue_signal_fifo(&mut self, sig: SignalNum) -> Option<SigInfo> {
        let mut best_idx: Option<usize> = None;
        let mut best_seq: u64 = u64::MAX;

        for (idx, slot) in self.entries.iter().enumerate() {
            if let Some(item) = slot
                && item.signal == sig
                && (best_idx.is_none() || item.seq < best_seq)
            {
                best_idx = Some(idx);
                best_seq = item.seq;
            }
        }

        let idx = best_idx?;
        let removed = self.entries.get_mut(idx)?.take()?;
        self.len = self.len.saturating_sub(1);

        if self.count_for(sig) == 0 {
            self.mask.remove_num(sig);
        }
        Some(removed)
    }

    /// Drops all queued instances of `sig` and returns the count removed.
    pub fn remove_all(&mut self, sig: SignalNum) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.entries {
            if slot.as_ref().is_some_and(|item| item.signal == sig) {
                *slot = None;
                removed = removed.saturating_add(1);
            }
        }
        self.len = self.len.saturating_sub(removed);
        if removed > 0 {
            self.mask.remove_num(sig);
        }
        removed
    }

    pub fn clear(&mut self) {
        self.entries.fill(None);
        self.len = 0;
        self.mask = SigSet::EMPTY;
    }

    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut count = 0usize;
        let mut recomputed = SigSet::EMPTY;
        for entry in self.entries.iter().flatten() {
            if !entry.signal.is_realtime() {
                return Err(Errno::Einval);
            }
            recomputed.insert_num(entry.signal);
            count = count.saturating_add(1);
        }
        if count != self.len || recomputed != self.mask {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::try_from(self.len).unwrap_or(0));
        hasher.write_u64(self.mask.raw());
        // Canonical order: ascending signal number, then ascending sequence number.
        for num in SIGRTMIN..=SIGRTMAX {
            let Ok(sig) = SignalNum::from_realtime(num) else {
                continue;
            };
            if !self.mask.contains_num(sig) {
                continue;
            }
            let mut last_seq: Option<u64> = None;
            loop {
                let mut next: Option<SigInfo> = None;
                for entry in self.entries.iter().flatten() {
                    if entry.signal != sig {
                        continue;
                    }
                    let after_last = match last_seq {
                        Some(prev) => entry.seq > prev,
                        None => true,
                    };
                    if after_last && next.is_none_or(|cur| entry.seq < cur.seq) {
                        next = Some(*entry);
                    }
                }
                let Some(item) = next else {
                    break;
                };
                item.hash_state(hasher);
                last_seq = Some(item.seq);
            }
        }
    }
}

/// Complete kernel-facing delivery plan produced when dequeueing the next standard or RT signal.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DeliveryPlan {
    pub signal: SignalNum,
    pub info: SigInfo,
    pub handler: Option<VirtAddr>,
    pub default_action: Option<DefaultAction>,
    pub saved_mask: SigSet,
    pub on_altstack: bool,
    pub altstack_top: Option<VirtAddr>,
    pub restart_syscall: bool,
}

/// Unified outcome of delivering the next pending standard (`1..=31`) or real-time (`32..=64`) signal.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum RtDeliveryOutcome {
    None,
    Ignored {
        signal: SignalNum,
        info: SigInfo,
    },
    Default {
        signal: SignalNum,
        action: DefaultAction,
        info: SigInfo,
    },
    InvokeHandler(DeliveryPlan),
}
