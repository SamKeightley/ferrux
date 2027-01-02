//! Deterministic Ring-A file-descriptor notification primitives for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - [`Eventfd`]: counter and semaphore modes with `EFD_NONBLOCK` / `EFD_CLOEXEC` semantics.
//! - [`Signalfd`]: bounded pending signal queue snapshot filtered by a [`SignalMask`].
//! - [`Timerfd`]: monotonic/realtime/boottime expiration counter with periodic reload.
//! - [`EventTable`]: fixed-capacity generational [`Arena`] table for managing all three kinds.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, LogicalTick, Pid};

/// Maximum representable `eventfd` counter value (`u64::MAX - 1`).
pub const EFD_COUNTER_MAX: u64 = u64::MAX - 1;

/// Default bounded pending-signal queue capacity for [`Signalfd`].
pub const DEFAULT_SIGNAL_QUEUE_CAP: usize = 16;

/// Linux `EFD_SEMAPHORE` flag (`include/uapi/linux/eventfd.h`).
pub const EFD_SEMAPHORE: u32 = 0x0000_0001;
/// Linux `EFD_NONBLOCK` flag (`O_NONBLOCK` on x86_64/asm-generic).
pub const EFD_NONBLOCK: u32 = 0x0000_0800;
/// Linux `EFD_CLOEXEC` flag (`O_CLOEXEC` on x86_64/asm-generic).
pub const EFD_CLOEXEC: u32 = 0x0008_0000;
const EFD_VALID_FLAGS: u32 = EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC;

/// Linux `SFD_NONBLOCK` flag (`include/uapi/linux/signalfd.h`).
pub const SFD_NONBLOCK: u32 = 0x0000_0800;
/// Linux `SFD_CLOEXEC` flag (`include/uapi/linux/signalfd.h`).
pub const SFD_CLOEXEC: u32 = 0x0008_0000;
const SFD_VALID_FLAGS: u32 = SFD_NONBLOCK | SFD_CLOEXEC;

/// Linux `TFD_NONBLOCK` flag (`include/uapi/linux/timerfd.h`).
pub const TFD_NONBLOCK: u32 = 0x0000_0800;
/// Linux `TFD_CLOEXEC` flag (`include/uapi/linux/timerfd.h`).
pub const TFD_CLOEXEC: u32 = 0x0008_0000;
const TFD_VALID_CREATE_FLAGS: u32 = TFD_NONBLOCK | TFD_CLOEXEC;

/// Linux `TFD_TIMER_ABSTIME` flag for `timerfd_settime`.
pub const TFD_TIMER_ABSTIME: u32 = 0x0000_0001;
/// Linux `TFD_TIMER_CANCEL_ON_SET` flag for `timerfd_settime`.
pub const TFD_TIMER_CANCEL_ON_SET: u32 = 0x0000_0002;
const TFD_VALID_SETTIME_FLAGS: u32 = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET;

/// Linux `POLLIN` readiness bit.
pub const POLLIN: u32 = 0x0001;
/// Linux `POLLOUT` readiness bit.
pub const POLLOUT: u32 = 0x0004;

/// Maximum Linux signal number representable in a 64-bit [`SignalMask`].
pub const MAX_SIGNO: u32 = 64;

/// Decoded `eventfd2(2)` creation flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct EventfdFlags(u32);

impl EventfdFlags {
    /// Decodes raw `EFD_*` flags, rejecting any unknown bits with [`Errno::Einval`].
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !EFD_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_semaphore(self) -> bool {
        (self.0 & EFD_SEMAPHORE) != 0
    }

    #[must_use]
    pub const fn is_nonblock(self) -> bool {
        (self.0 & EFD_NONBLOCK) != 0
    }

    #[must_use]
    pub const fn is_cloexec(self) -> bool {
        (self.0 & EFD_CLOEXEC) != 0
    }
}

/// Deterministic `eventfd` counter state machine.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Eventfd {
    counter: u64,
    flags: EventfdFlags,
}

impl Eventfd {
    /// Creates a new `eventfd` with initial value `initval` and validated `EFD_*` flags.
    pub const fn new(initval: u32, flags: EventfdFlags) -> Self {
        Self {
            counter: initval as u64,
            flags,
        }
    }

    /// Creates a new `eventfd` from raw Linux flags.
    pub const fn from_raw_flags(initval: u32, raw_flags: u32) -> Result<Self, Errno> {
        match EventfdFlags::from_raw(raw_flags) {
            Ok(flags) => Ok(Self::new(initval, flags)),
            Err(e) => Err(e),
        }
    }

    #[must_use]
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    #[must_use]
    pub const fn flags(&self) -> EventfdFlags {
        self.flags
    }

    /// Reads the `eventfd` counter.
    ///
    /// - When `counter == 0`, returns [`Errno::Eagain`].
    /// - In `EFD_SEMAPHORE` mode, decrements `counter` by `1` and returns `1`.
    /// - In counter mode, resets `counter` to `0` and returns the previous value.
    pub fn read(&mut self) -> Result<u64, Errno> {
        if self.counter == 0 {
            return Err(Errno::Eagain);
        }
        if self.flags.is_semaphore() {
            self.counter = self.counter.saturating_sub(1);
            Ok(1)
        } else {
            let val = self.counter;
            self.counter = 0;
            Ok(val)
        }
    }

    /// Adds `val` to the `eventfd` counter.
    ///
    /// - Rejects `u64::MAX` with [`Errno::Einval`].
    /// - Returns [`Errno::Eagain`] if `counter + val > EFD_COUNTER_MAX`
    ///   (leaving `counter` unchanged so callers can block or retry deterministically).
    pub fn write(&mut self, val: u64) -> Result<(), Errno> {
        if val == u64::MAX {
            return Err(Errno::Einval);
        }
        let next = self.counter.checked_add(val).ok_or(Errno::Eagain)?;
        if next > EFD_COUNTER_MAX {
            return Err(Errno::Eagain);
        }
        self.counter = next;
        Ok(())
    }

    /// Returns readiness bits (`POLLIN` when `counter > 0`, `POLLOUT` when `< EFD_COUNTER_MAX`).
    #[must_use]
    pub const fn poll_events(&self) -> u32 {
        let mut mask = 0;
        if self.counter > 0 {
            mask |= POLLIN;
        }
        if self.counter < EFD_COUNTER_MAX {
            mask |= POLLOUT;
        }
        mask
    }

    /// Checks all internal invariants of this `eventfd`.
    pub const fn verify_invariants(&self) -> Result<(), Errno> {
        if self.counter > EFD_COUNTER_MAX {
            return Err(Errno::Eoverflow);
        }
        if (self.flags.bits() & !EFD_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the complete canonical state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.counter);
        hasher.write_u32(self.flags.bits());
    }
}

/// Decoded `signalfd4(2)` creation flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct SignalfdFlags(u32);

impl SignalfdFlags {
    /// Decodes raw `SFD_*` flags, rejecting unknown bits with [`Errno::Einval`].
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !SFD_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_nonblock(self) -> bool {
        (self.0 & SFD_NONBLOCK) != 0
    }

    #[must_use]
    pub const fn is_cloexec(self) -> bool {
        (self.0 & SFD_CLOEXEC) != 0
    }
}

/// 64-bit signal set mask matching Linux `sigset_t` for signals `1..=64`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct SignalMask(u64);

impl SignalMask {
    pub const EMPTY: Self = Self(0);

    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns the bit for signal number `signo` (`1..=64`), or `None` if out of range.
    const fn sig_bit(signo: u32) -> Option<u64> {
        if signo == 0 || signo > MAX_SIGNO {
            return None;
        }
        let shift = match signo.checked_sub(1) {
            Some(s) => s,
            None => return None,
        };
        Some(1u64 << shift)
    }

    /// Adds `signo` (`1..=64`) to this mask.
    pub const fn insert(&mut self, signo: u32) -> Result<(), Errno> {
        match Self::sig_bit(signo) {
            Some(bit) => {
                self.0 |= bit;
                Ok(())
            }
            None => Err(Errno::Einval),
        }
    }

    /// Returns `true` if `signo` is valid and present in this mask.
    #[must_use]
    pub const fn contains(self, signo: u32) -> bool {
        match Self::sig_bit(signo) {
            Some(bit) => (self.0 & bit) != 0,
            None => false,
        }
    }
}

/// Snapshot entry returned when reading from a [`Signalfd`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SignalInfo {
    pub signo: u32,
    pub errno: i32,
    pub code: i32,
    pub pid: Pid,
    pub uid: u32,
    pub tick: LogicalTick,
}

impl SignalInfo {
    /// Creates a minimal snapshot record for `signo` at `tick`.
    #[must_use]
    pub const fn new(signo: u32, pid: Pid, uid: u32, tick: LogicalTick) -> Self {
        Self {
            signo,
            errno: 0,
            code: 0,
            pid,
            uid,
            tick,
        }
    }

    /// Feeds the canonical representation of this signal snapshot into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.signo);
        hasher.write_bytes(&self.errno.to_le_bytes());
        hasher.write_bytes(&self.code.to_le_bytes());
        hasher.write_u32(self.pid.0);
        hasher.write_u32(self.uid);
        hasher.write_u64(self.tick.0);
    }
}

/// Deterministic `signalfd` maintaining a bounded pending signal queue snapshot.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Signalfd<const MAX_PENDING: usize = DEFAULT_SIGNAL_QUEUE_CAP> {
    mask: SignalMask,
    flags: SignalfdFlags,
    queue: [Option<SignalInfo>; MAX_PENDING],
    head: usize,
    len: usize,
    dropped_count: u64,
}

impl<const MAX_PENDING: usize> Signalfd<MAX_PENDING> {
    /// Creates a new `signalfd` listening for signals in `mask`.
    #[must_use]
    pub const fn new(mask: SignalMask, flags: SignalfdFlags) -> Self {
        Self {
            mask,
            flags,
            queue: [None; MAX_PENDING],
            head: 0,
            len: 0,
            dropped_count: 0,
        }
    }

    /// Creates a new `signalfd` from raw Linux flags.
    pub const fn from_raw_flags(mask: SignalMask, raw_flags: u32) -> Result<Self, Errno> {
        match SignalfdFlags::from_raw(raw_flags) {
            Ok(flags) => Ok(Self::new(mask, flags)),
            Err(e) => Err(e),
        }
    }

    #[must_use]
    pub const fn mask(&self) -> SignalMask {
        self.mask
    }

    #[must_use]
    pub const fn flags(&self) -> SignalfdFlags {
        self.flags
    }

    #[must_use]
    pub const fn pending_len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    /// Replaces the signal mask (as in `signalfd4` with an existing descriptor).
    pub const fn set_mask(&mut self, mask: SignalMask) {
        self.mask = mask;
    }

    /// Enqueues a signal snapshot if its `signo` is matched by `self.mask`.
    ///
    /// - Returns `Err(Errno::Einval)` if `info.signo` is outside `1..=64`.
    /// - Returns `Ok(false)` if the signal is not selected by the current mask.
    /// - Returns `Err(Errno::Eagain)` (incrementing `dropped_count`) when the queue is full.
    pub fn enqueue(&mut self, info: SignalInfo) -> Result<bool, Errno> {
        if info.signo == 0 || info.signo > MAX_SIGNO {
            return Err(Errno::Einval);
        }
        if !self.mask.contains(info.signo) {
            return Ok(false);
        }
        if MAX_PENDING == 0 || self.len >= MAX_PENDING {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return Err(Errno::Eagain);
        }
        let tail = self
            .head
            .checked_add(self.len)
            .and_then(|s| s.checked_rem(MAX_PENDING))
            .ok_or(Errno::Eoverflow)?;
        let slot = self.queue.get_mut(tail).ok_or(Errno::Eoverflow)?;
        *slot = Some(info);
        self.len = self.len.saturating_add(1);
        Ok(true)
    }

    /// Replaces the current pending queue with a deterministic snapshot filtered by `self.mask`.
    ///
    /// Returns the number of matching signals captured into the queue.
    pub fn load_snapshot(&mut self, pending: &[SignalInfo]) -> Result<usize, Errno> {
        self.queue = [None; MAX_PENDING];
        self.head = 0;
        self.len = 0;
        let mut loaded: usize = 0;
        for &info in pending {
            if info.signo == 0 || info.signo > MAX_SIGNO {
                return Err(Errno::Einval);
            }
            if !self.mask.contains(info.signo) {
                continue;
            }
            if loaded >= MAX_PENDING {
                self.dropped_count = self.dropped_count.saturating_add(1);
                continue;
            }
            let slot = self.queue.get_mut(loaded).ok_or(Errno::Eoverflow)?;
            *slot = Some(info);
            loaded = loaded.saturating_add(1);
        }
        self.len = loaded;
        Ok(loaded)
    }

    /// Pops the oldest pending signal snapshot, or returns [`Errno::Eagain`] if empty.
    pub fn read(&mut self) -> Result<SignalInfo, Errno> {
        if self.len == 0 || MAX_PENDING == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.queue.get_mut(self.head).ok_or(Errno::Eoverflow)?;
        let info = slot.take().ok_or(Errno::Eagain)?;
        self.head = self
            .head
            .checked_add(1)
            .and_then(|h| h.checked_rem(MAX_PENDING))
            .ok_or(Errno::Eoverflow)?;
        self.len = self.len.saturating_sub(1);
        Ok(info)
    }

    /// Returns the oldest pending signal without consuming it.
    #[must_use]
    pub fn peek(&self) -> Option<&SignalInfo> {
        if self.len == 0 {
            return None;
        }
        self.queue.get(self.head)?.as_ref()
    }

    /// Returns readiness bits (`POLLIN` when at least one pending signal is queued).
    #[must_use]
    pub const fn poll_events(&self) -> u32 {
        if self.len > 0 { POLLIN } else { 0 }
    }

    /// Checks all internal invariants of this `signalfd`.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if (self.flags.bits() & !SFD_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if self.len > MAX_PENDING {
            return Err(Errno::Eoverflow);
        }
        if MAX_PENDING == 0 {
            if self.head != 0 || self.len != 0 {
                return Err(Errno::Einval);
            }
            return Ok(());
        }
        if self.head >= MAX_PENDING {
            return Err(Errno::Einval);
        }
        let mut active: usize = 0;
        for info in self.queue.iter().flatten() {
            if info.signo == 0 || info.signo > MAX_SIGNO {
                return Err(Errno::Einval);
            }
            active = active.saturating_add(1);
        }
        if active != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the complete canonical state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.mask.bits());
        hasher.write_u32(self.flags.bits());
        hasher.write_u64(self.len as u64);
        hasher.write_u64(self.dropped_count);
        if MAX_PENDING == 0 {
            return;
        }
        for offset in 0..self.len {
            let idx = self
                .head
                .checked_add(offset)
                .and_then(|s| s.checked_rem(MAX_PENDING));
            if let Some(i) = idx
                && let Some(Some(info)) = self.queue.get(i)
            {
                info.hash_state(hasher);
            }
        }
    }
}

/// Clock domain for a [`Timerfd`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u32)]
pub enum TimerClockId {
    Realtime = 0,
    Monotonic = 1,
    Boottime = 7,
}

impl TimerClockId {
    /// Decodes a Linux `CLOCK_*` identifier accepted by `timerfd_create(2)`.
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Realtime),
            1 => Ok(Self::Monotonic),
            7 => Ok(Self::Boottime),
            _ => Err(Errno::Einval),
        }
    }
}

/// Decoded `timerfd_create(2)` flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct TimerfdFlags(u32);

impl TimerfdFlags {
    /// Decodes raw `TFD_*` creation flags, rejecting unknown bits with [`Errno::Einval`].
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !TFD_VALID_CREATE_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_nonblock(self) -> bool {
        (self.0 & TFD_NONBLOCK) != 0
    }

    #[must_use]
    pub const fn is_cloexec(self) -> bool {
        (self.0 & TFD_CLOEXEC) != 0
    }
}

/// Nanosecond representation of Linux `struct itimerspec`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct ItimerSpec {
    pub interval_ns: u64,
    pub value_ns: u64,
}

impl ItimerSpec {
    pub const DISARMED: Self = Self {
        interval_ns: 0,
        value_ns: 0,
    };

    #[must_use]
    pub const fn is_armed(self) -> bool {
        self.value_ns != 0
    }
}

/// Deterministic `timerfd` with expiration counter and periodic reload.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Timerfd {
    clock_id: TimerClockId,
    flags: TimerfdFlags,
    armed: bool,
    next_expiry_ns: u64,
    interval_ns: u64,
    expirations: u64,
}

impl Timerfd {
    /// Creates a new disarmed `timerfd` for `clock_id`.
    #[must_use]
    pub const fn new(clock_id: TimerClockId, flags: TimerfdFlags) -> Self {
        Self {
            clock_id,
            flags,
            armed: false,
            next_expiry_ns: 0,
            interval_ns: 0,
            expirations: 0,
        }
    }

    /// Creates a new disarmed `timerfd` from raw Linux clock ID and flags.
    pub const fn from_raw(clock_raw: u32, raw_flags: u32) -> Result<Self, Errno> {
        let clock_id = match TimerClockId::from_raw(clock_raw) {
            Ok(c) => c,
            Err(e) => return Err(e),
        };
        let flags = match TimerfdFlags::from_raw(raw_flags) {
            Ok(f) => f,
            Err(e) => return Err(e),
        };
        Ok(Self::new(clock_id, flags))
    }

    #[must_use]
    pub const fn clock_id(&self) -> TimerClockId {
        self.clock_id
    }

    #[must_use]
    pub const fn flags(&self) -> TimerfdFlags {
        self.flags
    }

    #[must_use]
    pub const fn is_armed(&self) -> bool {
        self.armed
    }

    #[must_use]
    pub const fn expirations(&self) -> u64 {
        self.expirations
    }

    /// Returns the remaining duration until next expiry and the periodic interval.
    #[must_use]
    pub const fn gettime(&self, now: LogicalTick) -> ItimerSpec {
        if !self.armed {
            return ItimerSpec::DISARMED;
        }
        ItimerSpec {
            interval_ns: self.interval_ns,
            value_ns: self.next_expiry_ns.saturating_sub(now.0),
        }
    }

    /// Arms or disarms the timer (matching `timerfd_settime(2)`), returning the previous setting.
    pub fn settime(
        &mut self,
        new_spec: ItimerSpec,
        now: LogicalTick,
        settime_flags: u32,
    ) -> Result<ItimerSpec, Errno> {
        if (settime_flags & !TFD_VALID_SETTIME_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        let prev = self.gettime(now);
        self.expirations = 0;

        if new_spec.value_ns == 0 {
            self.armed = false;
            self.next_expiry_ns = 0;
            self.interval_ns = 0;
            return Ok(prev);
        }

        let abstime = (settime_flags & TFD_TIMER_ABSTIME) != 0;
        let next_expiry = if abstime {
            new_spec.value_ns
        } else {
            now.0
                .checked_add(new_spec.value_ns)
                .ok_or(Errno::Eoverflow)?
        };

        self.armed = true;
        self.next_expiry_ns = next_expiry;
        self.interval_ns = new_spec.interval_ns;
        Ok(prev)
    }

    /// Advances the timer to `now`, accumulating expirations and reloading periodic timers.
    ///
    /// Returns the number of newly fired expirations on this call.
    pub fn advance_to(&mut self, now: LogicalTick) -> u64 {
        if !self.armed || now.0 < self.next_expiry_ns {
            return 0;
        }
        if self.interval_ns == 0 {
            self.armed = false;
            self.next_expiry_ns = 0;
            self.expirations = self.expirations.saturating_add(1);
            return 1;
        }
        let elapsed = now.0.saturating_sub(self.next_expiry_ns);
        let intervals_elapsed = elapsed.checked_div(self.interval_ns).unwrap_or(0);
        let fired = intervals_elapsed.saturating_add(1);
        self.expirations = self.expirations.saturating_add(fired);
        let advance = fired.saturating_mul(self.interval_ns);
        self.next_expiry_ns = self.next_expiry_ns.saturating_add(advance);
        fired
    }

    /// Reads and resets the accumulated expiration counter, or returns [`Errno::Eagain`] if zero.
    pub fn read(&mut self) -> Result<u64, Errno> {
        if self.expirations == 0 {
            return Err(Errno::Eagain);
        }
        let count = self.expirations;
        self.expirations = 0;
        Ok(count)
    }

    /// Returns readiness bits (`POLLIN` when `expirations > 0`).
    #[must_use]
    pub const fn poll_events(&self) -> u32 {
        if self.expirations > 0 { POLLIN } else { 0 }
    }

    /// Checks all internal invariants of this `timerfd`.
    pub const fn verify_invariants(&self) -> Result<(), Errno> {
        if (self.flags.bits() & !TFD_VALID_CREATE_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if !self.armed && (self.next_expiry_ns != 0 || self.interval_ns != 0) {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the complete canonical state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.clock_id as u32);
        hasher.write_u32(self.flags.bits());
        hasher.write_u32(u32::from(self.armed));
        hasher.write_u64(self.next_expiry_ns);
        hasher.write_u64(self.interval_ns);
        hasher.write_u64(self.expirations);
    }
}

/// Tagged notification descriptor stored inside an [`EventTable`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum EventObject<const MAX_PENDING: usize = DEFAULT_SIGNAL_QUEUE_CAP> {
    Event(Eventfd),
    Signal(Signalfd<MAX_PENDING>),
    Timer(Timerfd),
}

impl<const MAX_PENDING: usize> EventObject<MAX_PENDING> {
    /// Returns readiness bits for the underlying descriptor.
    #[must_use]
    pub const fn poll_events(&self) -> u32 {
        match self {
            Self::Event(e) => e.poll_events(),
            Self::Signal(s) => s.poll_events(),
            Self::Timer(t) => t.poll_events(),
        }
    }

    /// Checks internal invariants for the underlying descriptor.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        match self {
            Self::Event(e) => e.verify_invariants(),
            Self::Signal(s) => s.verify_invariants(),
            Self::Timer(t) => t.verify_invariants(),
        }
    }

    /// Feeds the canonical state of the underlying descriptor into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        match self {
            Self::Event(e) => {
                hasher.write_u32(1);
                e.hash_state(hasher);
            }
            Self::Signal(s) => {
                hasher.write_u32(2);
                s.hash_state(hasher);
            }
            Self::Timer(t) => {
                hasher.write_u32(3);
                t.hash_state(hasher);
            }
        }
    }
}

/// Generational handle referencing an [`EventObject`] in an [`EventTable`].
pub type EventId<const MAX_PENDING: usize = DEFAULT_SIGNAL_QUEUE_CAP> =
    GenId<EventObject<MAX_PENDING>>;

/// Fixed-capacity deterministic table managing `eventfd`, `signalfd`, and `timerfd` objects.
#[derive(Debug)]
pub struct EventTable<const N: usize = 64, const MAX_PENDING: usize = DEFAULT_SIGNAL_QUEUE_CAP> {
    objects: Arena<EventObject<MAX_PENDING>, N>,
}

impl<const N: usize, const MAX_PENDING: usize> Default for EventTable<N, MAX_PENDING> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const MAX_PENDING: usize> EventTable<N, MAX_PENDING> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            objects: Arena::new(),
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.objects.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Returns the maximum number of live notification descriptors.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.objects.capacity()
    }

    /// Allocates a new notification descriptor inside the arena.
    pub fn insert(&mut self, obj: EventObject<MAX_PENDING>) -> Result<EventId<MAX_PENDING>, Errno> {
        self.objects.insert(obj)
    }

    /// Creates and inserts a new `eventfd` descriptor from raw Linux `EFD_*` flags.
    pub fn create_eventfd(
        &mut self,
        initval: u32,
        raw_flags: u32,
    ) -> Result<EventId<MAX_PENDING>, Errno> {
        let efd = Eventfd::from_raw_flags(initval, raw_flags)?;
        self.insert(EventObject::Event(efd))
    }

    /// Creates and inserts a new `signalfd` descriptor from raw Linux `SFD_*` flags.
    pub fn create_signalfd(
        &mut self,
        mask: SignalMask,
        raw_flags: u32,
    ) -> Result<EventId<MAX_PENDING>, Errno> {
        let sfd = Signalfd::from_raw_flags(mask, raw_flags)?;
        self.insert(EventObject::Signal(sfd))
    }

    /// Creates and inserts a new disarmed `timerfd` descriptor from raw Linux clock ID and flags.
    pub fn create_timerfd(
        &mut self,
        clock_raw: u32,
        raw_flags: u32,
    ) -> Result<EventId<MAX_PENDING>, Errno> {
        let tfd = Timerfd::from_raw(clock_raw, raw_flags)?;
        self.insert(EventObject::Timer(tfd))
    }

    /// Reads the counter of an `eventfd` entry (`Ebadf` if stale, `Einval` if wrong kind).
    pub fn eventfd_read(&mut self, id: EventId<MAX_PENDING>) -> Result<u64, Errno> {
        match self.objects.get_mut(id).ok_or(Errno::Ebadf)? {
            EventObject::Event(efd) => efd.read(),
            _ => Err(Errno::Einval),
        }
    }

    /// Writes `val` to an `eventfd` entry (`Ebadf` if stale, `Einval` if wrong kind).
    pub fn eventfd_write(&mut self, id: EventId<MAX_PENDING>, val: u64) -> Result<(), Errno> {
        match self.objects.get_mut(id).ok_or(Errno::Ebadf)? {
            EventObject::Event(efd) => efd.write(val),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns `POLLIN`/`POLLOUT` readiness bits for `id`, or `Errno::Ebadf` if stale.
    pub fn poll_events(&self, id: EventId<MAX_PENDING>) -> Result<u32, Errno> {
        Ok(self.objects.get(id).ok_or(Errno::Ebadf)?.poll_events())
    }

    /// Reads an 8-byte little-endian `u64` counter from an `eventfd` or `timerfd`.
    ///
    /// Matches Linux `read(2)` ABI: returns `Errno::Einval` when `dst.len() < 8`
    /// or when `id` refers to a `signalfd`.
    pub fn read_u64_bytes(
        &mut self,
        id: EventId<MAX_PENDING>,
        dst: &mut [u8],
    ) -> Result<usize, Errno> {
        if dst.len() < 8 {
            return Err(Errno::Einval);
        }
        let val = match self.objects.get_mut(id).ok_or(Errno::Ebadf)? {
            EventObject::Event(efd) => efd.read()?,
            EventObject::Timer(tfd) => tfd.read()?,
            EventObject::Signal(_) => return Err(Errno::Einval),
        };
        let out = dst.get_mut(..8).ok_or(Errno::Einval)?;
        out.copy_from_slice(&val.to_le_bytes());
        Ok(8)
    }

    /// Writes an 8-byte little-endian `u64` delta to an `eventfd`.
    ///
    /// Matches Linux `write(2)` ABI: returns `Errno::Einval` when `src.len() != 8`
    /// or when `id` does not refer to an `eventfd`.
    pub fn write_u64_bytes(
        &mut self,
        id: EventId<MAX_PENDING>,
        src: &[u8],
    ) -> Result<usize, Errno> {
        if src.len() != 8 {
            return Err(Errno::Einval);
        }
        let slice = src.get(..8).ok_or(Errno::Einval)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(slice);
        let val = u64::from_le_bytes(raw);
        self.eventfd_write(id, val)?;
        Ok(8)
    }

    #[must_use]
    pub fn get(&self, id: EventId<MAX_PENDING>) -> Option<&EventObject<MAX_PENDING>> {
        self.objects.get(id)
    }

    #[must_use]
    pub fn get_mut(&mut self, id: EventId<MAX_PENDING>) -> Option<&mut EventObject<MAX_PENDING>> {
        self.objects.get_mut(id)
    }

    /// Removes a descriptor and bumps its arena slot generation.
    pub fn remove(&mut self, id: EventId<MAX_PENDING>) -> Option<EventObject<MAX_PENDING>> {
        self.objects.remove(id)
    }

    /// Advances every armed `Timerfd` in canonical slot order to `now`.
    pub fn advance_timers(&mut self, now: LogicalTick) -> u64 {
        let mut total_fired: u64 = 0;
        for (_, obj) in self.objects.iter_mut() {
            if let EventObject::Timer(t) = obj {
                total_fired = total_fired.saturating_add(t.advance_to(now));
            }
        }
        total_fired
    }

    /// Verifies invariants for every live descriptor in canonical slot order.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for (_, obj) in self.objects.iter() {
            obj.verify_invariants()?;
        }
        Ok(())
    }

    /// Hashes every live descriptor in canonical slot order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.objects.len() as u64);
        for (id, obj) in self.objects.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            obj.hash_state(hasher);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_table_typed_dispatch_and_u64_abi() {
        let mut tbl: EventTable<8> = EventTable::new();
        assert_eq!(tbl.capacity(), 8);

        let eid = tbl.create_eventfd(0, EFD_NONBLOCK).unwrap();
        assert_eq!(tbl.poll_events(eid), Ok(POLLOUT));

        let mut small = [0u8; 4];
        assert_eq!(tbl.read_u64_bytes(eid, &mut small), Err(Errno::Einval));
        assert_eq!(tbl.write_u64_bytes(eid, &small), Err(Errno::Einval));

        let delta = 42u64.to_le_bytes();
        assert_eq!(tbl.write_u64_bytes(eid, &delta), Ok(8));
        assert_eq!(tbl.poll_events(eid), Ok(POLLIN | POLLOUT));

        let mut out = [0u8; 8];
        assert_eq!(tbl.read_u64_bytes(eid, &mut out), Ok(8));
        assert_eq!(u64::from_le_bytes(out), 42);
        assert_eq!(tbl.read_u64_bytes(eid, &mut out), Err(Errno::Eagain));

        assert!(tbl.remove(eid).is_some());
        assert_eq!(tbl.poll_events(eid), Err(Errno::Ebadf));
        assert_eq!(tbl.eventfd_read(eid), Err(Errno::Ebadf));
        assert_eq!(tbl.eventfd_write(eid, 1), Err(Errno::Ebadf));
    }

    #[test]
    fn event_table_rejects_wrong_object_kind() {
        let mut tbl: EventTable<4> = EventTable::new();
        let tid = tbl.create_timerfd(1, TFD_NONBLOCK).unwrap();
        let sid = tbl
            .create_signalfd(SignalMask::EMPTY, SFD_NONBLOCK)
            .unwrap();

        assert_eq!(tbl.eventfd_read(tid), Err(Errno::Einval));
        assert_eq!(tbl.eventfd_write(tid, 1), Err(Errno::Einval));

        let mut out = [0u8; 8];
        assert_eq!(tbl.read_u64_bytes(sid, &mut out), Err(Errno::Einval));
        assert_eq!(
            tbl.write_u64_bytes(sid, &1u64.to_le_bytes()),
            Err(Errno::Einval)
        );
        assert_eq!(tbl.verify_invariants(), Ok(()));
    }

    #[test]
    fn eventfd_overflow_preserves_counter() {
        let mut efd = Eventfd::from_raw_flags(0, EFD_NONBLOCK).unwrap();
        assert_eq!(efd.write(u64::MAX), Err(Errno::Einval));
        assert_eq!(efd.write(EFD_COUNTER_MAX), Ok(()));
        assert_eq!(efd.poll_events(), POLLIN);
        assert_eq!(efd.write(1), Err(Errno::Eagain));
        assert_eq!(efd.counter(), EFD_COUNTER_MAX);
        assert_eq!(efd.verify_invariants(), Ok(()));
    }
}
