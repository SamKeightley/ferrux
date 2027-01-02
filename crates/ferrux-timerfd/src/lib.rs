//! Deterministic, fixed-capacity `timerfd` subsystem for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementation of
//! the Linux `timerfd` ABI:
//! - [`TimerfdTable::timerfd_create`] (`CLOCK_MONOTONIC`, `CLOCK_REALTIME`, `TFD_NONBLOCK`, `TFD_CLOEXEC`)
//! - [`TimerfdTable::timerfd_settime`] (relative and `TFD_TIMER_ABSTIME`, one-shot and periodic)
//! - [`TimerfdTable::timerfd_gettime`]
//! - [`TimerfdTable::read`] (returns `u64` expiration count and resets; `Err(Errno::Eagain)` when nonblock and count is 0)
//! - Explicit [`TimerfdTable::tick`] and [`TimerfdTable::advance_clock`] handling multi-period overruns
//!   with checked/saturating arithmetic
//! - Deterministic [`TimerfdTable::hash_state`] helper for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, Timespec};

/// Nanoseconds per second.
pub const NSEC_PER_SEC: u64 = 1_000_000_000;

/// Linux `CLOCK_REALTIME` identifier (`include/uapi/linux/time.h`).
pub const CLOCK_REALTIME: u32 = 0;
/// Linux `CLOCK_MONOTONIC` identifier (`include/uapi/linux/time.h`).
pub const CLOCK_MONOTONIC: u32 = 1;

/// Linux `TFD_NONBLOCK` flag (`O_NONBLOCK` on x86_64/asm-generic).
pub const TFD_NONBLOCK: u32 = 0x0000_0800;
/// Linux `TFD_CLOEXEC` flag (`O_CLOEXEC` on x86_64/asm-generic).
pub const TFD_CLOEXEC: u32 = 0x0008_0000;
const TFD_VALID_CREATE_FLAGS: u32 = TFD_NONBLOCK | TFD_CLOEXEC;

/// Linux `TFD_TIMER_ABSTIME` flag for `timerfd_settime(2)`.
pub const TFD_TIMER_ABSTIME: u32 = 0x0000_0001;
const TFD_VALID_SETTIME_FLAGS: u32 = TFD_TIMER_ABSTIME;

/// Linux `EPOLLIN` readiness bit (matches `ferrux_epoll::EpollFlags::EPOLLIN`).
pub const EPOLLIN: u32 = 0x0000_0001;
/// Linux `EPOLLERR` readiness bit (matches `ferrux_epoll::EpollFlags::EPOLLERR`).
pub const EPOLLERR: u32 = 0x0000_0008;
/// Linux `EPOLLHUP` readiness bit (matches `ferrux_epoll::EpollFlags::EPOLLHUP`).
pub const EPOLLHUP: u32 = 0x0000_0010;

/// Default fixed capacity for [`TimerfdTable`].
pub const DEFAULT_TIMERFD_CAPACITY: usize = 64;

/// Clock domain supported by `ferrux-timerfd`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ClockId {
    Realtime = CLOCK_REALTIME,
    Monotonic = CLOCK_MONOTONIC,
}

impl ClockId {
    /// Decodes a raw Linux `CLOCK_*` identifier accepted by `timerfd_create(2)`.
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        match raw {
            CLOCK_REALTIME => Ok(Self::Realtime),
            CLOCK_MONOTONIC => Ok(Self::Monotonic),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw Linux `CLOCK_*` identifier.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::Realtime => CLOCK_REALTIME,
            Self::Monotonic => CLOCK_MONOTONIC,
        }
    }
}

/// Decoded `timerfd_create(2)` flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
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

/// Linux ABI `struct itimerspec` representation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct Itimerspec {
    pub it_interval: Timespec,
    pub it_value: Timespec,
}

impl Itimerspec {
    /// Returns a zeroed (disarmed) `Itimerspec`.
    #[must_use]
    pub const fn disarmed() -> Self {
        Self {
            it_interval: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
        }
    }

    /// Constructs an `Itimerspec` from nanosecond interval and initial expiration values.
    #[must_use]
    pub const fn from_nanos(interval_ns: u64, value_ns: u64) -> Self {
        Self {
            it_interval: Timespec::from_nanos(interval_ns),
            it_value: Timespec::from_nanos(value_ns),
        }
    }
}

/// Validates and converts a [`Timespec`] into nanoseconds using checked arithmetic.
pub const fn timespec_to_nanos(ts: Timespec) -> Result<u64, Errno> {
    if ts.tv_nsec >= NSEC_PER_SEC {
        return Err(Errno::Einval);
    }
    let Some(secs_ns) = ts.tv_sec.checked_mul(NSEC_PER_SEC) else {
        return Err(Errno::Eoverflow);
    };
    let Some(total) = secs_ns.checked_add(ts.tv_nsec) else {
        return Err(Errno::Eoverflow);
    };
    Ok(total)
}

/// Computes `(expirations_added, next_expiry_ns)` for a periodic timer that has reached
/// or passed `first_expiry` at clock value `now_ns`, using overflow-free `u128` arithmetic.
///
/// Returns `None` for `next_expiry_ns` if the next phase-aligned expiration exceeds `u64::MAX`,
/// preventing infinite re-firing at `u64::MAX <= now_ns`.
fn compute_periodic_overrun(
    first_expiry: u64,
    now_ns: u64,
    interval_ns: u64,
) -> (u64, Option<u64>) {
    if interval_ns == 0 {
        return (1, None);
    }
    let elapsed = u128::from(now_ns.saturating_sub(first_expiry));
    let interval = u128::from(interval_ns);
    let extra = elapsed.checked_div(interval).unwrap_or(0);
    let periods = extra.saturating_add(1);
    let fired = u64::try_from(periods).unwrap_or(u64::MAX);
    let next_expiry = periods
        .checked_mul(interval)
        .and_then(|offset| u128::from(first_expiry).checked_add(offset))
        .and_then(|ns| u64::try_from(ns).ok())
        .filter(|&ns| ns > now_ns);
    (fired, next_expiry)
}

/// State of a single deterministic `timerfd` entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TimerfdEntry {
    clock_id: ClockId,
    flags: TimerfdFlags,
    armed: bool,
    next_expiry_ns: u64,
    interval_ns: u64,
    expirations: u64,
}

impl TimerfdEntry {
    #[must_use]
    pub const fn clock_id(&self) -> ClockId {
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
    pub const fn next_expiry_ns(&self) -> u64 {
        self.next_expiry_ns
    }

    #[must_use]
    pub const fn interval_ns(&self) -> u64 {
        self.interval_ns
    }

    #[must_use]
    pub const fn pending_expirations(&self) -> u64 {
        self.expirations
    }

    /// Returns `true` when the expiration counter is non-zero (Linux `timerfd_poll` readable).
    #[must_use]
    pub const fn is_readable(&self) -> bool {
        self.expirations > 0
    }

    /// Returns Linux `epoll`-compatible readiness bits (`EPOLLIN` when `expirations > 0`).
    #[must_use]
    pub const fn readiness_bits(&self) -> u32 {
        if self.expirations > 0 { EPOLLIN } else { 0 }
    }

    fn current_itimerspec(&self, now_ns: u64) -> Itimerspec {
        if !self.armed {
            return Itimerspec::disarmed();
        }
        let remaining_ns = self.next_expiry_ns.saturating_sub(now_ns);
        Itimerspec::from_nanos(self.interval_ns, remaining_ns)
    }

    fn process_clock(&mut self, now_ns: u64) {
        if !self.armed || now_ns < self.next_expiry_ns {
            return;
        }
        if self.interval_ns == 0 {
            self.expirations = self.expirations.saturating_add(1);
            self.armed = false;
            self.next_expiry_ns = 0;
        } else {
            let (fired, next_expiry) =
                compute_periodic_overrun(self.next_expiry_ns, now_ns, self.interval_ns);
            self.expirations = self.expirations.saturating_add(fired);
            if let Some(next_ns) = next_expiry {
                self.next_expiry_ns = next_ns;
            } else {
                // Next phase-aligned deadline exceeds u64::MAX: disarm cleanly.
                self.armed = false;
                self.next_expiry_ns = 0;
            }
        }
    }
}

/// Generational capability handle referencing a slot inside [`TimerfdTable`].
pub type TimerfdId = GenId<TimerfdEntry>;

/// Deterministic, fixed-capacity `timerfd` table backed by [`Arena`].
#[derive(Debug)]
pub struct TimerfdTable<const N: usize = DEFAULT_TIMERFD_CAPACITY> {
    arena: Arena<TimerfdEntry, N>,
    monotonic_ns: u64,
    realtime_ns: u64,
}

impl<const N: usize> Default for TimerfdTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> TimerfdTable<N> {
    /// Creates an empty `timerfd` table with both clocks starting at `0` ns.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            arena: Arena::new(),
            monotonic_ns: 0,
            realtime_ns: 0,
        }
    }

    /// Creates a table with explicit initial clock timestamps.
    #[must_use]
    pub const fn with_clocks(monotonic_ns: u64, realtime_ns: u64) -> Self {
        Self {
            arena: Arena::new(),
            monotonic_ns,
            realtime_ns,
        }
    }

    /// Returns the number of live `timerfd` instances.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.arena.len()
    }

    /// Returns `true` if no `timerfd` instances are allocated.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.arena.is_empty()
    }

    /// Returns the fixed maximum capacity of this table.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.arena.capacity()
    }

    /// Returns the current logical timestamp in nanoseconds for `clock_id`.
    #[must_use]
    pub const fn clock_now(&self, clock_id: ClockId) -> u64 {
        match clock_id {
            ClockId::Monotonic => self.monotonic_ns,
            ClockId::Realtime => self.realtime_ns,
        }
    }

    /// Returns the signed offset `CLOCK_REALTIME - CLOCK_MONOTONIC` in nanoseconds.
    #[must_use]
    pub const fn clock_offset_ns(&self) -> i128 {
        (self.realtime_ns as i128).saturating_sub(self.monotonic_ns as i128)
    }

    /// Validates `observed_ns` against `clock_id`'s current timestamp and `max_drift_ns`.
    ///
    /// Rejects backward movement on `CLOCK_MONOTONIC` with `Err(Errno::Einval)` and
    /// any delta exceeding `max_drift_ns` with `Err(Errno::Erange)`.
    pub fn check_clock_drift(
        &self,
        clock_id: ClockId,
        observed_ns: u64,
        max_drift_ns: u64,
    ) -> Result<i128, Errno> {
        let current = self.clock_now(clock_id);
        if clock_id == ClockId::Monotonic && observed_ns < current {
            return Err(Errno::Einval);
        }
        let delta = i128::from(observed_ns).saturating_sub(i128::from(current));
        if delta.unsigned_abs() > u128::from(max_drift_ns) {
            return Err(Errno::Erange);
        }
        Ok(delta)
    }

    /// Sets `clock_id` to `new_ns` with monotonicity bounds checks.
    ///
    /// Rejects backward steps on `CLOCK_MONOTONIC` with `Err(Errno::Einval)`.
    /// Allows `CLOCK_REALTIME` to step forward (expiring due timers) or backward
    /// (preserving armed timers with increased remaining time).
    /// Returns `(signed_delta_ns, total_expirations_fired)`.
    pub fn set_clock_checked(
        &mut self,
        clock_id: ClockId,
        new_ns: u64,
    ) -> Result<(i128, u64), Errno> {
        let current = self.clock_now(clock_id);
        if clock_id == ClockId::Monotonic && new_ns < current {
            return Err(Errno::Einval);
        }
        let delta = i128::from(new_ns).saturating_sub(i128::from(current));
        match clock_id {
            ClockId::Monotonic => self.monotonic_ns = new_ns,
            ClockId::Realtime => self.realtime_ns = new_ns,
        }
        let mut total_fired: u64 = 0;
        if new_ns > current {
            for (_, entry) in self.arena.iter_mut() {
                if entry.clock_id == clock_id {
                    let before = entry.expirations;
                    entry.process_clock(new_ns);
                    total_fired =
                        total_fired.saturating_add(entry.expirations.saturating_sub(before));
                }
            }
        }
        Ok((delta, total_fired))
    }

    /// Returns `true` if `id` is live and readable (`expirations > 0`).
    pub fn is_readable(&self, id: TimerfdId) -> Result<bool, Errno> {
        let entry = self.arena.get(id).ok_or(Errno::Ebadf)?;
        Ok(entry.is_readable())
    }

    /// Returns Linux `epoll`-compatible readiness bits for `id` (`EPOLLIN` or `0`).
    pub fn poll_readiness(&self, id: TimerfdId) -> Result<u32, Errno> {
        let entry = self.arena.get(id).ok_or(Errno::Ebadf)?;
        Ok(entry.readiness_bits())
    }

    /// Collects all currently readable (`EPOLLIN`) descriptors in deterministic
    /// `(index, generation)` order into `out`, returning the number written.
    pub fn poll_ready_fds(&self, out: &mut [Option<(TimerfdId, u32)>]) -> usize {
        let mut count: usize = 0;
        for (id, entry) in self.arena.iter() {
            if count >= out.len() {
                break;
            }
            let bits = entry.readiness_bits();
            if bits != 0 {
                if let Some(slot) = out.get_mut(count) {
                    *slot = Some((id, bits));
                }
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Allocates a new disarmed `timerfd` (`timerfd_create(2)`).
    pub fn timerfd_create(&mut self, clock_id: u32, flags: u32) -> Result<TimerfdId, Errno> {
        let clock = ClockId::from_raw(clock_id)?;
        let decoded_flags = TimerfdFlags::from_raw(flags)?;
        let entry = TimerfdEntry {
            clock_id: clock,
            flags: decoded_flags,
            armed: false,
            next_expiry_ns: 0,
            interval_ns: 0,
            expirations: 0,
        };
        self.arena.insert(entry)
    }

    /// Arms, rearms, or disarms an existing `timerfd` (`timerfd_settime(2)`), returning the
    /// previous timer setting.
    pub fn timerfd_settime(
        &mut self,
        id: TimerfdId,
        flags: u32,
        new_value: Itimerspec,
    ) -> Result<Itimerspec, Errno> {
        if (flags & !TFD_VALID_SETTIME_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        let interval_ns = timespec_to_nanos(new_value.it_interval)?;
        let value_ns = timespec_to_nanos(new_value.it_value)?;

        let monotonic_now = self.monotonic_ns;
        let realtime_now = self.realtime_ns;
        let entry = self.arena.get_mut(id).ok_or(Errno::Ebadf)?;
        let now_ns = match entry.clock_id {
            ClockId::Monotonic => monotonic_now,
            ClockId::Realtime => realtime_now,
        };

        let old_value = entry.current_itimerspec(now_ns);

        // Linux resets pending expirations when timerfd_settime is called.
        entry.expirations = 0;

        if value_ns == 0 {
            entry.armed = false;
            entry.next_expiry_ns = 0;
            entry.interval_ns = 0;
            return Ok(old_value);
        }

        let is_abstime = (flags & TFD_TIMER_ABSTIME) != 0;
        let target_ns = if is_abstime {
            value_ns
        } else {
            now_ns.checked_add(value_ns).ok_or(Errno::Eoverflow)?
        };

        entry.armed = true;
        entry.interval_ns = interval_ns;
        entry.next_expiry_ns = target_ns;

        if is_abstime && target_ns <= now_ns {
            entry.process_clock(now_ns);
        }

        Ok(old_value)
    }

    /// Returns the remaining time until next expiration and interval (`timerfd_gettime(2)`).
    pub fn timerfd_gettime(&self, id: TimerfdId) -> Result<Itimerspec, Errno> {
        let entry = self.arena.get(id).ok_or(Errno::Ebadf)?;
        let now_ns = self.clock_now(entry.clock_id);
        Ok(entry.current_itimerspec(now_ns))
    }

    /// Reads and resets the pending expiration counter for `id`.
    ///
    /// Returns `Err(Errno::Eagain)` when the counter is `0` and `TFD_NONBLOCK` is set
    /// (or when a Sans-IO caller would otherwise block on a `0` counter).
    pub fn read(&mut self, id: TimerfdId) -> Result<u64, Errno> {
        let entry = self.arena.get_mut(id).ok_or(Errno::Ebadf)?;
        if entry.expirations == 0 {
            return Err(Errno::Eagain);
        }
        let count = entry.expirations;
        entry.expirations = 0;
        Ok(count)
    }

    /// Returns a read-only reference to a live `timerfd` entry.
    #[must_use]
    pub fn get(&self, id: TimerfdId) -> Option<&TimerfdEntry> {
        self.arena.get(id)
    }

    /// Closes a `timerfd` handle, invalidating future uses via generational bump.
    pub fn close(&mut self, id: TimerfdId) -> Result<(), Errno> {
        self.arena.remove(id).map(|_| ()).ok_or(Errno::Ebadf)
    }

    /// Advances the specified clock domain by `delta_ns` (saturating at `u64::MAX`)
    /// and updates all armed timers attached to that clock, returning total expirations fired.
    pub fn advance_clock(&mut self, clock_id: ClockId, delta_ns: u64) -> u64 {
        let now_ns = match clock_id {
            ClockId::Monotonic => {
                self.monotonic_ns = self.monotonic_ns.saturating_add(delta_ns);
                self.monotonic_ns
            }
            ClockId::Realtime => {
                self.realtime_ns = self.realtime_ns.saturating_add(delta_ns);
                self.realtime_ns
            }
        };

        let mut total_fired: u64 = 0;
        for (_, entry) in self.arena.iter_mut() {
            if entry.clock_id == clock_id {
                let before = entry.expirations;
                entry.process_clock(now_ns);
                total_fired = total_fired.saturating_add(entry.expirations.saturating_sub(before));
            }
        }
        total_fired
    }

    /// Advances both `CLOCK_MONOTONIC` and `CLOCK_REALTIME` together by `delta_ns`
    /// and processes expirations across all live timers.
    pub fn tick(&mut self, delta_ns: u64) -> u64 {
        let mono_fired = self.advance_clock(ClockId::Monotonic, delta_ns);
        let real_fired = self.advance_clock(ClockId::Realtime, delta_ns);
        mono_fired.saturating_add(real_fired)
    }

    /// Computes a deterministic FNV-1a 64-bit hash of the entire clock and timer table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(self.monotonic_ns);
        h.write_u64(self.realtime_ns);
        h.write_u64(self.arena.len() as u64);
        for (id, entry) in self.arena.iter() {
            h.write_u32(id.index());
            h.write_u32(id.generation());
            h.write_u32(entry.clock_id.as_raw());
            h.write_u32(entry.flags.bits());
            h.write_bytes(&[u8::from(entry.armed)]);
            h.write_u64(entry.next_expiry_ns);
            h.write_u64(entry.interval_ns);
            h.write_u64(entry.expirations);
        }
        h.finish()
    }
}
