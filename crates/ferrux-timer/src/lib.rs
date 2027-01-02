#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, LogicalTick, Pid};

/// Maximum number of concurrently armed timers in a [`TimerWheel`].
pub const MAX_TIMERS: usize = 64;

/// Number of distinct [`ClockId`] domains tracked by a [`TimerWheel`].
pub const NUM_CLOCKS: usize = 6;

/// Signal numbers for POSIX interval timers (`ITIMER_REAL`, `ITIMER_VIRTUAL`, `ITIMER_PROF`).
pub const SIGALRM_NUM: u32 = 14;
pub const SIGVTALRM_NUM: u32 = 26;
pub const SIGPROF_NUM: u32 = 27;

/// Type-safe generational handle referencing an armed [`TimerEntry`].
pub type TimerId = GenId<TimerEntry>;

/// POSIX / Linux clock identifiers matching `include/uapi/linux/time.h`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum ClockId {
    /// Wall-clock time (`CLOCK_REALTIME = 0`).
    Realtime = 0,
    /// Monotonic clock excluding suspend (`CLOCK_MONOTONIC = 1`).
    Monotonic = 1,
    /// Per-process CPU-time clock (`CLOCK_PROCESS_CPUTIME_ID = 2`).
    ProcessCputimeId = 2,
    /// Per-thread CPU-time clock (`CLOCK_THREAD_CPUTIME_ID = 3`).
    ThreadCputimeId = 3,
    /// Raw hardware-based monotonic clock (`CLOCK_MONOTONIC_RAW = 4`).
    MonotonicRaw = 4,
    /// Monotonic clock including suspend (`CLOCK_BOOTTIME = 7`).
    Boottime = 7,
}

impl ClockId {
    /// All supported clocks in canonical order.
    pub const ALL: [Self; NUM_CLOCKS] = [
        Self::Realtime,
        Self::Monotonic,
        Self::ProcessCputimeId,
        Self::ThreadCputimeId,
        Self::MonotonicRaw,
        Self::Boottime,
    ];

    /// Converts a raw Linux `clockid_t` value into a typed [`ClockId`].
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Realtime),
            1 => Ok(Self::Monotonic),
            2 => Ok(Self::ProcessCputimeId),
            3 => Ok(Self::ThreadCputimeId),
            4 => Ok(Self::MonotonicRaw),
            7 => Ok(Self::Boottime),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw Linux `clockid_t` numeric value.
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        self as u32
    }

    /// Canonical dense array index (`0..NUM_CLOCKS`) for per-clock state tracking.
    #[must_use]
    const fn slot_index(self) -> usize {
        match self {
            Self::Realtime => 0,
            Self::Monotonic => 1,
            Self::ProcessCputimeId => 2,
            Self::ThreadCputimeId => 3,
            Self::MonotonicRaw => 4,
            Self::Boottime => 5,
        }
    }

    /// Returns whether this clock is strictly monotonic (must never move backwards).
    #[must_use]
    pub const fn is_monotonic(self) -> bool {
        !matches!(self, Self::Realtime)
    }
}

/// POSIX interval timer domains (`setitimer` / `getitimer`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum ItimerWhich {
    /// Real time (`ITIMER_REAL = 0`), delivers `SIGALRM` (14).
    Real = 0,
    /// User-space CPU time (`ITIMER_VIRTUAL = 1`), delivers `SIGVTALRM` (26).
    Virtual = 1,
    /// Total CPU time (`ITIMER_PROF = 2`), delivers `SIGPROF` (27).
    Prof = 2,
}

impl ItimerWhich {
    /// Converts a raw Linux `which` value into a typed [`ItimerWhich`].
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Real),
            1 => Ok(Self::Virtual),
            2 => Ok(Self::Prof),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the backing [`ClockId`] for this interval timer domain.
    #[must_use]
    pub const fn clock(self) -> ClockId {
        match self {
            Self::Real => ClockId::Realtime,
            Self::Virtual => ClockId::ProcessCputimeId,
            Self::Prof => ClockId::ProcessCputimeId,
        }
    }

    /// Returns the Linux signal number delivered when this interval timer expires.
    #[must_use]
    pub const fn signal_num(self) -> u32 {
        match self {
            Self::Real => SIGALRM_NUM,
            Self::Virtual => SIGVTALRM_NUM,
            Self::Prof => SIGPROF_NUM,
        }
    }
}

/// A single armed entry in the deterministic deadline queue / timer wheel.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct TimerEntry {
    /// Clock domain against which `deadline` is evaluated.
    pub clock: ClockId,
    /// Owning process / task identifier.
    pub owner: Pid,
    /// Absolute logical deadline timestamp in nanoseconds.
    pub deadline: LogicalTick,
    /// Periodic reload interval in nanoseconds (`0` = one-shot timer).
    pub interval_ns: u64,
    /// Linux signal number to deliver on expiration (`0` = notification-only / no signal).
    pub signal_num: u32,
    /// Opaque caller-defined cookie/tag preserved across reloads and firing.
    pub tag: u64,
    /// Optional interval timer classification if armed via [`TimerWheel::set_itimer`].
    pub itimer: Option<ItimerWhich>,
    /// Monotonically increasing sequence number assigned at arm time for deterministic tie-breaking.
    pub seq: u64,
}

/// Outcome of a clock drift/bounds check relative to the wheel's current tick.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ClockDriftReport {
    /// Clock domain evaluated.
    pub clock: ClockId,
    /// Previously recorded logical tick for `clock`.
    pub previous: LogicalTick,
    /// Observed candidate timestamp for `clock`.
    pub observed: LogicalTick,
    /// Signed difference `observed - previous` in nanoseconds.
    pub delta_ns: i128,
}

/// Computes `(overruns, next_deadline)` using Linux `hrtimer_forward` phase-preserving semantics.
///
/// Uses `u128` intermediate arithmetic so large deadlines or intervals cannot wrap or stall
/// at `<= now`. Returns `None` for `next_deadline` if the next representable phase-aligned
/// expiry exceeds `u64::MAX`.
#[must_use]
pub fn compute_hrtimer_forward(
    deadline: LogicalTick,
    now: LogicalTick,
    interval_ns: u64,
) -> (u64, Option<LogicalTick>) {
    if interval_ns == 0 {
        return (1, None);
    }
    let elapsed = u128::from(now.0.saturating_sub(deadline.0));
    let interval = u128::from(interval_ns);
    let extra = elapsed.checked_div(interval).unwrap_or(0);
    let periods = extra.saturating_add(1);
    let overruns = u64::try_from(periods).unwrap_or(u64::MAX);
    let next = periods
        .checked_mul(interval)
        .and_then(|offset| u128::from(deadline.0).checked_add(offset))
        .and_then(|ns| u64::try_from(ns).ok())
        .filter(|&ns| ns > now.0)
        .map(LogicalTick);
    (overruns, next)
}

/// Snapshot emitted by [`TimerWheel::fire_due`] when a timer expires.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FiredTimer {
    /// Generational handle of the timer that fired.
    pub id: TimerId,
    /// Clock domain on which the timer expired.
    pub clock: ClockId,
    /// Owning process / task identifier.
    pub owner: Pid,
    /// Scheduled deadline at which the timer was due.
    pub deadline: LogicalTick,
    /// Linux signal number to deliver (`0` = none).
    pub signal_num: u32,
    /// Opaque caller-defined cookie/tag.
    pub tag: u64,
    /// Number of expirations covered by this firing (`1` for one-shot; `>= 1` for periodic).
    pub overruns: u64,
    /// `true` if the timer was reloaded for a subsequent periodic expiration.
    pub reloaded: bool,
    /// Next armed deadline when `reloaded` is `true`.
    pub next_deadline: Option<LogicalTick>,
}

/// Deterministic, fixed-capacity timer wheel and deadline queue.
///
/// Backed by a bounded [`Arena<TimerEntry, MAX_TIMERS>`] with zero heap allocation.
/// Firing order is strictly canonical: ascending `(deadline, seq, id)`.
#[derive(Debug)]
pub struct TimerWheel {
    entries: Arena<TimerEntry, MAX_TIMERS>,
    clock_ticks: [LogicalTick; NUM_CLOCKS],
    realtime_offset_ns: i128,
    next_seq: u64,
    total_armed: u64,
    total_cancelled: u64,
    total_fired: u64,
}

impl Default for TimerWheel {
    fn default() -> Self {
        Self::new()
    }
}

impl TimerWheel {
    /// Creates an empty [`TimerWheel`] with all clock ticks initialized to `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Arena::new(),
            clock_ticks: [LogicalTick(0); NUM_CLOCKS],
            realtime_offset_ns: 0,
            next_seq: 1,
            total_armed: 0,
            total_cancelled: 0,
            total_fired: 0,
        }
    }

    /// Returns the number of currently armed timers.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no timers are currently armed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the fixed maximum number of concurrent timers.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.entries.capacity()
    }

    /// Returns the last observed logical tick for `clock`.
    #[must_use]
    pub fn clock_tick(&self, clock: ClockId) -> LogicalTick {
        match self.clock_ticks.get(clock.slot_index()) {
            Some(&tick) => tick,
            None => LogicalTick(0),
        }
    }

    /// Looks up an armed timer by its generational handle.
    #[must_use]
    pub fn get(&self, id: TimerId) -> Option<&TimerEntry> {
        self.entries.get(id)
    }

    /// Returns the signed offset `CLOCK_REALTIME - CLOCK_MONOTONIC` in nanoseconds.
    #[must_use]
    pub const fn realtime_offset_ns(&self) -> i128 {
        self.realtime_offset_ns
    }

    /// Validates an observed timestamp against `clock`'s current tick and `max_drift_ns`.
    ///
    /// Monotonic clocks reject backward movement with `Err(Errno::Einval)`.
    /// Any clock whose absolute delta exceeds `max_drift_ns` is rejected with `Err(Errno::Erange)`.
    pub fn check_clock_drift(
        &self,
        clock: ClockId,
        observed: LogicalTick,
        max_drift_ns: u64,
    ) -> Result<ClockDriftReport, Errno> {
        let previous = self.clock_tick(clock);
        if clock.is_monotonic() && observed < previous {
            return Err(Errno::Einval);
        }
        let delta_ns = i128::from(observed.0).saturating_sub(i128::from(previous.0));
        let abs_delta = delta_ns.unsigned_abs();
        if abs_delta > u128::from(max_drift_ns) {
            return Err(Errno::Erange);
        }
        Ok(ClockDriftReport {
            clock,
            previous,
            observed,
            delta_ns,
        })
    }

    /// Updates `clock`'s timestamp without firing timers, returning the signed delta.
    ///
    /// Monotonic clocks reject backward movement with `Err(Errno::Einval)`.
    /// Updates [`Self::realtime_offset_ns`] when `CLOCK_REALTIME` or `CLOCK_MONOTONIC` changes.
    pub fn set_clock_checked(
        &mut self,
        clock: ClockId,
        new_now: LogicalTick,
    ) -> Result<i128, Errno> {
        let previous = self.clock_tick(clock);
        if clock.is_monotonic() && new_now < previous {
            return Err(Errno::Einval);
        }
        let slot_idx = clock.slot_index();
        if let Some(current) = self.clock_ticks.get_mut(slot_idx) {
            *current = new_now;
        }
        self.sync_realtime_offset();
        Ok(i128::from(new_now.0).saturating_sub(i128::from(previous.0)))
    }

    /// Advances `clock` forward by `delta_ns` using checked arithmetic.
    pub fn advance_clock(
        &mut self,
        clock: ClockId,
        delta_ns: u64,
    ) -> Result<LogicalTick, Errno> {
        let next_ns = self
            .clock_tick(clock)
            .0
            .checked_add(delta_ns)
            .ok_or(Errno::Eoverflow)?;
        let next_tick = LogicalTick(next_ns);
        let _ = self.set_clock_checked(clock, next_tick)?;
        Ok(next_tick)
    }

    /// Peeks the next-to-expire timer on `clock` in canonical `(deadline, seq, id)` order.
    #[must_use]
    pub fn peek_next(&self, clock: ClockId) -> Option<(TimerId, TimerEntry)> {
        let mut best: Option<(TimerId, TimerEntry)> = None;
        for (id, entry) in self.entries.iter() {
            if entry.clock != clock {
                continue;
            }
            let replace = match best {
                None => true,
                Some((best_id, best_entry)) => {
                    (entry.deadline, entry.seq, id)
                        < (best_entry.deadline, best_entry.seq, best_id)
                }
            };
            if replace {
                best = Some((id, *entry));
            }
        }
        best
    }

    /// Returns the earliest pending deadline for `clock`, if any timer is armed on it.
    #[must_use]
    pub fn next_deadline(&self, clock: ClockId) -> Option<LogicalTick> {
        self.peek_next(clock).map(|(_, entry)| entry.deadline)
    }

    fn sync_realtime_offset(&mut self) {
        let real = i128::from(self.clock_tick(ClockId::Realtime).0);
        let mono = i128::from(self.clock_tick(ClockId::Monotonic).0);
        self.realtime_offset_ns = real.saturating_sub(mono);
    }

    /// Arms a new timer on `clock` with an absolute `deadline`.
    ///
    /// Pass `interval_ns == 0` for a one-shot timer or a positive duration for periodic reload.
    pub fn arm(
        &mut self,
        clock: ClockId,
        owner: Pid,
        deadline: LogicalTick,
        interval_ns: u64,
        signal_num: u32,
        tag: u64,
    ) -> Result<TimerId, Errno> {
        self.arm_internal(clock, owner, deadline, interval_ns, signal_num, tag, None)
    }

    /// Arms a new timer relative to `now` using checked arithmetic.
    pub fn arm_after(
        &mut self,
        clock: ClockId,
        owner: Pid,
        now: LogicalTick,
        delay_ns: u64,
        interval_ns: u64,
        signal_num: u32,
    ) -> Result<TimerId, Errno> {
        let deadline_ns = now.0.checked_add(delay_ns).ok_or(Errno::Eoverflow)?;
        self.arm(
            clock,
            owner,
            LogicalTick(deadline_ns),
            interval_ns,
            signal_num,
            0,
        )
    }

    /// Configures a POSIX interval timer (`ITIMER_REAL`, `ITIMER_VIRTUAL`, `ITIMER_PROF`).
    ///
    /// Any existing interval timer for `(owner, which)` is cancelled and returned.
    /// If `value_ns == 0`, the interval timer is simply disarmed and `None` is returned as the new ID.
    pub fn set_itimer(
        &mut self,
        owner: Pid,
        which: ItimerWhich,
        now: LogicalTick,
        value_ns: u64,
        interval_ns: u64,
    ) -> Result<(Option<TimerId>, Option<TimerEntry>), Errno> {
        let mut prev_id: Option<TimerId> = None;
        for (id, entry) in self.entries.iter() {
            if entry.owner == owner && entry.itimer == Some(which) {
                prev_id = Some(id);
                break;
            }
        }

        let new_deadline = if value_ns > 0 {
            Some(LogicalTick(
                now.0.checked_add(value_ns).ok_or(Errno::Eoverflow)?,
            ))
        } else {
            None
        };

        // Ensure capacity exists before cancelling when inserting without freeing a slot.
        if new_deadline.is_some()
            && prev_id.is_none()
            && self.entries.len() >= self.entries.capacity()
        {
            return Err(Errno::Enomem);
        }

        let previous = match prev_id {
            Some(id) => self.cancel(id).ok(),
            None => None,
        };

        let new_id = match new_deadline {
            Some(deadline) => {
                let id = self.arm_internal(
                    which.clock(),
                    owner,
                    deadline,
                    interval_ns,
                    which.signal_num(),
                    0,
                    Some(which),
                )?;
                Some(id)
            }
            None => None,
        };

        Ok((new_id, previous))
    }

    /// Cancels an armed timer by handle.
    ///
    /// Returns `Err(Errno::Enoent)` if the handle is invalid, stale, or already fired/cancelled.
    pub fn cancel(&mut self, id: TimerId) -> Result<TimerEntry, Errno> {
        match self.entries.remove(id) {
            Some(entry) => {
                self.total_cancelled = self.total_cancelled.saturating_add(1);
                Ok(entry)
            }
            None => Err(Errno::Enoent),
        }
    }

    /// Cancels all armed timers belonging to `owner`, returning the count removed.
    pub fn cancel_for_pid(&mut self, owner: Pid) -> usize {
        let mut to_remove: [Option<TimerId>; MAX_TIMERS] = [None; MAX_TIMERS];
        let mut count: usize = 0;

        for (id, entry) in self.entries.iter() {
            if entry.owner == owner
                && let Some(slot) = to_remove.get_mut(count)
            {
                *slot = Some(id);
                count = count.saturating_add(1);
            }
        }

        let mut removed: usize = 0;
        for id in to_remove.into_iter().take(count).flatten() {
            if self.cancel(id).is_ok() {
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    /// Advances `clock` to `now` and fires due timers (`deadline <= now`) into `out`.
    ///
    /// Monotonic clocks reject backward movement with `Err(Errno::Einval)`.
    /// Fires timers in strictly deterministic ascending `(deadline, seq, id)` order,
    /// stopping once `out` is full or no due timers remain.
    ///
    /// Periodic timers (`interval_ns > 0`) are reloaded using checked arithmetic;
    /// if the next deadline would overflow `u64::MAX`, the timer is retired as one-shot.
    pub fn fire_due(
        &mut self,
        clock: ClockId,
        now: LogicalTick,
        out: &mut [Option<FiredTimer>],
    ) -> Result<usize, Errno> {
        let slot_idx = clock.slot_index();
        if let Some(current) = self.clock_ticks.get(slot_idx)
            && clock.is_monotonic()
            && now < *current
        {
            return Err(Errno::Einval);
        }
        if let Some(current) = self.clock_ticks.get_mut(slot_idx) {
            *current = now;
        }
        self.sync_realtime_offset();

        let mut fired_count: usize = 0;

        while fired_count < out.len() {
            // Select the earliest due timer on `clock` by canonical key (deadline, seq, id).
            let mut best: Option<(TimerId, TimerEntry)> = None;
            for (id, entry) in self.entries.iter() {
                if entry.clock != clock || entry.deadline > now {
                    continue;
                }
                let replace = match best {
                    None => true,
                    Some((best_id, best_entry)) => {
                        (entry.deadline, entry.seq, id)
                            < (best_entry.deadline, best_entry.seq, best_id)
                    }
                };
                if replace {
                    best = Some((id, *entry));
                }
            }

            let Some((id, entry)) = best else {
                break;
            };

            let (overruns, reloaded, next_deadline) = if entry.interval_ns > 0 {
                // Advance phase-aligned strictly past `now` without overflow.
                let (overruns, next_opt) =
                    compute_hrtimer_forward(entry.deadline, now, entry.interval_ns);

                if let Some(next_tick) = next_opt {
                    if let Some(slot) = self.entries.get_mut(id) {
                        slot.deadline = next_tick;
                    }
                    (overruns, true, Some(next_tick))
                } else {
                    let _ = self.entries.remove(id);
                    (overruns, false, None)
                }
            } else {
                let _ = self.entries.remove(id);
                (1, false, None)
            };

            if let Some(dst) = out.get_mut(fired_count) {
                *dst = Some(FiredTimer {
                    id,
                    clock: entry.clock,
                    owner: entry.owner,
                    deadline: entry.deadline,
                    signal_num: entry.signal_num,
                    tag: entry.tag,
                    overruns,
                    reloaded,
                    next_deadline,
                });
            }

            self.total_fired = self.total_fired.saturating_add(1);
            fired_count = fired_count.saturating_add(1);
        }

        Ok(fired_count)
    }

    /// Verifies structural and accounting invariants of the timer wheel.
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        let mut counted: usize = 0;
        let mut max_seq: u64 = 0;

        for (id, entry) in self.entries.iter() {
            counted = counted.saturating_add(1);
            if entry.seq == 0 {
                return Err("timer entry has zero sequence number");
            }
            if entry.seq >= self.next_seq {
                return Err("timer entry sequence number is not below next_seq");
            }
            if entry.seq > max_seq {
                max_seq = entry.seq;
            }
            if let Some(which) = entry.itimer {
                if entry.clock != which.clock() {
                    return Err("itimer entry clock does not match itimer domain");
                }
                if entry.signal_num != which.signal_num() {
                    return Err("itimer entry signal does not match itimer domain");
                }
                for (other_id, other) in self.entries.iter() {
                    if other_id != id && other.owner == entry.owner && other.itimer == Some(which) {
                        return Err("duplicate active itimer for (owner, which)");
                    }
                }
            }
        }

        if counted != self.entries.len() {
            return Err("arena len does not match counted active timers");
        }
        if self.next_seq == 0 {
            return Err("next_seq must remain non-zero");
        }
        if max_seq >= self.next_seq {
            return Err("max observed sequence exceeds next_seq");
        }
        let expected_offset = i128::from(self.clock_tick(ClockId::Realtime).0)
            .saturating_sub(i128::from(self.clock_tick(ClockId::Monotonic).0));
        if self.realtime_offset_ns != expected_offset {
            return Err("realtime_offset_ns does not match Realtime - Monotonic");
        }

        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a hash of the entire timer wheel state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();

        for &tick in &self.clock_ticks {
            hasher.write_u64(tick.0);
        }
        hasher.write_bytes(&self.realtime_offset_ns.to_le_bytes());
        hasher.write_u64(self.next_seq);
        hasher.write_u64(self.total_armed);
        hasher.write_u64(self.total_cancelled);
        hasher.write_u64(self.total_fired);
        hasher.write_u64(u64::try_from(self.entries.len()).unwrap_or(u64::MAX));

        for (id, entry) in self.entries.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            hasher.write_u32(entry.clock.to_raw());
            hasher.write_u32(entry.owner.0);
            hasher.write_u64(entry.deadline.0);
            hasher.write_u64(entry.interval_ns);
            hasher.write_u32(entry.signal_num);
            hasher.write_u64(entry.tag);
            match entry.itimer {
                Some(which) => {
                    hasher.write_u32(1);
                    hasher.write_u32(which as u32);
                }
                None => {
                    hasher.write_u32(0);
                }
            }
            hasher.write_u64(entry.seq);
        }

        hasher.finish()
    }

    #[allow(clippy::too_many_arguments)]
    fn arm_internal(
        &mut self,
        clock: ClockId,
        owner: Pid,
        deadline: LogicalTick,
        interval_ns: u64,
        signal_num: u32,
        tag: u64,
        itimer: Option<ItimerWhich>,
    ) -> Result<TimerId, Errno> {
        let seq = self.next_seq;
        let next = self.next_seq.checked_add(1).ok_or(Errno::Eoverflow)?;

        let entry = TimerEntry {
            clock,
            owner,
            deadline,
            interval_ns,
            signal_num,
            tag,
            itimer,
            seq,
        };

        let id = self.entries.insert(entry)?;
        self.next_seq = next;
        self.total_armed = self.total_armed.saturating_add(1);
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_id_roundtrip_and_invalid() {
        for clock in ClockId::ALL {
            assert_eq!(ClockId::from_raw(clock.to_raw()), Ok(clock));
        }
        assert_eq!(ClockId::from_raw(99), Err(Errno::Einval));
        assert!(!ClockId::Realtime.is_monotonic());
        assert!(ClockId::Monotonic.is_monotonic());
        assert!(ClockId::Boottime.is_monotonic());
    }

    #[test]
    fn arm_cancel_and_stale_handle_rejection() {
        let mut wheel = TimerWheel::new();
        let id1 = match wheel.arm(ClockId::Monotonic, Pid(1), LogicalTick(100), 0, 14, 7) {
            Ok(id) => id,
            Err(e) => {
                assert_eq!(e, Errno::Enomem);
                return;
            }
        };
        assert_eq!(wheel.len(), 1);
        assert_eq!(wheel.get(id1).map(|e| e.tag), Some(7));
        assert_eq!(wheel.verify_invariants(), Ok(()));

        let cancelled = wheel.cancel(id1);
        assert!(cancelled.is_ok());
        assert!(wheel.is_empty());
        assert_eq!(wheel.cancel(id1), Err(Errno::Enoent));

        // Reuse the same arena slot; stale handle must remain invalid.
        let id2 = wheel.arm(ClockId::Monotonic, Pid(2), LogicalTick(200), 0, 14, 9);
        assert!(id2.is_ok());
        if let Ok(h2) = id2 {
            assert_eq!(id1.index(), h2.index());
            assert_ne!(id1.generation(), h2.generation());
            assert_eq!(wheel.get(id1), None);
            assert_eq!(wheel.get(h2).map(|e| e.tag), Some(9));
        }
        assert_eq!(wheel.verify_invariants(), Ok(()));
    }

    #[test]
    fn fire_due_orders_by_deadline_then_seq() {
        let mut wheel = TimerWheel::new();
        let _ = wheel.arm(ClockId::Monotonic, Pid(1), LogicalTick(50), 0, 14, 1);
        let _ = wheel.arm(ClockId::Monotonic, Pid(2), LogicalTick(20), 0, 14, 2);
        let _ = wheel.arm(ClockId::Monotonic, Pid(3), LogicalTick(20), 0, 14, 3);
        let _ = wheel.arm(ClockId::Realtime, Pid(4), LogicalTick(10), 0, 14, 4);
        let _ = wheel.arm(ClockId::Monotonic, Pid(5), LogicalTick(100), 0, 14, 5);

        assert_eq!(
            wheel.next_deadline(ClockId::Monotonic),
            Some(LogicalTick(20))
        );
        assert_eq!(
            wheel.next_deadline(ClockId::Realtime),
            Some(LogicalTick(10))
        );

        let mut out: [Option<FiredTimer>; 8] = [None; 8];
        let count = wheel.fire_due(ClockId::Monotonic, LogicalTick(50), &mut out);
        assert_eq!(count, Ok(3));

        assert_eq!(out.first().and_then(|f| f.as_ref()).map(|f| f.tag), Some(2));
        assert_eq!(out.get(1).and_then(|f| f.as_ref()).map(|f| f.tag), Some(3));
        assert_eq!(out.get(2).and_then(|f| f.as_ref()).map(|f| f.tag), Some(1));

        // Realtime timer and future Monotonic timer must remain armed.
        assert_eq!(wheel.len(), 2);
        assert_eq!(
            wheel.next_deadline(ClockId::Monotonic),
            Some(LogicalTick(100))
        );
        assert_eq!(
            wheel.next_deadline(ClockId::Realtime),
            Some(LogicalTick(10))
        );
        assert_eq!(wheel.verify_invariants(), Ok(()));
    }

    #[test]
    fn periodic_timer_reloads_and_respects_overflow() {
        let mut wheel = TimerWheel::new();
        let id = wheel.arm(ClockId::Monotonic, Pid(10), LogicalTick(100), 50, 14, 42);
        assert!(id.is_ok());

        let mut out: [Option<FiredTimer>; 4] = [None; 4];
        assert_eq!(
            wheel.fire_due(ClockId::Monotonic, LogicalTick(100), &mut out),
            Ok(1)
        );
        assert_eq!(
            out.first().and_then(|f| f.as_ref()).map(|f| f.reloaded),
            Some(true)
        );
        assert_eq!(
            out.first()
                .and_then(|f| f.as_ref())
                .and_then(|f| f.next_deadline),
            Some(LogicalTick(150))
        );

        // Large jump past multiple intervals advances strictly past `now`.
        assert_eq!(
            wheel.fire_due(ClockId::Monotonic, LogicalTick(400), &mut out),
            Ok(1)
        );
        assert_eq!(
            out.first()
                .and_then(|f| f.as_ref())
                .and_then(|f| f.next_deadline),
            Some(LogicalTick(450))
        );

        // Overflowing reload retires the timer cleanly.
        let ov_id = wheel.arm(
            ClockId::Monotonic,
            Pid(11),
            LogicalTick(u64::MAX - 5),
            100,
            14,
            99,
        );
        assert!(ov_id.is_ok());
        assert_eq!(
            wheel.fire_due(ClockId::Monotonic, LogicalTick(u64::MAX), &mut out),
            Ok(2)
        );
        if let Ok(h) = ov_id {
            assert_eq!(wheel.get(h), None);
        }
        assert_eq!(wheel.verify_invariants(), Ok(()));
    }

    #[test]
    fn monotonic_clock_rejects_backward_tick() {
        let mut wheel = TimerWheel::new();
        let mut out: [Option<FiredTimer>; 2] = [None; 2];
        assert_eq!(
            wheel.fire_due(ClockId::Monotonic, LogicalTick(500), &mut out),
            Ok(0)
        );
        assert_eq!(
            wheel.fire_due(ClockId::Monotonic, LogicalTick(499), &mut out),
            Err(Errno::Einval)
        );
        // Realtime clock is allowed to jump backwards.
        assert_eq!(
            wheel.fire_due(ClockId::Realtime, LogicalTick(500), &mut out),
            Ok(0)
        );
        assert_eq!(
            wheel.fire_due(ClockId::Realtime, LogicalTick(100), &mut out),
            Ok(0)
        );
    }

    #[test]
    fn set_itimer_replaces_and_disarms() {
        let mut wheel = TimerWheel::new();
        let res1 = wheel.set_itimer(Pid(7), ItimerWhich::Real, LogicalTick(10), 100, 50);
        assert!(matches!(res1, Ok((Some(_), None))));
        assert_eq!(wheel.len(), 1);

        let res2 = wheel.set_itimer(Pid(7), ItimerWhich::Real, LogicalTick(20), 200, 0);
        assert!(matches!(res2, Ok((Some(_), Some(_)))));
        assert_eq!(wheel.len(), 1);
        assert_eq!(
            wheel.next_deadline(ClockId::Realtime),
            Some(LogicalTick(220))
        );

        let res3 = wheel.set_itimer(Pid(7), ItimerWhich::Real, LogicalTick(30), 0, 0);
        assert!(matches!(res3, Ok((None, Some(_)))));
        assert!(wheel.is_empty());
        assert_eq!(wheel.verify_invariants(), Ok(()));
    }

    #[test]
    fn capacity_exhaustion_and_cancel_for_pid() {
        let mut wheel = TimerWheel::new();
        for i in 0..MAX_TIMERS {
            let pid = if i % 2 == 0 { Pid(1) } else { Pid(2) };
            let r = wheel.arm(ClockId::Monotonic, pid, LogicalTick(100), 0, 14, i as u64);
            assert!(r.is_ok());
        }
        assert_eq!(
            wheel.arm(ClockId::Monotonic, Pid(3), LogicalTick(100), 0, 14, 999),
            Err(Errno::Enomem)
        );
        assert_eq!(wheel.cancel_for_pid(Pid(1)), MAX_TIMERS / 2);
        assert_eq!(wheel.len(), MAX_TIMERS / 2);
        assert_eq!(wheel.verify_invariants(), Ok(()));
    }

    #[test]
    fn hash_state_is_deterministic() {
        let run = |extra: bool| {
            let mut wheel = TimerWheel::new();
            let _ = wheel.arm(ClockId::Monotonic, Pid(1), LogicalTick(100), 25, 14, 1);
            let _ = wheel.arm(ClockId::Realtime, Pid(2), LogicalTick(200), 0, 14, 2);
            if extra {
                let _ = wheel.arm(ClockId::Boottime, Pid(3), LogicalTick(300), 0, 10, 3);
            }
            let mut out: [Option<FiredTimer>; 4] = [None; 4];
            let _ = wheel.fire_due(ClockId::Monotonic, LogicalTick(100), &mut out);
            assert_eq!(wheel.verify_invariants(), Ok(()));
            wheel.hash_state()
        };

        assert_eq!(run(false), run(false));
        assert_ne!(run(false), run(true));
    }
}
