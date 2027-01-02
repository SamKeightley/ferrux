//! Deterministic, fixed-capacity `perf_event` counter model for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - Hardware and software [`EventKind`] counters with leader/member grouping.
//! - Operations: `open`, `enable`, `disable`, `reset` (single or group), `record` (delta
//!   accumulation and optional sample emission into a bounded ring with `lost_samples`),
//!   `read`, and `read_group`.
//! - Time enabled/running accounting driven by monotonic [`LogicalTick`] values.
//! - Deterministic [`PerfTable::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, LogicalTick, Pid};

pub mod ioctl;
pub use ioctl::PerfIoctl;

/// Default maximum number of concurrently open `perf_event` counters.
pub const DEFAULT_MAX_EVENTS: usize = 64;
/// Default bounded sample ring capacity.
pub const DEFAULT_RING_CAP: usize = 32;

/// Generational handle identifying an open counter inside [`PerfTable`].
pub type PerfId = GenId<PerfEvent>;

/// Supported `perf_event` counter kinds.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventKind {
    Cycles,
    Instructions,
    CacheMisses,
    BranchMisses,
    PageFaults,
    ContextSwitches,
    TaskClock,
}

impl EventKind {
    const fn tag(self) -> u32 {
        match self {
            Self::Cycles => 1,
            Self::Instructions => 2,
            Self::CacheMisses => 3,
            Self::BranchMisses => 4,
            Self::PageFaults => 5,
            Self::ContextSwitches => 6,
            Self::TaskClock => 7,
        }
    }
}

/// Scope for `enable`, `disable`, and `reset` operations.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum PerfScope {
    /// Apply only to the target event.
    Single,
    /// Apply to the target event's group leader and all members of that group.
    Group,
}

/// Configuration for opening a new `perf_event` counter.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PerfConfig {
    pub kind: EventKind,
    pub pid: Option<Pid>,
    pub cpu: Option<u32>,
    pub sample_period: Option<u64>,
    pub disabled: bool,
}

impl PerfConfig {
    /// Creates a counting (non-sampling) configuration enabled at open time.
    #[must_use]
    pub const fn new(kind: EventKind) -> Self {
        Self {
            kind,
            pid: None,
            cpu: None,
            sample_period: None,
            disabled: false,
        }
    }

    /// Sets the target process identifier.
    #[must_use]
    pub const fn with_pid(mut self, pid: Pid) -> Self {
        self.pid = Some(pid);
        self
    }

    /// Sets the target CPU index.
    #[must_use]
    pub const fn with_cpu(mut self, cpu: u32) -> Self {
        self.cpu = Some(cpu);
        self
    }

    /// Sets a periodic sample threshold (`Some(0)` is rejected at `open`).
    #[must_use]
    pub const fn with_sample_period(mut self, period: u64) -> Self {
        self.sample_period = Some(period);
        self
    }

    /// Sets whether the counter starts disabled.
    #[must_use]
    pub const fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
}

/// Active `perf_event` counter state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PerfEvent {
    pub kind: EventKind,
    pub pid: Option<Pid>,
    pub cpu: Option<u32>,
    pub sample_period: Option<u64>,
    pub enabled: bool,
    pub running: bool,
    pub value: u64,
    pub time_enabled: u64,
    pub time_running: u64,
    pub last_tick: LogicalTick,
    pub period_accum: u64,
    pub group_leader: Option<PerfId>,
}

/// Snapshot returned by [`PerfTable::read`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PerfRead {
    pub id: PerfId,
    pub kind: EventKind,
    pub value: u64,
    pub time_enabled: u64,
    pub time_running: u64,
}

/// Group snapshot returned by [`PerfTable::read_group`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfGroupRead<const MAX_EVENTS: usize = DEFAULT_MAX_EVENTS> {
    pub leader: PerfId,
    pub time_enabled: u64,
    pub time_running: u64,
    entries: [Option<PerfRead>; MAX_EVENTS],
    len: usize,
}

impl<const MAX_EVENTS: usize> PerfGroupRead<MAX_EVENTS> {
    /// Number of events included in this group read (leader plus all members).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the group read contains no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Iterates over group entries in canonical order (leader first, then members by slot).
    pub fn iter(&self) -> impl Iterator<Item = &PerfRead> {
        self.entries.iter().flatten()
    }
}

/// Sample emitted into the bounded ring buffer when a sampling period elapses.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PerfSample {
    pub id: PerfId,
    pub kind: EventKind,
    pub tick: LogicalTick,
    pub value: u64,
    pub period: u64,
    pub ip: u64,
}

/// Fixed-capacity, deterministic `perf_event` subsystem table.
#[derive(Debug)]
pub struct PerfTable<
    const MAX_EVENTS: usize = DEFAULT_MAX_EVENTS,
    const RING_CAP: usize = DEFAULT_RING_CAP,
> {
    events: Arena<PerfEvent, MAX_EVENTS>,
    ring: [Option<PerfSample>; RING_CAP],
    ring_head: usize,
    ring_len: usize,
    lost_samples: u64,
}

impl<const MAX_EVENTS: usize, const RING_CAP: usize> Default for PerfTable<MAX_EVENTS, RING_CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_EVENTS: usize, const RING_CAP: usize> PerfTable<MAX_EVENTS, RING_CAP> {
    /// Creates an empty `perf_event` table and sample ring.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            events: Arena::new(),
            ring: [None; RING_CAP],
            ring_head: 0,
            ring_len: 0,
            lost_samples: 0,
        }
    }

    /// Number of currently open counters.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.events.len()
    }

    /// Returns `true` if no counters are open.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Number of unread samples currently in the bounded ring buffer.
    #[must_use]
    pub const fn sample_count(&self) -> usize {
        self.ring_len
    }

    /// Total number of samples dropped due to ring overflow.
    #[must_use]
    pub const fn lost_samples(&self) -> u64 {
        self.lost_samples
    }

    /// Opens a new counter, optionally attaching it to an existing group leader.
    ///
    /// Rejects `sample_period == Some(0)`, nonexistent leaders, and nested leaders (attaching a
    /// member to another member) with [`Errno::Einval`].
    pub fn open(
        &mut self,
        config: PerfConfig,
        group_leader: Option<PerfId>,
        now: LogicalTick,
    ) -> Result<PerfId, Errno> {
        if config.sample_period == Some(0) {
            return Err(Errno::Einval);
        }

        if let Some(leader_id) = group_leader {
            let leader = self.events.get(leader_id).ok_or(Errno::Einval)?;
            if leader.group_leader.is_some() {
                return Err(Errno::Einval);
            }
        }

        let enabled = !config.disabled;
        let event = PerfEvent {
            kind: config.kind,
            pid: config.pid,
            cpu: config.cpu,
            sample_period: config.sample_period,
            enabled,
            running: enabled,
            value: 0,
            time_enabled: 0,
            time_running: 0,
            last_tick: now,
            period_accum: 0,
            group_leader,
        };
        self.events.insert(event)
    }

    /// Closes an open counter. Closing a group leader also detaches nothing automatically
    /// unless closed explicitly; callers receive `Err(Errno::Ebusy)` if members still reference it.
    pub fn close(&mut self, id: PerfId) -> Result<(), Errno> {
        let _ = self.events.get(id).ok_or(Errno::Ebadf)?;
        for (other_id, other) in self.events.iter() {
            if other_id != id && other.group_leader == Some(id) {
                return Err(Errno::Ebusy);
            }
        }
        let _ = self.events.remove(id);
        Ok(())
    }

    /// Enables a single counter or an entire group at logical timestamp `now`.
    pub fn enable(&mut self, id: PerfId, scope: PerfScope, now: LogicalTick) -> Result<(), Errno> {
        self.apply_scope(id, scope, |ev| {
            account_time(ev, now);
            ev.enabled = true;
            ev.running = true;
        })
    }

    /// Disables a single counter or an entire group at logical timestamp `now`.
    pub fn disable(&mut self, id: PerfId, scope: PerfScope, now: LogicalTick) -> Result<(), Errno> {
        self.apply_scope(id, scope, |ev| {
            account_time(ev, now);
            ev.enabled = false;
            ev.running = false;
        })
    }

    /// Resets the accumulated value (and sample period accumulator) for a counter or group.
    pub fn reset(&mut self, id: PerfId, scope: PerfScope, now: LogicalTick) -> Result<(), Errno> {
        self.apply_scope(id, scope, |ev| {
            account_time(ev, now);
            ev.value = 0;
            ev.period_accum = 0;
        })
    }

    /// Sets whether an enabled counter is actively scheduled on hardware (for multiplexing).
    pub fn set_running(
        &mut self,
        id: PerfId,
        running: bool,
        now: LogicalTick,
    ) -> Result<(), Errno> {
        let ev = self.events.get_mut(id).ok_or(Errno::Ebadf)?;
        account_time(ev, now);
        ev.running = ev.enabled && running;
        Ok(())
    }

    /// Records `delta` against counter `id` at timestamp `now`.
    ///
    /// If the counter is disabled or not currently running, time is accounted and no delta is
    /// accumulated (`Ok(false)`). When `sample_period` is configured and reached, a sample is
    /// emitted into the bounded ring buffer; if the ring is full, `lost_samples` is incremented.
    pub fn record(
        &mut self,
        id: PerfId,
        delta: u64,
        now: LogicalTick,
        ip: u64,
    ) -> Result<bool, Errno> {
        let maybe_sample = {
            let ev = self.events.get_mut(id).ok_or(Errno::Ebadf)?;
            account_time(ev, now);
            if !ev.enabled || !ev.running {
                return Ok(false);
            }

            ev.value = ev.value.saturating_add(delta);

            if let Some(period) = ev.sample_period {
                ev.period_accum = ev.period_accum.saturating_add(delta);
                if ev.period_accum >= period {
                    ev.period_accum = ev.period_accum.checked_rem(period).unwrap_or(0);
                    Some(PerfSample {
                        id,
                        kind: ev.kind,
                        tick: now,
                        value: ev.value,
                        period,
                        ip,
                    })
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(sample) = maybe_sample {
            Ok(self.push_sample(sample))
        } else {
            Ok(false)
        }
    }

    /// Reads a single counter snapshot at timestamp `now` without mutating state.
    pub fn read(&self, id: PerfId, now: LogicalTick) -> Result<PerfRead, Errno> {
        let ev = self.events.get(id).ok_or(Errno::Ebadf)?;
        Ok(snapshot_event(id, ev, now))
    }

    /// Reads the entire group containing `id` (leader first, then members in canonical order).
    pub fn read_group(
        &self,
        id: PerfId,
        now: LogicalTick,
    ) -> Result<PerfGroupRead<MAX_EVENTS>, Errno> {
        let ev = self.events.get(id).ok_or(Errno::Ebadf)?;
        let leader_id = ev.group_leader.unwrap_or(id);
        let leader = self.events.get(leader_id).ok_or(Errno::Einval)?;
        let leader_snap = snapshot_event(leader_id, leader, now);

        let mut entries: [Option<PerfRead>; MAX_EVENTS] = [None; MAX_EVENTS];
        let mut len: usize = 0;

        if let Some(slot) = entries.get_mut(len) {
            *slot = Some(leader_snap);
            len = len.saturating_add(1);
        }

        for (member_id, member) in self.events.iter() {
            if member_id != leader_id
                && member.group_leader == Some(leader_id)
                && let Some(slot) = entries.get_mut(len)
            {
                *slot = Some(snapshot_event(member_id, member, now));
                len = len.saturating_add(1);
            }
        }

        Ok(PerfGroupRead {
            leader: leader_id,
            time_enabled: leader_snap.time_enabled,
            time_running: leader_snap.time_running,
            entries,
            len,
        })
    }

    /// Pops the oldest sample from the bounded ring buffer in FIFO order.
    pub fn pop_sample(&mut self) -> Option<PerfSample> {
        if self.ring_len == 0 || RING_CAP == 0 {
            return None;
        }
        let sample = self.ring.get_mut(self.ring_head)?.take();
        self.ring_head = next_ring_index(self.ring_head, RING_CAP);
        self.ring_len = self.ring_len.saturating_sub(1);
        sample
    }

    /// Hashes all live counters, ring contents, and `lost_samples` deterministically.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.events.len() as u64);
        for (id, ev) in self.events.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            hasher.write_u32(ev.kind.tag());
            hash_opt_u32(hasher, ev.pid.map(|p| p.0));
            hash_opt_u32(hasher, ev.cpu);
            hash_opt_u64(hasher, ev.sample_period);
            hasher.write_u32(u32::from(ev.enabled));
            hasher.write_u32(u32::from(ev.running));
            hasher.write_u64(ev.value);
            hasher.write_u64(ev.time_enabled);
            hasher.write_u64(ev.time_running);
            hasher.write_u64(ev.last_tick.0);
            hasher.write_u64(ev.period_accum);
            if let Some(leader) = ev.group_leader {
                hasher.write_u32(1);
                hasher.write_u32(leader.index());
                hasher.write_u32(leader.generation());
            } else {
                hasher.write_u32(0);
            }
        }

        hasher.write_u64(self.lost_samples);
        hasher.write_u64(self.ring_len as u64);
        if RING_CAP > 0 {
            let mut idx = self.ring_head;
            let mut remaining = self.ring_len;
            while remaining > 0 {
                if let Some(Some(sample)) = self.ring.get(idx) {
                    hasher.write_u32(sample.id.index());
                    hasher.write_u32(sample.id.generation());
                    hasher.write_u32(sample.kind.tag());
                    hasher.write_u64(sample.tick.0);
                    hasher.write_u64(sample.value);
                    hasher.write_u64(sample.period);
                    hasher.write_u64(sample.ip);
                }
                idx = next_ring_index(idx, RING_CAP);
                remaining = remaining.saturating_sub(1);
            }
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit deterministic hash of the current state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }

    fn apply_scope<F>(&mut self, id: PerfId, scope: PerfScope, mut f: F) -> Result<(), Errno>
    where
        F: FnMut(&mut PerfEvent),
    {
        let leader_id = {
            let ev = self.events.get(id).ok_or(Errno::Ebadf)?;
            ev.group_leader.unwrap_or(id)
        };

        match scope {
            PerfScope::Single => {
                let ev = self.events.get_mut(id).ok_or(Errno::Ebadf)?;
                f(ev);
            }
            PerfScope::Group => {
                for (cur_id, ev) in self.events.iter_mut() {
                    if cur_id == leader_id || ev.group_leader == Some(leader_id) {
                        f(ev);
                    }
                }
            }
        }
        Ok(())
    }

    fn push_sample(&mut self, sample: PerfSample) -> bool {
        if RING_CAP == 0 || self.ring_len >= RING_CAP {
            self.lost_samples = self.lost_samples.saturating_add(1);
            return false;
        }
        let tail = ring_tail(self.ring_head, self.ring_len, RING_CAP);
        if let Some(slot) = self.ring.get_mut(tail) {
            *slot = Some(sample);
            self.ring_len = self.ring_len.saturating_add(1);
            true
        } else {
            self.lost_samples = self.lost_samples.saturating_add(1);
            false
        }
    }
}

fn account_time(ev: &mut PerfEvent, now: LogicalTick) {
    let dt = now.0.saturating_sub(ev.last_tick.0);
    if ev.enabled {
        ev.time_enabled = ev.time_enabled.saturating_add(dt);
        if ev.running {
            ev.time_running = ev.time_running.saturating_add(dt);
        }
    }
    if now.0 > ev.last_tick.0 {
        ev.last_tick = now;
    }
}

fn snapshot_event(id: PerfId, ev: &PerfEvent, now: LogicalTick) -> PerfRead {
    let dt = now.0.saturating_sub(ev.last_tick.0);
    let time_enabled = if ev.enabled {
        ev.time_enabled.saturating_add(dt)
    } else {
        ev.time_enabled
    };
    let time_running = if ev.enabled && ev.running {
        ev.time_running.saturating_add(dt)
    } else {
        ev.time_running
    };
    PerfRead {
        id,
        kind: ev.kind,
        value: ev.value,
        time_enabled,
        time_running,
    }
}

fn next_ring_index(idx: usize, cap: usize) -> usize {
    let next = idx.saturating_add(1);
    if next >= cap { 0 } else { next }
}

fn ring_tail(head: usize, len: usize, cap: usize) -> usize {
    let raw = head.saturating_add(len);
    raw.checked_rem(cap).unwrap_or(0)
}

fn hash_opt_u32(hasher: &mut DeterministicHasher, val: Option<u32>) {
    if let Some(v) = val {
        hasher.write_u32(1);
        hasher.write_u32(v);
    } else {
        hasher.write_u32(0);
    }
}

fn hash_opt_u64(hasher: &mut DeterministicHasher, val: Option<u64>) {
    if let Some(v) = val {
        hasher.write_u32(1);
        hasher.write_u64(v);
    } else {
        hasher.write_u32(0);
    }
}
