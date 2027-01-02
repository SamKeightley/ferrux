//! Linux `perf_event` ioctl dispatch, scaled counter reads, group teardown, and invariant checks.

use ferrux_types::{Errno, LogicalTick};

use super::{PerfId, PerfRead, PerfSample, PerfScope, PerfTable};

/// Supported `perf_event` ioctl commands (`PERF_EVENT_IOC_*`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum PerfIoctl {
    /// `PERF_EVENT_IOC_ENABLE`: enable event or group.
    Enable,
    /// `PERF_EVENT_IOC_DISABLE`: disable event or group.
    Disable,
    /// `PERF_EVENT_IOC_RESET`: zero accumulated value and period accumulator.
    Reset,
    /// `PERF_EVENT_IOC_PERIOD`: update periodic sampling threshold (must be non-zero).
    Period(u64),
    /// `PERF_EVENT_IOC_PAUSE_OUTPUT`: pause or resume sample emission into the ring buffer.
    PauseOutput(bool),
}

impl PerfRead {
    /// Returns the multiplexing-scaled event count (`value * time_enabled / time_running`)
    /// using saturating `u128` arithmetic to avoid overflow.
    ///
    /// Returns `self.value` directly when `time_running == 0` or `time_running >= time_enabled`.
    #[must_use]
    pub fn scaled_value(self) -> u64 {
        if self.time_running == 0 || self.time_running >= self.time_enabled {
            return self.value;
        }
        let num = u128::from(self.value).saturating_mul(u128::from(self.time_enabled));
        let den = u128::from(self.time_running);
        let scaled = num.checked_div(den).unwrap_or(u128::from(self.value));
        u64::try_from(scaled).unwrap_or(u64::MAX)
    }
}

impl<const MAX_EVENTS: usize, const RING_CAP: usize> PerfTable<MAX_EVENTS, RING_CAP> {
    /// Dispatches a Linux `PERF_EVENT_IOC_*` command against `id` with `scope`.
    pub fn ioctl(
        &mut self,
        id: PerfId,
        cmd: PerfIoctl,
        scope: PerfScope,
        now: LogicalTick,
    ) -> Result<(), Errno> {
        match cmd {
            PerfIoctl::Enable => self.enable(id, scope, now),
            PerfIoctl::Disable => self.disable(id, scope, now),
            PerfIoctl::Reset => self.reset(id, scope, now),
            PerfIoctl::Period(period) => {
                if period == 0 {
                    return Err(Errno::Einval);
                }
                self.apply_scope(id, scope, |ev| {
                    super::account_time(ev, now);
                    ev.sample_period = Some(period);
                    ev.period_accum = 0;
                })
            }
            PerfIoctl::PauseOutput(pause) => self.set_running(id, !pause, now),
        }
    }

    /// Drains up to `out.len()` samples in FIFO order from the bounded ring buffer.
    pub fn drain_samples(&mut self, out: &mut [PerfSample]) -> usize {
        let mut drained = 0usize;
        for dst in out.iter_mut() {
            let Some(sample) = self.pop_sample() else {
                break;
            };
            *dst = sample;
            drained = drained.saturating_add(1);
        }
        drained
    }

    /// Closes a group leader (or member's leader) together with all group members atomically.
    /// Returns the total number of closed counters.
    pub fn detach_and_close_group(&mut self, id: PerfId) -> Result<usize, Errno> {
        let leader_id = {
            let ev = self.events.get(id).ok_or(Errno::Ebadf)?;
            ev.group_leader.unwrap_or(id)
        };

        let mut to_close: [Option<PerfId>; MAX_EVENTS] = [None; MAX_EVENTS];
        let mut count = 0usize;
        for (cur_id, ev) in self.events.iter() {
            if cur_id != leader_id
                && ev.group_leader == Some(leader_id)
                && let Some(slot) = to_close.get_mut(count)
            {
                *slot = Some(cur_id);
                count = count.saturating_add(1);
            }
        }
        for member_id in to_close.iter().take(count).flatten() {
            let _ = self.events.remove(*member_id);
        }
        let _ = self.events.remove(leader_id);
        Ok(count.saturating_add(1))
    }

    /// Verifies structural invariants across all open counters and the sample ring buffer.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.ring_len > RING_CAP || (RING_CAP > 0 && self.ring_head >= RING_CAP) {
            return Err(Errno::Einval);
        }
        for (_id, ev) in self.events.iter() {
            if ev.sample_period == Some(0) {
                return Err(Errno::Einval);
            }
            if ev.time_running > ev.time_enabled {
                return Err(Errno::Einval);
            }
            if ev.running && !ev.enabled {
                return Err(Errno::Einval);
            }
            if let Some(leader_id) = ev.group_leader {
                let leader = self.events.get(leader_id).ok_or(Errno::Einval)?;
                if leader.group_leader.is_some() {
                    return Err(Errno::Einval);
                }
            }
        }
        Ok(())
    }
}
