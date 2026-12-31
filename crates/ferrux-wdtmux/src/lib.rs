//! Deterministic, zero-allocation software watchdog timer multiplexer.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Lifecycle state of an individual software watchdog slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchdogState {
    /// Slot is idle and will not expire.
    Disarmed,
    /// Slot is actively counting down to its deadline.
    Armed,
    /// Slot reached or passed its deadline and requires explicit re-arming or disarming.
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slot {
    state: WatchdogState,
    timeout_ns: u64,
    deadline_ns: u64,
}

impl Slot {
    const EMPTY: Self = Self {
        state: WatchdogState::Disarmed,
        timeout_ns: 0,
        deadline_ns: 0,
    };
}

/// Fixed-size bank of `N` independent software watchdogs driven by monotonic nanosecond timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchdogBank<const N: usize> {
    slots: [Slot; N],
}

impl<const N: usize> Default for WatchdogBank<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> WatchdogBank<N> {
    /// Create a new bank with all `N` watchdog slots disarmed.
    pub const fn new() -> Self {
        Self {
            slots: [Slot::EMPTY; N],
        }
    }

    /// Arm (or re-arm after expiry) `slot` with `timeout_ns` starting at `now_ns`.
    ///
    /// Returns `Err(Errno::Einval)` if `slot >= N` or `timeout_ns == 0`.
    pub fn arm(&mut self, slot: usize, timeout_ns: u64, now_ns: u64) -> Result<(), Errno> {
        if timeout_ns == 0 {
            return Err(Errno::Einval);
        }
        let Some(entry) = self.slots.get_mut(slot) else {
            return Err(Errno::Einval);
        };
        entry.state = WatchdogState::Armed;
        entry.timeout_ns = timeout_ns;
        entry.deadline_ns = now_ns.saturating_add(timeout_ns);
        Ok(())
    }

    /// Refresh an armed watchdog's deadline to `now_ns.saturating_add(timeout_ns)`.
    ///
    /// Returns:
    /// - `Err(Errno::Einval)` if `slot >= N` or the slot is [`WatchdogState::Disarmed`].
    /// - `Err(Errno::Eperm)` if the slot is already [`WatchdogState::Expired`] or has
    ///   passed its deadline as of `now_ns` (in which case it is latched as `Expired`).
    pub fn kick(&mut self, slot: usize, now_ns: u64) -> Result<(), Errno> {
        let Some(entry) = self.slots.get_mut(slot) else {
            return Err(Errno::Einval);
        };
        match entry.state {
            WatchdogState::Disarmed => Err(Errno::Einval),
            WatchdogState::Expired => Err(Errno::Eperm),
            WatchdogState::Armed => {
                if now_ns >= entry.deadline_ns {
                    entry.state = WatchdogState::Expired;
                    Err(Errno::Eperm)
                } else {
                    entry.deadline_ns = now_ns.saturating_add(entry.timeout_ns);
                    Ok(())
                }
            }
        }
    }

    /// Disarm `slot`, clearing its timeout and deadline.
    ///
    /// Returns `Err(Errno::Einval)` if `slot >= N`.
    pub fn disarm(&mut self, slot: usize) -> Result<(), Errno> {
        let Some(entry) = self.slots.get_mut(slot) else {
            return Err(Errno::Einval);
        };
        *entry = Slot::EMPTY;
        Ok(())
    }

    /// Return the current state of `slot`, or `None` if `slot >= N`.
    pub fn state(&self, slot: usize) -> Option<WatchdogState> {
        self.slots.get(slot).map(|s| s.state)
    }

    /// Return remaining nanoseconds until `slot` expires as of `now_ns`.
    ///
    /// Returns `Some(0)` when expired (or if `now_ns >= deadline_ns`), and `None` when
    /// disarmed or out of bounds. Backward timestamps safely saturate via `saturating_sub`.
    pub fn remaining_ns(&self, slot: usize, now_ns: u64) -> Option<u64> {
        let entry = self.slots.get(slot)?;
        match entry.state {
            WatchdogState::Disarmed => None,
            WatchdogState::Expired => Some(0),
            WatchdogState::Armed => Some(entry.deadline_ns.saturating_sub(now_ns)),
        }
    }

    /// Mark all armed slots with `deadline_ns <= now_ns` as [`WatchdogState::Expired`].
    ///
    /// Writes as many newly expired slot indices as fit into `out` and returns the count written.
    pub fn poll_expired(&mut self, now_ns: u64, out: &mut [usize]) -> usize {
        let mut written: usize = 0;
        for (idx, entry) in self.slots.iter_mut().enumerate() {
            if entry.state == WatchdogState::Armed && now_ns >= entry.deadline_ns {
                entry.state = WatchdogState::Expired;
                if let Some(dst) = out.get_mut(written) {
                    *dst = idx;
                    written = written.saturating_add(1);
                }
            }
        }
        written
    }

    /// Return the earliest deadline among all armed slots for tickless idle wakeup.
    pub fn next_deadline_ns(&self) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        for entry in &self.slots {
            if entry.state == WatchdogState::Armed {
                earliest = Some(match earliest {
                    Some(cur) => cur.min(entry.deadline_ns),
                    None => entry.deadline_ns,
                });
            }
        }
        earliest
    }
}
