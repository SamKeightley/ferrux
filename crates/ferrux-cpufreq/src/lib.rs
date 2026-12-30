// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity CPUFreq policy & governor model for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - Operating Performance Points ([`Opp`]) with strictly ascending `freq_khz`
//!   validation and configurable policy limits (`min_khz..=max_khz`).
//! - [`Governor`] policies ([`Governor::Performance`], [`Governor::Powersave`],
//!   [`Governor::Ondemand`], [`Governor::Userspace`]) computing deterministic
//!   target OPPs from CPU utilization (`0..=100`) with transition and residency
//!   accounting.
//! - Deterministic [`CpufreqPolicy::hash_state`] and
//!   [`CpufreqPolicy::verify_invariants`] helpers for DST.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum number of Operating Performance Points in a [`CpufreqPolicy`].
pub const CPUFREQ_MAX_OPPS: usize = 16;
/// Default utilization threshold (`0..=100`) for [`Governor::Ondemand`].
pub const CPUFREQ_DEFAULT_UP_THRESHOLD: u8 = 80;

/// Single Operating Performance Point (`freq_khz`, `voltage_uv`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Opp {
    pub freq_khz: u32,
    pub voltage_uv: u32,
}

impl Opp {
    /// Creates a new [`Opp`].
    #[must_use]
    pub const fn new(freq_khz: u32, voltage_uv: u32) -> Self {
        Self {
            freq_khz,
            voltage_uv,
        }
    }

    fn hash_into(self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.freq_khz);
        hasher.write_u32(self.voltage_uv);
    }
}

/// CPUFreq scaling governor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum Governor {
    Performance,
    Powersave,
    Ondemand { up_threshold: u8 },
    Userspace,
}

impl Governor {
    fn validate(self) -> Result<(), Errno> {
        if let Self::Ondemand { up_threshold } = self
            && (up_threshold == 0 || up_threshold > 100)
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    fn hash_into(self, hasher: &mut DeterministicHasher) {
        match self {
            Self::Performance => hasher.write_u32(1),
            Self::Powersave => hasher.write_u32(2),
            Self::Ondemand { up_threshold } => {
                hasher.write_u32(3);
                hasher.write_u32(u32::from(up_threshold));
            }
            Self::Userspace => hasher.write_u32(4),
        }
    }
}

/// Deterministic fixed-capacity CPUFreq policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpufreqPolicy {
    opps: [Option<Opp>; CPUFREQ_MAX_OPPS],
    opp_count: usize,
    min_khz: u32,
    max_khz: u32,
    cur_index: usize,
    governor: Governor,
    userspace_target_khz: u32,
    transitions: u64,
    last_tick: u64,
    time_in_state: [u64; CPUFREQ_MAX_OPPS],
}

impl CpufreqPolicy {
    /// Creates a new [`CpufreqPolicy`] from strictly ascending OPPs.
    pub fn new(opps: &[Opp], governor: Governor) -> Result<Self, Errno> {
        if opps.is_empty() || opps.len() > CPUFREQ_MAX_OPPS {
            return Err(Errno::Einval);
        }
        governor.validate()?;

        let mut table = [None; CPUFREQ_MAX_OPPS];
        let mut prev_freq: Option<u32> = None;
        for (idx, &opp) in opps.iter().enumerate() {
            if opp.freq_khz == 0 || opp.voltage_uv == 0 {
                return Err(Errno::Einval);
            }
            if let Some(prev) = prev_freq
                && opp.freq_khz <= prev
            {
                return Err(Errno::Einval);
            }
            let slot = table.get_mut(idx).ok_or(Errno::Einval)?;
            *slot = Some(opp);
            prev_freq = Some(opp.freq_khz);
        }

        let min_khz = opps.first().map(|o| o.freq_khz).ok_or(Errno::Einval)?;
        let max_khz = opps.last().map(|o| o.freq_khz).ok_or(Errno::Einval)?;

        Ok(Self {
            opps: table,
            opp_count: opps.len(),
            min_khz,
            max_khz,
            cur_index: 0,
            governor,
            userspace_target_khz: min_khz,
            transitions: 0,
            last_tick: 0,
            time_in_state: [0u64; CPUFREQ_MAX_OPPS],
        })
    }

    fn allowed_bounds(&self) -> Result<(usize, usize), Errno> {
        let mut low: Option<usize> = None;
        let mut high: Option<usize> = None;
        for (idx, slot) in self.opps.iter().enumerate().take(self.opp_count) {
            if let Some(opp) = slot
                && opp.freq_khz >= self.min_khz
                && opp.freq_khz <= self.max_khz
            {
                if low.is_none() {
                    low = Some(idx);
                }
                high = Some(idx);
            }
        }
        match (low, high) {
            (Some(lo), Some(hi)) => Ok((lo, hi)),
            _ => Err(Errno::Einval),
        }
    }

    fn closest_allowed_index(&self, target_khz: u32) -> Result<usize, Errno> {
        let (lo, hi) = self.allowed_bounds()?;
        let clamped = target_khz.clamp(self.min_khz, self.max_khz);
        let mut best_idx = lo;
        let mut best_diff = u32::MAX;
        for (idx, slot) in self
            .opps
            .iter()
            .enumerate()
            .take(hi.saturating_add(1))
            .skip(lo)
        {
            if let Some(opp) = slot {
                let diff = opp.freq_khz.abs_diff(clamped);
                if diff < best_diff {
                    best_diff = diff;
                    best_idx = idx;
                }
            }
        }
        Ok(best_idx)
    }

    fn apply_index(&mut self, next_idx: usize) -> Result<Opp, Errno> {
        if next_idx != self.cur_index {
            self.cur_index = next_idx;
            self.transitions = self.transitions.saturating_add(1);
        }
        self.current_opp()
    }

    /// Updates policy frequency limits (`min_khz..=max_khz`) and clamps the active OPP.
    pub fn set_limits(&mut self, min_khz: u32, max_khz: u32) -> Result<(), Errno> {
        if min_khz > max_khz {
            return Err(Errno::Einval);
        }
        let old_min = self.min_khz;
        let old_max = self.max_khz;
        self.min_khz = min_khz;
        self.max_khz = max_khz;
        let Ok((lo, hi)) = self.allowed_bounds() else {
            self.min_khz = old_min;
            self.max_khz = old_max;
            return Err(Errno::Einval);
        };
        let clamped_idx = self.cur_index.clamp(lo, hi);
        let _ = self.apply_index(clamped_idx)?;
        Ok(())
    }

    /// Switches the active scaling governor.
    pub fn set_governor(&mut self, governor: Governor) -> Result<(), Errno> {
        governor.validate()?;
        self.governor = governor;
        Ok(())
    }

    /// Sets the target frequency when using [`Governor::Userspace`].
    pub fn set_userspace_freq(&mut self, target_khz: u32) -> Result<Opp, Errno> {
        if self.governor != Governor::Userspace {
            return Err(Errno::Einval);
        }
        self.userspace_target_khz = target_khz;
        let idx = self.closest_allowed_index(target_khz)?;
        self.apply_index(idx)
    }

    /// Evaluates the governor against CPU `utilization` (`0..=100`) at logical `now_tick`.
    pub fn update(&mut self, utilization: u8, now_tick: u64) -> Result<Opp, Errno> {
        if utilization > 100 {
            return Err(Errno::Einval);
        }
        if now_tick > self.last_tick {
            let elapsed = now_tick.saturating_sub(self.last_tick);
            if let Some(bucket) = self.time_in_state.get_mut(self.cur_index) {
                *bucket = bucket.saturating_add(elapsed);
            }
            self.last_tick = now_tick;
        }

        let (lo, hi) = self.allowed_bounds()?;
        let target_idx = match self.governor {
            Governor::Performance => hi,
            Governor::Powersave => lo,
            Governor::Ondemand { up_threshold } => {
                if utilization >= up_threshold {
                    hi
                } else {
                    let lo_freq = self
                        .opps
                        .get(lo)
                        .and_then(Option::as_ref)
                        .map(|o| o.freq_khz)
                        .ok_or(Errno::Einval)?;
                    let hi_freq = self
                        .opps
                        .get(hi)
                        .and_then(Option::as_ref)
                        .map(|o| o.freq_khz)
                        .ok_or(Errno::Einval)?;
                    let span = u64::from(hi_freq.saturating_sub(lo_freq));
                    let offset = span
                        .checked_mul(u64::from(utilization))
                        .and_then(|v| v.checked_div(100))
                        .ok_or(Errno::Eoverflow)?;
                    let desired = lo_freq.saturating_add(u32::try_from(offset).unwrap_or(u32::MAX));
                    self.closest_allowed_index(desired)?
                }
            }
            Governor::Userspace => self.closest_allowed_index(self.userspace_target_khz)?,
        };

        self.apply_index(target_idx)
    }

    /// Returns the currently selected OPP.
    pub fn current_opp(&self) -> Result<Opp, Errno> {
        self.opps
            .get(self.cur_index)
            .and_then(Option::as_ref)
            .copied()
            .ok_or(Errno::Einval)
    }

    /// Returns the active `(min_khz, max_khz)` policy limits.
    #[must_use]
    pub const fn limits(&self) -> (u32, u32) {
        (self.min_khz, self.max_khz)
    }

    /// Returns the active governor.
    #[must_use]
    pub const fn governor(&self) -> Governor {
        self.governor
    }

    /// Returns the total number of OPP transitions performed.
    #[must_use]
    pub const fn transitions(&self) -> u64 {
        self.transitions
    }

    /// Returns accumulated residency ticks per OPP slot.
    #[must_use]
    pub fn time_in_state(&self) -> &[u64] {
        self.time_in_state.get(..self.opp_count).unwrap_or(&[])
    }

    /// Verifies policy ordering, bounds, and governor invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.opp_count == 0
            || self.opp_count > CPUFREQ_MAX_OPPS
            || self.min_khz > self.max_khz
            || self.governor.validate().is_err()
        {
            return false;
        }
        let mut prev_freq: Option<u32> = None;
        for slot in self.opps.iter().take(self.opp_count) {
            let Some(opp) = slot else {
                return false;
            };
            if opp.freq_khz == 0 || opp.voltage_uv == 0 {
                return false;
            }
            if let Some(prev) = prev_freq
                && opp.freq_khz <= prev
            {
                return false;
            }
            prev_freq = Some(opp.freq_khz);
        }
        match self.allowed_bounds() {
            Ok((lo, hi)) => self.cur_index >= lo && self.cur_index <= hi,
            Err(_) => false,
        }
    }

    /// Computes a deterministic 64-bit FNV-1a state digest of the policy.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(u64::try_from(self.opp_count).unwrap_or(0));
        for opp in self.opps.iter().take(self.opp_count).flatten() {
            opp.hash_into(&mut hasher);
        }
        hasher.write_u32(self.min_khz);
        hasher.write_u32(self.max_khz);
        hasher.write_u64(u64::try_from(self.cur_index).unwrap_or(0));
        self.governor.hash_into(&mut hasher);
        hasher.write_u32(self.userspace_target_khz);
        hasher.write_u64(self.transitions);
        hasher.write_u64(self.last_tick);
        for &ticks in self.time_in_state.iter().take(self.opp_count) {
            hasher.write_u64(ticks);
        }
        hasher.finish()
    }
}
