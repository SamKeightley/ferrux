// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity `devfreq` (device DVFS frequency scaling)
//! controller for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`DevfreqGovernor`]: `SimpleOndemand`, `Performance`, `Powersave`, and
//!   `Userspace` governors.
//! - [`Devfreq<MAX_OPPS>`]: strictly ascending OPP frequency table, min/max
//!   policy clamping, checked integer load-ratio evaluation
//!   `(busy_time, total_time)`, transition count accounting, `hash_state`,
//!   and `verify_invariants`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default maximum number of operating performance points (OPPs) per device.
pub const DEVFREQ_MAX_OPPS: usize = 16;
/// Default `SimpleOndemand` up-threshold in permille (`800` = 80.0%).
pub const DEFAULT_UPTHRESHOLD_PERMILLE: u16 = 800;
/// Default `SimpleOndemand` hysteresis down-differential in permille (`100` = 10.0%).
pub const DEFAULT_DOWNDIFF_PERMILLE: u16 = 100;

/// Supported `devfreq` scaling governors.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub enum DevfreqGovernor {
    /// Scales frequency from `(busy_time, total_time)` load ratio with hysteresis.
    #[default]
    SimpleOndemand,
    /// Pins frequency to the highest OPP within policy bounds.
    Performance,
    /// Pins frequency to the lowest OPP within policy bounds.
    Powersave,
    /// Tracks an explicit userspace target frequency clamped to policy bounds.
    Userspace,
}

impl DevfreqGovernor {
    const fn code(self) -> u32 {
        match self {
            Self::SimpleOndemand => 0,
            Self::Performance => 1,
            Self::Powersave => 2,
            Self::Userspace => 3,
        }
    }
}

/// Snapshot produced by [`Devfreq::update`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct DevfreqStatus {
    /// Active frequency after applying the governor decision.
    pub current_freq_hz: u64,
    /// Governor-selected target frequency (clamped to policy bounds).
    pub target_freq_hz: u64,
    /// Busy time reported in the most recent sample.
    pub busy_time: u64,
    /// Total window time reported in the most recent sample.
    pub total_time: u64,
    /// Integer load ratio in permille (`0..=1000`).
    pub load_permille: u16,
}

/// Deterministic, fixed-capacity `devfreq` device DVFS controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Devfreq<const MAX_OPPS: usize = DEVFREQ_MAX_OPPS> {
    freqs: [u64; MAX_OPPS],
    freq_count: usize,
    min_freq_hz: u64,
    max_freq_hz: u64,
    current_freq_hz: u64,
    userspace_freq_hz: u64,
    governor: DevfreqGovernor,
    upthreshold_permille: u16,
    downdiff_permille: u16,
    transition_count: u64,
    last_status: DevfreqStatus,
}

impl<const MAX_OPPS: usize> Devfreq<MAX_OPPS> {
    /// Constructs a new `devfreq` controller from a strictly ascending list of
    /// non-zero frequencies (`opps`).
    ///
    /// Returns [`Errno::Einval`] if `opps` is empty, exceeds `MAX_OPPS`,
    /// contains zero, or is not strictly ascending.
    pub fn new(opps: &[u64], governor: DevfreqGovernor) -> Result<Self, Errno> {
        if opps.is_empty() || opps.len() > MAX_OPPS {
            return Err(Errno::Einval);
        }
        let mut freqs = [0u64; MAX_OPPS];
        let mut prev = 0u64;
        for (idx, &f) in opps.iter().enumerate() {
            if f == 0 || (idx > 0 && f <= prev) {
                return Err(Errno::Einval);
            }
            let slot = freqs.get_mut(idx).ok_or(Errno::Einval)?;
            *slot = f;
            prev = f;
        }
        let min_freq_hz = *opps.first().ok_or(Errno::Einval)?;
        let max_freq_hz = *opps.last().ok_or(Errno::Einval)?;
        Ok(Self {
            freqs,
            freq_count: opps.len(),
            min_freq_hz,
            max_freq_hz,
            current_freq_hz: min_freq_hz,
            userspace_freq_hz: min_freq_hz,
            governor,
            upthreshold_permille: DEFAULT_UPTHRESHOLD_PERMILLE,
            downdiff_permille: DEFAULT_DOWNDIFF_PERMILLE,
            transition_count: 0,
            last_status: DevfreqStatus {
                current_freq_hz: min_freq_hz,
                target_freq_hz: min_freq_hz,
                busy_time: 0,
                total_time: 0,
                load_permille: 0,
            },
        })
    }

    fn active_opps(&self) -> &[u64] {
        self.freqs.get(..self.freq_count).unwrap_or(&[])
    }

    fn lowest_in_policy(&self) -> Option<u64> {
        self.active_opps()
            .iter()
            .copied()
            .find(|&f| f >= self.min_freq_hz && f <= self.max_freq_hz)
    }

    fn highest_in_policy(&self) -> Option<u64> {
        self.active_opps()
            .iter()
            .rev()
            .copied()
            .find(|&f| f >= self.min_freq_hz && f <= self.max_freq_hz)
    }

    fn clamp_to_policy_opp(&self, desired_hz: u64) -> Option<u64> {
        let clamped = desired_hz.clamp(self.min_freq_hz, self.max_freq_hz);
        if let Some(found) = self
            .active_opps()
            .iter()
            .copied()
            .find(|&f| f >= clamped && f <= self.max_freq_hz)
        {
            return Some(found);
        }
        self.highest_in_policy()
    }

    fn apply_freq(&mut self, target_hz: u64) {
        if target_hz != self.current_freq_hz {
            self.current_freq_hz = target_hz;
            self.transition_count = self.transition_count.saturating_add(1);
        }
    }

    /// Returns the active frequency in hertz.
    #[must_use]
    pub const fn current_freq_hz(&self) -> u64 {
        self.current_freq_hz
    }

    /// Returns the policy minimum frequency in hertz.
    #[must_use]
    pub const fn min_freq_hz(&self) -> u64 {
        self.min_freq_hz
    }

    /// Returns the policy maximum frequency in hertz.
    #[must_use]
    pub const fn max_freq_hz(&self) -> u64 {
        self.max_freq_hz
    }

    /// Returns the active scaling governor.
    #[must_use]
    pub const fn governor(&self) -> DevfreqGovernor {
        self.governor
    }

    /// Returns the total number of frequency transitions executed.
    #[must_use]
    pub const fn transition_count(&self) -> u64 {
        self.transition_count
    }

    /// Returns the status snapshot from the most recent [`Devfreq::update`].
    #[must_use]
    pub const fn last_status(&self) -> DevfreqStatus {
        self.last_status
    }

    /// Updates min/max policy bounds and clamps the current frequency if needed.
    ///
    /// Rejects inverted bounds, bounds outside the OPP table, or bounds that
    /// contain no valid OPP (`Errno::Einval`).
    pub fn set_policy(&mut self, min_freq_hz: u64, max_freq_hz: u64) -> Result<(), Errno> {
        let table_min = *self.active_opps().first().ok_or(Errno::Einval)?;
        let table_max = *self.active_opps().last().ok_or(Errno::Einval)?;
        if min_freq_hz > max_freq_hz || min_freq_hz < table_min || max_freq_hz > table_max {
            return Err(Errno::Einval);
        }
        let has_opp = self
            .active_opps()
            .iter()
            .any(|&f| f >= min_freq_hz && f <= max_freq_hz);
        if !has_opp {
            return Err(Errno::Einval);
        }
        self.min_freq_hz = min_freq_hz;
        self.max_freq_hz = max_freq_hz;
        if let Some(clamped) = self.clamp_to_policy_opp(self.current_freq_hz) {
            self.apply_freq(clamped);
        }
        Ok(())
    }

    /// Switches the active scaling governor.
    pub fn set_governor(&mut self, governor: DevfreqGovernor) {
        self.governor = governor;
    }

    /// Configures `SimpleOndemand` thresholds in permille (`0..=1000`).
    pub fn set_thresholds(
        &mut self,
        upthreshold_permille: u16,
        downdiff_permille: u16,
    ) -> Result<(), Errno> {
        if upthreshold_permille > 1000 || downdiff_permille > upthreshold_permille {
            return Err(Errno::Einval);
        }
        self.upthreshold_permille = upthreshold_permille;
        self.downdiff_permille = downdiff_permille;
        Ok(())
    }

    /// Sets the target frequency for [`DevfreqGovernor::Userspace`], snapped
    /// and clamped to the policy window.
    pub fn set_userspace_freq(&mut self, freq_hz: u64) -> Result<u64, Errno> {
        let target = self.clamp_to_policy_opp(freq_hz).ok_or(Errno::Einval)?;
        self.userspace_freq_hz = target;
        if self.governor == DevfreqGovernor::Userspace {
            self.apply_freq(target);
        }
        Ok(target)
    }

    /// Evaluates the active governor on `(busy_time, total_time)` using checked
    /// 128-bit integer math and applies any resulting frequency transition.
    ///
    /// Returns [`Errno::Einval`] if `total_time == 0` or `busy_time > total_time`.
    pub fn update(&mut self, busy_time: u64, total_time: u64) -> Result<DevfreqStatus, Errno> {
        if total_time == 0 || busy_time > total_time {
            return Err(Errno::Einval);
        }
        let num = u128::from(busy_time)
            .checked_mul(1000)
            .ok_or(Errno::Eoverflow)?;
        let load_u128 = num.checked_div(u128::from(total_time)).ok_or(Errno::Einval)?;
        let load_permille = u16::try_from(load_u128).map_err(|_| Errno::Eoverflow)?;

        let target_freq_hz = match self.governor {
            DevfreqGovernor::Performance => self.highest_in_policy().ok_or(Errno::Einval)?,
            DevfreqGovernor::Powersave => self.lowest_in_policy().ok_or(Errno::Einval)?,
            DevfreqGovernor::Userspace => self
                .clamp_to_policy_opp(self.userspace_freq_hz)
                .ok_or(Errno::Einval)?,
            DevfreqGovernor::SimpleOndemand => {
                let down_threshold = self
                    .upthreshold_permille
                    .saturating_sub(self.downdiff_permille);
                if load_permille >= self.upthreshold_permille {
                    self.highest_in_policy().ok_or(Errno::Einval)?
                } else if load_permille <= down_threshold {
                    let desired = if self.upthreshold_permille == 0 {
                        self.min_freq_hz
                    } else {
                        let scaled = u128::from(self.current_freq_hz)
                            .checked_mul(u128::from(load_permille))
                            .ok_or(Errno::Eoverflow)?
                            .checked_div(u128::from(self.upthreshold_permille))
                            .ok_or(Errno::Einval)?;
                        u64::try_from(scaled).unwrap_or(self.max_freq_hz)
                    };
                    self.clamp_to_policy_opp(desired).ok_or(Errno::Einval)?
                } else {
                    self.clamp_to_policy_opp(self.current_freq_hz)
                        .ok_or(Errno::Einval)?
                }
            }
        };

        self.apply_freq(target_freq_hz);
        let status = DevfreqStatus {
            current_freq_hz: self.current_freq_hz,
            target_freq_hz,
            busy_time,
            total_time,
            load_permille,
        };
        self.last_status = status;
        Ok(status)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the controller state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(u64::try_from(self.freq_count).unwrap_or(0));
        for &f in self.active_opps() {
            h.write_u64(f);
        }
        h.write_u64(self.min_freq_hz);
        h.write_u64(self.max_freq_hz);
        h.write_u64(self.current_freq_hz);
        h.write_u64(self.userspace_freq_hz);
        h.write_u32(self.governor.code());
        h.write_u32(u32::from(self.upthreshold_permille));
        h.write_u32(u32::from(self.downdiff_permille));
        h.write_u64(self.transition_count);
        h.finish()
    }

    /// Verifies OPP monotonicity, policy ordering, and active frequency membership.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.freq_count == 0 || self.freq_count > MAX_OPPS {
            return false;
        }
        let mut prev = 0u64;
        for (idx, &f) in self.active_opps().iter().enumerate() {
            if f == 0 || (idx > 0 && f <= prev) {
                return false;
            }
            prev = f;
        }
        if self.min_freq_hz > self.max_freq_hz {
            return false;
        }
        if self.current_freq_hz < self.min_freq_hz || self.current_freq_hz > self.max_freq_hz {
            return false;
        }
        self.active_opps().contains(&self.current_freq_hz)
    }
}
