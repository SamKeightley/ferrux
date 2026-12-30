// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity PWM chip and channel controller for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`PwmPolarity`] (`Normal`, `Inversed`) and [`PwmState`] with strict
//!   validation (`duty_cycle_ns <= period_ns`; `period_ns > 0` when enabled).
//! - [`PwmState::duty_percent_permille`] checked integer ratio helper (`0..=1000`).
//! - [`PwmChip<N>`]: fixed-capacity channel table supporting `request` (`EBUSY`
//!   on double-request), `release`, atomic `apply_state`, `get_state`,
//!   `duty_percent_permille`, `hash_state`, and `verify_invariants`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, Pid};

/// Default number of PWM channels per [`PwmChip`].
pub const PWM_DEFAULT_CHANNELS: usize = 16;

/// PWM output signal polarity.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub enum PwmPolarity {
    /// High during the active duty cycle (`PWM_POLARITY_NORMAL`).
    #[default]
    Normal,
    /// Low during the active duty cycle (`PWM_POLARITY_INVERSED`).
    Inversed,
}

impl PwmPolarity {
    const fn code(self) -> u32 {
        match self {
            Self::Normal => 0,
            Self::Inversed => 1,
        }
    }
}

/// Complete configuration state for a single PWM channel.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct PwmState {
    /// Total waveform period in nanoseconds.
    pub period_ns: u64,
    /// Active duty cycle duration in nanoseconds (`<= period_ns`).
    pub duty_cycle_ns: u64,
    /// Output polarity (`Normal` or `Inversed`).
    pub polarity: PwmPolarity,
    /// Whether the PWM output is enabled.
    pub enabled: bool,
}

impl PwmState {
    /// Returns a zeroed, disabled PWM state with normal polarity.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            period_ns: 0,
            duty_cycle_ns: 0,
            polarity: PwmPolarity::Normal,
            enabled: false,
        }
    }

    /// Validates that `duty_cycle_ns <= period_ns` and that `period_ns > 0`
    /// whenever `enabled` is `true`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.duty_cycle_ns > self.period_ns {
            return Err(Errno::Einval);
        }
        if self.enabled && self.period_ns == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes the integer duty cycle ratio in permille (`0..=1000`) using
    /// checked 128-bit arithmetic to prevent overflow.
    ///
    /// Returns `Ok(0)` when `period_ns == 0` and `duty_cycle_ns == 0`, or
    /// [`Errno::Einval`] if `duty_cycle_ns > period_ns`.
    pub const fn duty_percent_permille(&self) -> Result<u16, Errno> {
        if self.duty_cycle_ns > self.period_ns {
            return Err(Errno::Einval);
        }
        if self.period_ns == 0 {
            return Ok(0);
        }
        let num = match (self.duty_cycle_ns as u128).checked_mul(1000) {
            Some(v) => v,
            None => return Err(Errno::Eoverflow),
        };
        let ratio = match num.checked_div(self.period_ns as u128) {
            Some(v) => v,
            None => return Err(Errno::Einval),
        };
        if ratio > 1000 {
            return Err(Errno::Eoverflow);
        }
        Ok(ratio as u16)
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.period_ns);
        hasher.write_u64(self.duty_cycle_ns);
        hasher.write_u32(self.polarity.code());
        hasher.write_u32(u32::from(self.enabled));
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct PwmChannel {
    state: PwmState,
    owner: Option<Pid>,
}

impl PwmChannel {
    const fn new() -> Self {
        Self {
            state: PwmState::disabled(),
            owner: None,
        }
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        self.state.hash_into(hasher);
        match self.owner {
            Some(pid) => {
                hasher.write_u32(1);
                hasher.write_u32(pid.0);
            }
            None => {
                hasher.write_u32(0);
                hasher.write_u32(0);
            }
        }
    }
}

/// Deterministic, fixed-capacity PWM chip controller managing `N` channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PwmChip<const N: usize = PWM_DEFAULT_CHANNELS> {
    chip_id: u32,
    channels: [PwmChannel; N],
}

impl<const N: usize> PwmChip<N> {
    /// Constructs a new PWM chip with all channels disabled and unowned.
    #[must_use]
    pub const fn new(chip_id: u32) -> Self {
        Self {
            chip_id,
            channels: [PwmChannel::new(); N],
        }
    }

    /// Returns this chip's identifier.
    #[must_use]
    pub const fn chip_id(&self) -> u32 {
        self.chip_id
    }

    /// Returns the fixed channel count `N`.
    #[must_use]
    pub const fn channel_count(&self) -> usize {
        N
    }

    /// Claims exclusive ownership of `channel` for `owner`.
    ///
    /// Returns [`Errno::Einval`] for an out-of-range channel index and
    /// [`Errno::Ebusy`] if the channel is already owned.
    pub fn request(&mut self, channel: usize, owner: Pid) -> Result<(), Errno> {
        let ch = self.channels.get_mut(channel).ok_or(Errno::Einval)?;
        if ch.owner.is_some() {
            return Err(Errno::Ebusy);
        }
        ch.owner = Some(owner);
        Ok(())
    }

    /// Releases ownership of `channel`, disabling its output.
    ///
    /// Returns [`Errno::Einval`] for an out-of-range channel index and
    /// [`Errno::Eperm`] if `owner` does not currently own the channel.
    pub fn release(&mut self, channel: usize, owner: Pid) -> Result<(), Errno> {
        let ch = self.channels.get_mut(channel).ok_or(Errno::Einval)?;
        if ch.owner != Some(owner) {
            return Err(Errno::Eperm);
        }
        ch.state.enabled = false;
        ch.owner = None;
        Ok(())
    }

    /// Returns the current owner of `channel`, if claimed.
    pub fn get_owner(&self, channel: usize) -> Result<Option<Pid>, Errno> {
        Ok(self.channels.get(channel).ok_or(Errno::Einval)?.owner)
    }

    /// Returns the current [`PwmState`] of `channel`.
    pub fn get_state(&self, channel: usize) -> Result<PwmState, Errno> {
        Ok(self.channels.get(channel).ok_or(Errno::Einval)?.state)
    }

    /// Atomically validates and applies `new_state` to `channel`.
    ///
    /// Returns:
    /// - [`Errno::Einval`] for out-of-range channel, `duty_cycle_ns > period_ns`,
    ///   or `enabled && period_ns == 0`.
    /// - [`Errno::Eperm`] if `owner` does not own `channel`.
    pub fn apply_state(
        &mut self,
        channel: usize,
        owner: Pid,
        new_state: PwmState,
    ) -> Result<(), Errno> {
        let ch = self.channels.get_mut(channel).ok_or(Errno::Einval)?;
        if ch.owner != Some(owner) {
            return Err(Errno::Eperm);
        }
        new_state.validate()?;
        ch.state = new_state;
        Ok(())
    }

    /// Computes the integer duty cycle in permille (`0..=1000`) for `channel`.
    pub fn duty_percent_permille(&self, channel: usize) -> Result<u16, Errno> {
        self.channels
            .get(channel)
            .ok_or(Errno::Einval)?
            .state
            .duty_percent_permille()
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the chip and all channels.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.chip_id);
        hasher.write_u64(u64::try_from(N).unwrap_or(0));
        for (idx, ch) in self.channels.iter().enumerate() {
            hasher.write_u64(u64::try_from(idx).unwrap_or(0));
            ch.hash_into(&mut hasher);
        }
        hasher.finish()
    }

    /// Verifies that every channel state satisfies PWM validity invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        self.channels.iter().all(|ch| ch.state.validate().is_ok())
    }
}
