//! Deterministic, zero-allocation Linux PPS (Pulse-Per-Second) capture and
//! timestamping model.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`PpsMode`] and [`PpsParams`]: `PPS_CAPTUREASSERT`, `PPS_CAPTURECLEAR`,
//!   `PPS_OFFSETASSERT`, and `PPS_OFFSETCLEAR` flags with strict validation.
//! - [`PpsEvent`]: assert/clear nanosecond timestamps and sequence numbers.
//! - [`PpsSource`]: checked offset application, phase-error computation against
//!   a nominal period, and deterministic [`PpsSource::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Capture assert-edge timestamps.
pub const PPS_CAPTUREASSERT: u32 = 0x0000_0001;
/// Capture clear-edge timestamps.
pub const PPS_CAPTURECLEAR: u32 = 0x0000_0002;
/// Capture both assert and clear edges.
pub const PPS_CAPTUREBOTH: u32 = PPS_CAPTUREASSERT | PPS_CAPTURECLEAR;
/// Apply configured offset to assert-edge timestamps.
pub const PPS_OFFSETASSERT: u32 = 0x0000_0010;
/// Apply configured offset to clear-edge timestamps.
pub const PPS_OFFSETCLEAR: u32 = 0x0000_0020;

const PPS_VALID_MODES: u32 =
    PPS_CAPTUREASSERT | PPS_CAPTURECLEAR | PPS_OFFSETASSERT | PPS_OFFSETCLEAR;

/// Default nominal 1 Hz period in nanoseconds.
pub const NOMINAL_PERIOD_NS: i64 = 1_000_000_000;

/// Validated Linux PPS mode bitmask.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct PpsMode(u32);

impl PpsMode {
    /// Decodes raw `PPS_*` mode flags, rejecting unsupported bits with [`Errno::Einval`].
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !PPS_VALID_MODES) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn capture_assert(self) -> bool {
        (self.0 & PPS_CAPTUREASSERT) != 0
    }

    #[must_use]
    pub const fn capture_clear(self) -> bool {
        (self.0 & PPS_CAPTURECLEAR) != 0
    }

    #[must_use]
    pub const fn offset_assert(self) -> bool {
        (self.0 & PPS_OFFSETASSERT) != 0
    }

    #[must_use]
    pub const fn offset_clear(self) -> bool {
        (self.0 & PPS_OFFSETCLEAR) != 0
    }
}

/// Captured PPS assert/clear timestamp and sequence snapshot.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct PpsEvent {
    pub assert_ts_ns: i64,
    pub clear_ts_ns: i64,
    pub assert_seq: u32,
    pub clear_seq: u32,
}

impl PpsEvent {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.assert_ts_ns.to_le_bytes());
        hasher.write_bytes(&self.clear_ts_ns.to_le_bytes());
        hasher.write_u32(self.assert_seq);
        hasher.write_u32(self.clear_seq);
    }
}

/// Configuration parameters for a [`PpsSource`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct PpsParams {
    pub mode: PpsMode,
    pub assert_off_ns: i64,
    pub clear_off_ns: i64,
}

impl PpsParams {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.mode.bits());
        hasher.write_bytes(&self.assert_off_ns.to_le_bytes());
        hasher.write_bytes(&self.clear_off_ns.to_le_bytes());
    }
}

/// Deterministic PPS event source with checked offset compensation and phase-error tracking.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PpsSource {
    params: PpsParams,
    last_event: PpsEvent,
    prev_assert_ts_ns: Option<i64>,
    nominal_period_ns: i64,
}

impl PpsSource {
    /// Creates a new [`PpsSource`] with validated `params` and a strictly positive `nominal_period_ns`.
    pub fn new(params: PpsParams, nominal_period_ns: i64) -> Result<Self, Errno> {
        if nominal_period_ns <= 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            params,
            last_event: PpsEvent::default(),
            prev_assert_ts_ns: None,
            nominal_period_ns,
        })
    }

    #[must_use]
    pub const fn params(&self) -> PpsParams {
        self.params
    }

    #[must_use]
    pub const fn last_event(&self) -> PpsEvent {
        self.last_event
    }

    #[must_use]
    pub const fn nominal_period_ns(&self) -> i64 {
        self.nominal_period_ns
    }

    /// Replaces the active PPS parameters.
    pub fn set_params(&mut self, params: PpsParams) {
        self.params = params;
    }

    /// Records an assert-edge event timestamp, applying `assert_off_ns` if enabled.
    pub fn capture_assert(&mut self, raw_ts_ns: i64) -> Result<PpsEvent, Errno> {
        if !self.params.mode.capture_assert() {
            return Err(Errno::Einval);
        }
        let adjusted = if self.params.mode.offset_assert() {
            raw_ts_ns
                .checked_add(self.params.assert_off_ns)
                .ok_or(Errno::Eoverflow)?
        } else {
            raw_ts_ns
        };
        if self.last_event.assert_seq > 0 {
            self.prev_assert_ts_ns = Some(self.last_event.assert_ts_ns);
        }
        self.last_event.assert_ts_ns = adjusted;
        self.last_event.assert_seq = self.last_event.assert_seq.wrapping_add(1);
        Ok(self.last_event)
    }

    /// Records a clear-edge event timestamp, applying `clear_off_ns` if enabled.
    pub fn capture_clear(&mut self, raw_ts_ns: i64) -> Result<PpsEvent, Errno> {
        if !self.params.mode.capture_clear() {
            return Err(Errno::Einval);
        }
        let adjusted = if self.params.mode.offset_clear() {
            raw_ts_ns
                .checked_add(self.params.clear_off_ns)
                .ok_or(Errno::Eoverflow)?
        } else {
            raw_ts_ns
        };
        self.last_event.clear_ts_ns = adjusted;
        self.last_event.clear_seq = self.last_event.clear_seq.wrapping_add(1);
        Ok(self.last_event)
    }

    /// Computes phase error (`(assert_ts - prev_assert_ts) - nominal_period_ns`) in nanoseconds.
    ///
    /// Returns `Ok(None)` until at least two assert events have been captured.
    pub fn phase_error_ns(&self) -> Result<Option<i64>, Errno> {
        let prev = match self.prev_assert_ts_ns {
            Some(p) => p,
            None => return Ok(None),
        };
        let delta = self
            .last_event
            .assert_ts_ns
            .checked_sub(prev)
            .ok_or(Errno::Eoverflow)?;
        let err = delta
            .checked_sub(self.nominal_period_ns)
            .ok_or(Errno::Eoverflow)?;
        Ok(Some(err))
    }

    /// Computes a deterministic FNV-1a digest of the source configuration and state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.params.hash_into(&mut hasher);
        self.last_event.hash_into(&mut hasher);
        match self.prev_assert_ts_ns {
            Some(prev) => {
                hasher.write_bytes(&[1]);
                hasher.write_bytes(&prev.to_le_bytes());
            }
            None => hasher.write_bytes(&[0]),
        }
        hasher.write_bytes(&self.nominal_period_ns.to_le_bytes());
        hasher.finish()
    }
}
