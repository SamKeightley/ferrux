//! Deterministic, zero-allocation exponential backoff (`ExpBackoff`) and
//! circuit breaker (`CircuitBreaker`) using pure integer arithmetic and
//! caller-supplied monotonic timestamps in nanoseconds.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Deterministic exponential backoff generator with saturating cap and optional
/// integer half-jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpBackoff {
    base_ns: u64,
    max_ns: u64,
    max_retries: u32,
    attempts: u32,
    current_ns: u64,
}

impl ExpBackoff {
    /// Creates a new exponential backoff schedule.
    ///
    /// Returns [`Errno::Einval`] if `base_ns == 0` or `max_ns < base_ns`.
    pub const fn new(base_ns: u64, max_ns: u64, max_retries: u32) -> Result<Self, Errno> {
        if base_ns == 0 || max_ns < base_ns {
            return Err(Errno::Einval);
        }
        Ok(Self {
            base_ns,
            max_ns,
            max_retries,
            attempts: 0,
            current_ns: base_ns,
        })
    }

    /// Returns the next backoff delay in nanoseconds, doubling each call and
    /// saturating at `max_ns`, or `None` once `max_retries` is exhausted.
    pub fn next_delay(&mut self) -> Option<u64> {
        if self.attempts >= self.max_retries {
            return None;
        }
        let delay = self.current_ns;
        self.attempts = self.attempts.saturating_add(1);
        self.current_ns = self.current_ns.saturating_mul(2).min(self.max_ns);
        Some(delay)
    }

    /// Returns the next backoff delay with deterministic integer half-jitter
    /// in `[delay / 2, delay]`, never exceeding `max_ns`.
    pub fn next_delay_jittered(&mut self, seed: u64) -> Option<u64> {
        let delay = self.next_delay()?;
        let half = delay / 2;
        let span = delay.saturating_sub(half);
        if span == 0 {
            return Some(delay);
        }
        let mixed = splitmix64(seed.wrapping_add(u64::from(self.attempts)));
        let offset_u128 = u128::from(mixed)
            .checked_rem(u128::from(span).saturating_add(1))
            .unwrap_or(0);
        let offset = u64::try_from(offset_u128).unwrap_or(0);
        Some(half.saturating_add(offset).min(self.max_ns))
    }

    /// Returns the number of retry delays issued since creation or last reset.
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        self.attempts
    }

    /// Resets the retry counter and delay back to `base_ns`.
    pub fn reset(&mut self) {
        self.attempts = 0;
        self.current_ns = self.base_ns;
    }
}

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Operating state of a [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Normal operation; requests are allowed.
    Closed,
    /// Tripped after consecutive failures; requests are rejected until cooldown elapses.
    Open,
    /// Cooldown elapsed; probe requests are allowed to verify recovery.
    HalfOpen,
}

/// Deterministic circuit breaker driven by caller-supplied monotonic timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreaker {
    failure_threshold: u32,
    success_threshold: u32,
    open_duration_ns: u64,
    state: BreakerState,
    consecutive_failures: u32,
    consecutive_successes: u32,
    opened_at_ns: u64,
}

impl CircuitBreaker {
    /// Creates a new circuit breaker in the [`BreakerState::Closed`] state.
    ///
    /// Returns [`Errno::Einval`] if either threshold is zero.
    pub const fn new(
        failure_threshold: u32,
        success_threshold: u32,
        open_duration_ns: u64,
    ) -> Result<Self, Errno> {
        if failure_threshold == 0 || success_threshold == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            failure_threshold,
            success_threshold,
            open_duration_ns,
            state: BreakerState::Closed,
            consecutive_failures: 0,
            consecutive_successes: 0,
            opened_at_ns: 0,
        })
    }

    /// Returns the effective breaker state at `now_ns`.
    ///
    /// Backward timestamps (`now_ns < opened_at_ns`) are handled safely via
    /// saturating subtraction.
    #[must_use]
    pub const fn state(&self, now_ns: u64) -> BreakerState {
        match self.state {
            BreakerState::Open => {
                if now_ns.saturating_sub(self.opened_at_ns) >= self.open_duration_ns {
                    BreakerState::HalfOpen
                } else {
                    BreakerState::Open
                }
            }
            BreakerState::Closed => BreakerState::Closed,
            BreakerState::HalfOpen => BreakerState::HalfOpen,
        }
    }

    /// Returns `true` if a request is permitted at `now_ns`, transitioning from
    /// [`BreakerState::Open`] to [`BreakerState::HalfOpen`] once the cooldown has elapsed.
    pub fn allow_request(&mut self, now_ns: u64) -> bool {
        if self.state == BreakerState::Open && self.state(now_ns) == BreakerState::HalfOpen {
            self.state = BreakerState::HalfOpen;
            self.consecutive_successes = 0;
        }
        !matches!(self.state, BreakerState::Open)
    }

    /// Records a successful call.
    pub fn record_success(&mut self) {
        match self.state {
            BreakerState::Closed => {
                self.consecutive_failures = 0;
            }
            BreakerState::HalfOpen => {
                self.consecutive_successes = self.consecutive_successes.saturating_add(1);
                if self.consecutive_successes >= self.success_threshold {
                    self.state = BreakerState::Closed;
                    self.consecutive_failures = 0;
                    self.consecutive_successes = 0;
                }
            }
            BreakerState::Open => {}
        }
    }

    /// Records a failed call at `now_ns`.
    pub fn record_failure(&mut self, now_ns: u64) {
        match self.state {
            BreakerState::Closed => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= self.failure_threshold {
                    self.state = BreakerState::Open;
                    self.opened_at_ns = now_ns;
                    self.consecutive_failures = 0;
                    self.consecutive_successes = 0;
                }
            }
            BreakerState::HalfOpen => {
                self.state = BreakerState::Open;
                self.opened_at_ns = now_ns;
                self.consecutive_failures = 0;
                self.consecutive_successes = 0;
            }
            BreakerState::Open => {}
        }
    }

    /// Resets the breaker back to [`BreakerState::Closed`] with zeroed counters.
    pub fn reset(&mut self) {
        self.state = BreakerState::Closed;
        self.consecutive_failures = 0;
        self.consecutive_successes = 0;
        self.opened_at_ns = 0;
    }
}
