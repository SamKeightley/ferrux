//! Deterministic hardware/software watchdog timer state machine for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementation of
//! Linux `/dev/watchdog` semantics:
//! - Exclusive `open` / `close` (`EBUSY` on double open), supporting `nowayout`
//!   and magic-close (`'V'`).
//! - `keepalive` ping, `set_timeout`, `set_pretimeout`, and `advance_time`
//!   returning [`WatchdogEvent::Clear`], [`WatchdogEvent::Pretimeout`], or
//!   [`WatchdogEvent::BarkReset`].
//! - `WDIOF_*` status and bootstatus flags matching `include/uapi/linux/watchdog.h`.
//! - Canonical [`DeterministicHasher`] state hashing via [`Watchdog::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

/// Magic byte written to `/dev/watchdog` to arm a clean close (`'V'`).
pub const MAGIC_CLOSE_BYTE: u8 = b'V';

/// Linux `WDIOF_OVERHEAT`: reset due to CPU overheat.
pub const WDIOF_OVERHEAT: u32 = 0x0001;
/// Linux `WDIOF_FANFAULT`: fan failed.
pub const WDIOF_FANFAULT: u32 = 0x0002;
/// Linux `WDIOF_EXTERN1`: external relay 1.
pub const WDIOF_EXTERN1: u32 = 0x0004;
/// Linux `WDIOF_EXTERN2`: external relay 2.
pub const WDIOF_EXTERN2: u32 = 0x0008;
/// Linux `WDIOF_POWERUNDER`: power bad/power fault.
pub const WDIOF_POWERUNDER: u32 = 0x0010;
/// Linux `WDIOF_CARDRESET`: card previously reset the CPU.
pub const WDIOF_CARDRESET: u32 = 0x0020;
/// Linux `WDIOF_POWEROVER`: power over voltage.
pub const WDIOF_POWEROVER: u32 = 0x0040;
/// Linux `WDIOF_SETTIMEOUT`: set timeout (in seconds/ns) supported.
pub const WDIOF_SETTIMEOUT: u32 = 0x0080;
/// Linux `WDIOF_MAGICCLOSE`: supports magic close char `'V'`.
pub const WDIOF_MAGICCLOSE: u32 = 0x0100;
/// Linux `WDIOF_PRETIMEOUT`: pretimeout (in seconds/ns) supported.
pub const WDIOF_PRETIMEOUT: u32 = 0x0200;
/// Linux `WDIOF_KEEPALIVEPING`: keep alive ping reply.
pub const WDIOF_KEEPALIVEPING: u32 = 0x8000;

/// Event returned by [`Watchdog::advance_time`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum WatchdogEvent {
    Clear,
    Pretimeout,
    BarkReset,
}

/// Static configuration parameters for a [`Watchdog`] instance.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct WatchdogConfig {
    pub min_timeout_ns: u64,
    pub max_timeout_ns: u64,
    pub default_timeout_ns: u64,
    pub nowayout: bool,
    pub supports_magic_close: bool,
}

impl WatchdogConfig {
    /// Validates timeout bounds.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.min_timeout_ns == 0 {
            return Err(Errno::Einval);
        }
        if self.min_timeout_ns > self.max_timeout_ns {
            return Err(Errno::Einval);
        }
        if self.default_timeout_ns < self.min_timeout_ns
            || self.default_timeout_ns > self.max_timeout_ns
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Deterministic watchdog timer state machine.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Watchdog {
    config: WatchdogConfig,
    is_open: bool,
    running: bool,
    magic_close_armed: bool,
    timeout_ns: u64,
    pretimeout_ns: u64,
    last_ping_ns: u64,
    pretimeout_fired: bool,
    bark_reset_fired: bool,
    status_flags: u32,
    boot_status: u32,
    unexpected_close_count: u64,
    bark_count: u64,
    ping_count: u64,
}

impl Watchdog {
    /// Creates a new stopped [`Watchdog`] after validating `config`.
    pub const fn new(config: WatchdogConfig) -> Result<Self, Errno> {
        if let Err(e) = config.validate() {
            return Err(e);
        }
        Ok(Self {
            config,
            is_open: false,
            running: false,
            magic_close_armed: false,
            timeout_ns: config.default_timeout_ns,
            pretimeout_ns: 0,
            last_ping_ns: 0,
            pretimeout_fired: false,
            bark_reset_fired: false,
            status_flags: 0,
            boot_status: 0,
            unexpected_close_count: 0,
            bark_count: 0,
            ping_count: 0,
        })
    }

    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.is_open
    }

    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.running
    }

    #[must_use]
    pub const fn magic_close_armed(&self) -> bool {
        self.magic_close_armed
    }

    #[must_use]
    pub const fn timeout_ns(&self) -> u64 {
        self.timeout_ns
    }

    #[must_use]
    pub const fn pretimeout_ns(&self) -> u64 {
        self.pretimeout_ns
    }

    #[must_use]
    pub const fn status_flags(&self) -> u32 {
        self.status_flags
    }

    #[must_use]
    pub const fn boot_status(&self) -> u32 {
        self.boot_status
    }

    #[must_use]
    pub const fn unexpected_close_count(&self) -> u64 {
        self.unexpected_close_count
    }

    #[must_use]
    pub const fn bark_count(&self) -> u64 {
        self.bark_count
    }

    #[must_use]
    pub const fn ping_count(&self) -> u64 {
        self.ping_count
    }

    /// Returns the remaining duration until bark reset at `now`, or `0` if stopped/expired.
    #[must_use]
    pub const fn time_left(&self, now: LogicalTick) -> u64 {
        if !self.running {
            return 0;
        }
        let elapsed = now.0.saturating_sub(self.last_ping_ns);
        self.timeout_ns.saturating_sub(elapsed)
    }

    /// Opens the watchdog exclusively and starts/re-arms the timer at `now`.
    ///
    /// Returns [`Errno::Ebusy`] if already open.
    pub fn open(&mut self, now: LogicalTick) -> Result<(), Errno> {
        if self.is_open {
            return Err(Errno::Ebusy);
        }
        self.is_open = true;
        self.running = true;
        self.magic_close_armed = false;
        self.last_ping_ns = now.0;
        self.pretimeout_fired = false;
        self.bark_reset_fired = false;
        Ok(())
    }

    /// Handles a write to `/dev/watchdog` at `now`.
    ///
    /// Any non-empty write pings keepalive. If `supports_magic_close` is enabled
    /// and `data` contains [`MAGIC_CLOSE_BYTE`] (`'V'`), magic-close is armed;
    /// otherwise any previously armed magic-close is cleared.
    pub fn write_bytes(&mut self, data: &[u8], now: LogicalTick) -> Result<(), Errno> {
        if !self.is_open {
            return Err(Errno::Ebadf);
        }
        if !data.is_empty() {
            if self.config.supports_magic_close {
                self.magic_close_armed = data.contains(&MAGIC_CLOSE_BYTE);
            } else {
                self.magic_close_armed = false;
            }
            self.keepalive(now)?;
        }
        Ok(())
    }

    /// Closes the watchdog descriptor (matching Linux `drivers/watchdog/watchdog_dev.c`).
    ///
    /// - Returns [`Errno::Ebadf`] if not currently open.
    /// - Returns `Ok(true)` (stopping the timer) when `nowayout == false` AND either
    ///   `!supports_magic_close` (`WDIOF_MAGICCLOSE` not required) or magic-close (`'V'`)
    ///   was armed by the last non-empty write.
    /// - Returns `Ok(false)` on unexpected close (when `supports_magic_close` is enabled
    ///   without `'V'`) or when `nowayout == true` (leaving the timer running and
    ///   incrementing `unexpected_close_count`).
    pub fn close(&mut self) -> Result<bool, Errno> {
        if !self.is_open {
            return Err(Errno::Ebadf);
        }
        self.is_open = false;
        let allow_stop =
            !self.config.nowayout && (!self.config.supports_magic_close || self.magic_close_armed);
        if allow_stop {
            self.running = false;
            self.magic_close_armed = false;
            self.pretimeout_fired = false;
            Ok(true)
        } else {
            self.magic_close_armed = false;
            self.unexpected_close_count = self.unexpected_close_count.saturating_add(1);
            Ok(false)
        }
    }

    /// Sends a keepalive ping (`WDIOC_KEEPALIVE`), resetting the timeout window at `now`.
    pub fn keepalive(&mut self, now: LogicalTick) -> Result<(), Errno> {
        if !self.running {
            return Err(Errno::Ebadf);
        }
        self.last_ping_ns = now.0;
        self.pretimeout_fired = false;
        self.status_flags |= WDIOF_KEEPALIVEPING;
        self.ping_count = self.ping_count.saturating_add(1);
        Ok(())
    }

    /// Sets the watchdog timeout (`WDIOC_SETTIMEOUT`) and resets the ping window at `now`.
    ///
    /// Rejects values outside `[min_timeout_ns, max_timeout_ns]` with [`Errno::Einval`].
    /// If the current `pretimeout_ns` would be `>= timeout_ns`, it is cleared to `0`.
    pub fn set_timeout(&mut self, timeout_ns: u64, now: LogicalTick) -> Result<(), Errno> {
        if timeout_ns < self.config.min_timeout_ns || timeout_ns > self.config.max_timeout_ns {
            return Err(Errno::Einval);
        }
        self.timeout_ns = timeout_ns;
        if self.pretimeout_ns >= timeout_ns {
            self.pretimeout_ns = 0;
        }
        self.last_ping_ns = now.0;
        self.pretimeout_fired = false;
        self.status_flags |= WDIOF_SETTIMEOUT;
        Ok(())
    }

    /// Sets the pretimeout window (`WDIOC_SETPRETIMEOUT`).
    ///
    /// `0` disables pretimeout. Non-zero values must be strictly less than `timeout_ns`,
    /// otherwise [`Errno::Einval`] is returned.
    pub fn set_pretimeout(&mut self, pretimeout_ns: u64) -> Result<(), Errno> {
        if pretimeout_ns != 0 && pretimeout_ns >= self.timeout_ns {
            return Err(Errno::Einval);
        }
        self.pretimeout_ns = pretimeout_ns;
        self.pretimeout_fired = false;
        if pretimeout_ns != 0 {
            self.status_flags |= WDIOF_PRETIMEOUT;
        }
        Ok(())
    }

    /// Advances the watchdog clock to `now` and returns the resulting event.
    pub fn advance_time(&mut self, now: LogicalTick) -> WatchdogEvent {
        if !self.running || self.bark_reset_fired {
            return WatchdogEvent::Clear;
        }
        let elapsed = now.0.saturating_sub(self.last_ping_ns);
        if elapsed >= self.timeout_ns {
            self.bark_reset_fired = true;
            self.running = false;
            self.boot_status |= WDIOF_CARDRESET;
            self.bark_count = self.bark_count.saturating_add(1);
            return WatchdogEvent::BarkReset;
        }
        if self.pretimeout_ns > 0 && !self.pretimeout_fired {
            let pre_at = self.timeout_ns.saturating_sub(self.pretimeout_ns);
            if elapsed >= pre_at {
                self.pretimeout_fired = true;
                return WatchdogEvent::Pretimeout;
            }
        }
        WatchdogEvent::Clear
    }

    /// Checks all internal invariants of this watchdog.
    pub const fn verify_invariants(&self) -> Result<(), Errno> {
        if let Err(e) = self.config.validate() {
            return Err(e);
        }
        if self.timeout_ns < self.config.min_timeout_ns
            || self.timeout_ns > self.config.max_timeout_ns
        {
            return Err(Errno::Einval);
        }
        if self.pretimeout_ns >= self.timeout_ns {
            return Err(Errno::Einval);
        }
        if self.bark_reset_fired && self.running {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the complete canonical state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.config.min_timeout_ns);
        hasher.write_u64(self.config.max_timeout_ns);
        hasher.write_u64(self.config.default_timeout_ns);
        hasher.write_u32(u32::from(self.config.nowayout));
        hasher.write_u32(u32::from(self.config.supports_magic_close));
        hasher.write_u32(u32::from(self.is_open));
        hasher.write_u32(u32::from(self.running));
        hasher.write_u32(u32::from(self.magic_close_armed));
        hasher.write_u64(self.timeout_ns);
        hasher.write_u64(self.pretimeout_ns);
        hasher.write_u64(self.last_ping_ns);
        hasher.write_u32(u32::from(self.pretimeout_fired));
        hasher.write_u32(u32::from(self.bark_reset_fired));
        hasher.write_u32(self.status_flags);
        hasher.write_u32(self.boot_status);
        hasher.write_u64(self.unexpected_close_count);
        hasher.write_u64(self.bark_count);
        hasher.write_u64(self.ping_count);
    }

    /// Returns a deterministic 64-bit digest of the complete canonical state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
