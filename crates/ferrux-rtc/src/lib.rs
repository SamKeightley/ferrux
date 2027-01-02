// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic Real-Time Clock (RTC) model for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`RtcTime`] with strict proleptic Gregorian calendar validation
//!   (including leap-year rules) and exact Unix epoch-seconds roundtrip
//!   conversion.
//! - [`Rtc`] device state supporting alarm programming (`set_alarm`,
//!   `read_alarm`, `enable_alarm`, `disable_alarm`) and Linux-compatible
//!   interrupt flags ([`RTC_AF`], [`RTC_UF`], [`RTC_PF`], [`RTC_IRQF`]).
//! - Deterministic [`Rtc::advance_secs`], [`Rtc::hash_state`], and
//!   [`Rtc::verify_invariants`] helpers for deterministic simulation testing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Seconds in a standard 24-hour day.
pub const SECS_PER_DAY: i64 = 86_400;
/// Minimum supported Gregorian year.
pub const RTC_MIN_YEAR: i32 = 1;
/// Maximum supported Gregorian year.
pub const RTC_MAX_YEAR: i32 = 9999;

/// Linux UAPI RTC interrupt flag: update-ended interrupt (`RTC_UF`).
pub const RTC_UF: u32 = 0x10;
/// Linux UAPI RTC interrupt flag: alarm interrupt (`RTC_AF`).
pub const RTC_AF: u32 = 0x20;
/// Linux UAPI RTC interrupt flag: periodic interrupt (`RTC_PF`).
pub const RTC_PF: u32 = 0x40;
/// Linux UAPI RTC interrupt flag: any interrupt pending (`RTC_IRQF`).
pub const RTC_IRQF: u32 = 0x80;

/// Minimum periodic interrupt frequency in Hz.
pub const RTC_MIN_PERIODIC_HZ: u32 = 2;
/// Default periodic interrupt frequency in Hz.
pub const RTC_DEFAULT_PERIODIC_HZ: u32 = 64;
/// Maximum periodic interrupt frequency in Hz.
pub const RTC_MAX_PERIODIC_HZ: u32 = 8192;

/// Calendar date and time representation for the RTC.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RtcTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub min: u8,
    pub sec: u8,
}

impl RtcTime {
    /// Unix epoch (`1970-01-01T00:00:00Z`).
    pub const EPOCH: Self = Self {
        year: 1970,
        month: 1,
        day: 1,
        hour: 0,
        min: 0,
        sec: 0,
    };

    /// Constructs a validated [`RtcTime`].
    pub const fn new(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        min: u8,
        sec: u8,
    ) -> Result<Self, Errno> {
        let t = Self {
            year,
            month,
            day,
            hour,
            min,
            sec,
        };
        t.validate()
    }

    /// Returns `true` if `year` is a leap year in the proleptic Gregorian calendar.
    #[must_use]
    pub const fn is_leap_year(year: i32) -> bool {
        let div4 = match year.checked_rem(4) {
            Some(r) => r == 0,
            None => false,
        };
        let div100 = match year.checked_rem(100) {
            Some(r) => r == 0,
            None => false,
        };
        let div400 = match year.checked_rem(400) {
            Some(r) => r == 0,
            None => false,
        };
        div4 && (!div100 || div400)
    }

    /// Returns the number of days in `(year, month)` for `month` in `1..=12`.
    #[must_use]
    pub const fn days_in_month(year: i32, month: u8) -> Option<u8> {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
            4 | 6 | 9 | 11 => Some(30),
            2 => Some(if Self::is_leap_year(year) { 29 } else { 28 }),
            _ => None,
        }
    }

    /// Validates all calendar and clock fields against the Gregorian calendar.
    pub const fn validate(self) -> Result<Self, Errno> {
        if self.year < RTC_MIN_YEAR || self.year > RTC_MAX_YEAR {
            return Err(Errno::Einval);
        }
        let max_day = match Self::days_in_month(self.year, self.month) {
            Some(d) => d,
            None => return Err(Errno::Einval),
        };
        if self.day == 0 || self.day > max_day {
            return Err(Errno::Einval);
        }
        if self.hour >= 24 || self.min >= 60 || self.sec >= 60 {
            return Err(Errno::Einval);
        }
        Ok(self)
    }

    /// Converts a valid [`RtcTime`] into signed seconds since `1970-01-01T00:00:00Z`.
    pub fn to_epoch_secs(self) -> Result<i64, Errno> {
        self.validate()?;
        let days = days_from_civil(self.year, self.month, self.day).ok_or(Errno::Eoverflow)?;
        let day_secs = days.checked_mul(SECS_PER_DAY).ok_or(Errno::Eoverflow)?;
        let hour_secs = i64::from(self.hour)
            .checked_mul(3600)
            .ok_or(Errno::Eoverflow)?;
        let min_secs = i64::from(self.min)
            .checked_mul(60)
            .ok_or(Errno::Eoverflow)?;
        day_secs
            .checked_add(hour_secs)
            .and_then(|v| v.checked_add(min_secs))
            .and_then(|v| v.checked_add(i64::from(self.sec)))
            .ok_or(Errno::Eoverflow)
    }

    /// Converts signed seconds since `1970-01-01T00:00:00Z` back into [`RtcTime`].
    pub fn from_epoch_secs(epoch_secs: i64) -> Result<Self, Errno> {
        let days = epoch_secs.div_euclid(SECS_PER_DAY);
        let sod = epoch_secs.rem_euclid(SECS_PER_DAY);
        let (year, month, day) = civil_from_days(days).ok_or(Errno::Eoverflow)?;
        let hour_i64 = sod.checked_div(3600).ok_or(Errno::Einval)?;
        let rem = sod.checked_rem(3600).ok_or(Errno::Einval)?;
        let min_i64 = rem.checked_div(60).ok_or(Errno::Einval)?;
        let sec_i64 = rem.checked_rem(60).ok_or(Errno::Einval)?;

        let hour = u8::try_from(hour_i64).map_err(|_| Errno::Eoverflow)?;
        let min = u8::try_from(min_i64).map_err(|_| Errno::Eoverflow)?;
        let sec = u8::try_from(sec_i64).map_err(|_| Errno::Eoverflow)?;
        Self::new(year, month, day, hour, min, sec)
    }
}

/// Howard Hinnant's exact civil-date to days-since-1970-01-01 conversion.
fn days_from_civil(year: i32, month: u8, day: u8) -> Option<i64> {
    let adjust = if month <= 2 { 1i64 } else { 0i64 };
    let y = i64::from(year).checked_sub(adjust)?;
    let era = y.div_euclid(400);
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let mp = if month > 2 {
        i64::from(month).checked_sub(3)?
    } else {
        i64::from(month).checked_add(9)?
    };
    let doy = mp
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(i64::from(day))?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe.checked_div(4)?)?
        .checked_sub(yoe.checked_div(100)?)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Howard Hinnant's exact days-since-1970-01-01 to civil-date conversion.
fn civil_from_days(z: i64) -> Option<(i32, u8, u8)> {
    let z = z.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.checked_sub(era.checked_mul(146_097)?)?;
    let yoe = doe
        .checked_sub(doe.checked_div(1460)?)?
        .checked_add(doe.checked_div(36_524)?)?
        .checked_sub(doe.checked_div(146_096)?)?
        .checked_div(365)?;
    let y = yoe.checked_add(era.checked_mul(400)?)?;
    let doy = doe.checked_sub(
        yoe.checked_mul(365)?
            .checked_add(yoe.checked_div(4)?)?
            .checked_sub(yoe.checked_div(100)?)?,
    )?;
    let mp = doy.checked_mul(5)?.checked_add(2)?.checked_div(153)?;
    let d = doy
        .checked_sub(mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?)?
        .checked_add(1)?;
    let m = if mp < 10 {
        mp.checked_add(3)?
    } else {
        mp.checked_sub(9)?
    };
    let year_i64 = if m <= 2 { y.checked_add(1)? } else { y };
    let year = i32::try_from(year_i64).ok()?;
    let month = u8::try_from(m).ok()?;
    let day = u8::try_from(d).ok()?;
    Some((year, month, day))
}

/// Deterministic Real-Time Clock (RTC) device model.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Rtc {
    current_epoch_secs: i64,
    alarm_epoch_secs: Option<i64>,
    alarm_enabled: bool,
    update_enabled: bool,
    periodic_enabled: bool,
    periodic_rate_hz: u32,
    pending_irq: u32,
}

impl Default for Rtc {
    fn default() -> Self {
        Self {
            current_epoch_secs: 0,
            alarm_epoch_secs: None,
            alarm_enabled: false,
            update_enabled: false,
            periodic_enabled: false,
            periodic_rate_hz: RTC_DEFAULT_PERIODIC_HZ,
            pending_irq: 0,
        }
    }
}

impl Rtc {
    /// Initializes a new [`Rtc`] set to `initial`.
    pub fn new(initial: RtcTime) -> Result<Self, Errno> {
        let secs = initial.to_epoch_secs()?;
        Ok(Self {
            current_epoch_secs: secs,
            ..Self::default()
        })
    }

    /// Reads the current RTC calendar time.
    pub fn read_time(&self) -> Result<RtcTime, Errno> {
        RtcTime::from_epoch_secs(self.current_epoch_secs)
    }

    /// Sets the current RTC calendar time.
    pub fn set_time(&mut self, time: RtcTime) -> Result<(), Errno> {
        self.current_epoch_secs = time.to_epoch_secs()?;
        Ok(())
    }

    /// Returns the current raw signed Unix epoch seconds.
    #[must_use]
    pub const fn epoch_secs(&self) -> i64 {
        self.current_epoch_secs
    }

    /// Programs the RTC alarm timestamp.
    pub fn set_alarm(&mut self, alarm: RtcTime) -> Result<(), Errno> {
        self.alarm_epoch_secs = Some(alarm.to_epoch_secs()?);
        Ok(())
    }

    /// Reads the currently programmed RTC alarm, if any.
    pub fn read_alarm(&self) -> Result<Option<RtcTime>, Errno> {
        match self.alarm_epoch_secs {
            None => Ok(None),
            Some(secs) => RtcTime::from_epoch_secs(secs).map(Some),
        }
    }

    /// Enables alarm interrupt generation (`RTC_AF`). Requires an alarm to be set.
    pub fn enable_alarm(&mut self) -> Result<(), Errno> {
        if self.alarm_epoch_secs.is_none() {
            return Err(Errno::Einval);
        }
        self.alarm_enabled = true;
        Ok(())
    }

    /// Disables alarm interrupt generation (`RTC_AF`).
    pub fn disable_alarm(&mut self) {
        self.alarm_enabled = false;
    }

    /// Returns whether alarm interrupts are enabled.
    #[must_use]
    pub const fn alarm_enabled(&self) -> bool {
        self.alarm_enabled
    }

    /// Enables or disables update-ended interrupts (`RTC_UF`).
    pub fn set_update_irq_enabled(&mut self, enabled: bool) {
        self.update_enabled = enabled;
    }

    /// Enables or disables periodic interrupts (`RTC_PF`).
    pub fn set_periodic_irq_enabled(&mut self, enabled: bool) {
        self.periodic_enabled = enabled;
    }

    /// Sets the periodic interrupt rate (must be a power of two in `2..=8192` Hz).
    pub fn set_periodic_rate_hz(&mut self, hz: u32) -> Result<(), Errno> {
        if !(RTC_MIN_PERIODIC_HZ..=RTC_MAX_PERIODIC_HZ).contains(&hz) || !hz.is_power_of_two() {
            return Err(Errno::Einval);
        }
        self.periodic_rate_hz = hz;
        Ok(())
    }

    /// Returns the configured periodic interrupt rate in Hz.
    #[must_use]
    pub const fn periodic_rate_hz(&self) -> u32 {
        self.periodic_rate_hz
    }

    /// Returns the currently pending interrupt flag bitmask without clearing it.
    #[must_use]
    pub const fn pending_flags(&self) -> u32 {
        self.pending_irq
    }

    /// Reads and clears all pending interrupt flags.
    pub fn take_irq_flags(&mut self) -> u32 {
        let flags = self.pending_irq;
        self.pending_irq = 0;
        flags
    }

    /// Deterministically advances the RTC by `secs` seconds and returns newly raised flags.
    pub fn advance_secs(&mut self, secs: u64) -> Result<u32, Errno> {
        let delta = i64::try_from(secs).map_err(|_| Errno::Eoverflow)?;
        let old = self.current_epoch_secs;
        let new = old.checked_add(delta).ok_or(Errno::Eoverflow)?;
        // Ensure target timestamp remains within representable Gregorian bounds.
        let _ = RtcTime::from_epoch_secs(new)?;
        self.current_epoch_secs = new;

        let mut raised: u32 = 0;
        if secs > 0 {
            if self.update_enabled {
                raised |= RTC_UF;
            }
            if self.periodic_enabled {
                raised |= RTC_PF;
            }
            if self.alarm_enabled
                && let Some(alarm) = self.alarm_epoch_secs
                && old < alarm
                && new >= alarm
            {
                raised |= RTC_AF;
            }
        }
        if raised != 0 {
            raised |= RTC_IRQF;
            self.pending_irq |= raised;
        }
        Ok(raised)
    }

    /// Verifies internal RTC invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.read_time().is_err() {
            return false;
        }
        if let Some(a) = self.alarm_epoch_secs
            && RtcTime::from_epoch_secs(a).is_err()
        {
            return false;
        }
        if !(RTC_MIN_PERIODIC_HZ..=RTC_MAX_PERIODIC_HZ).contains(&self.periodic_rate_hz)
            || !self.periodic_rate_hz.is_power_of_two()
        {
            return false;
        }
        let known = RTC_AF | RTC_UF | RTC_PF | RTC_IRQF;
        (self.pending_irq & !known) == 0
    }

    /// Computes a deterministic 64-bit FNV-1a state digest of the RTC.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(
            self.current_epoch_secs
                .to_ne_bytes()
                .iter()
                .fold(0u64, |acc, &b| acc.wrapping_shl(8) | u64::from(b)),
        );
        match self.alarm_epoch_secs {
            None => hasher.write_u32(0),
            Some(a) => {
                hasher.write_u32(1);
                hasher.write_u64(
                    a.to_ne_bytes()
                        .iter()
                        .fold(0u64, |acc, &b| acc.wrapping_shl(8) | u64::from(b)),
                );
            }
        }
        hasher.write_u32(u32::from(self.alarm_enabled));
        hasher.write_u32(u32::from(self.update_enabled));
        hasher.write_u32(u32::from(self.periodic_enabled));
        hasher.write_u32(self.periodic_rate_hz);
        hasher.write_u32(self.pending_irq);
        hasher.finish()
    }
}
