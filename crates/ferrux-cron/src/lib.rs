#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation 5-field POSIX cron expression parser,
//! matcher, and next-run calculator using fixed bitmasks and civil-date math.

use ferrux_types::Errno;

const SECS_PER_MIN: i64 = 60;
const SECS_PER_HOUR: i64 = 3_600;
const SECS_PER_DAY: i64 = 86_400;

/// Calendar date and minute-resolution time with weekday (`0 = Sun ..= 6 = Sat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateTime {
    /// Full proleptic Gregorian year.
    pub year: i32,
    /// Month (`1..=12`).
    pub month: u8,
    /// Day of month (`1..=31`).
    pub day: u8,
    /// Hour (`0..=23`).
    pub hour: u8,
    /// Minute (`0..=59`).
    pub minute: u8,
    /// Day of week (`0 = Sun ..= 6 = Sat`).
    pub weekday: u8,
}

impl DateTime {
    /// Converts Unix epoch seconds (truncated toward negative infinity to the
    /// containing minute) into a [`DateTime`].
    pub fn from_unix_secs(secs: i64) -> Self {
        let days = secs.div_euclid(SECS_PER_DAY);
        let secs_of_day = secs.rem_euclid(SECS_PER_DAY);
        let hour = u8::try_from(secs_of_day.checked_div(SECS_PER_HOUR).unwrap_or(0)).unwrap_or(0);
        let rem = secs_of_day.checked_rem(SECS_PER_HOUR).unwrap_or(0);
        let minute = u8::try_from(rem.checked_div(SECS_PER_MIN).unwrap_or(0)).unwrap_or(0);

        let (year, month, day) = civil_from_days(days);
        // 1970-01-01 (day 0) was Thursday (4).
        let weekday = u8::try_from(days.saturating_add(4).rem_euclid(7)).unwrap_or(0);

        Self {
            year,
            month,
            day,
            hour,
            minute,
            weekday,
        }
    }

    /// Validates date/time fields and converts to Unix epoch seconds at second `0`.
    ///
    /// Returns [`Errno::Einval`] if `month`, `day`, `hour`, or `minute` is out
    /// of range.
    pub fn to_unix_secs(&self) -> Result<i64, Errno> {
        if !(1..=12).contains(&self.month) || self.hour > 23 || self.minute > 59 {
            return Err(Errno::Einval);
        }
        let max_day = days_in_month(self.year, self.month);
        if self.day == 0 || self.day > max_day {
            return Err(Errno::Einval);
        }
        let days = days_from_civil(self.year, self.month, self.day);
        let day_secs = days.checked_mul(SECS_PER_DAY).ok_or(Errno::Einval)?;
        let hour_secs = i64::from(self.hour)
            .checked_mul(SECS_PER_HOUR)
            .ok_or(Errno::Einval)?;
        let min_secs = i64::from(self.minute)
            .checked_mul(SECS_PER_MIN)
            .ok_or(Errno::Einval)?;
        day_secs
            .checked_add(hour_secs)
            .and_then(|v| v.checked_add(min_secs))
            .ok_or(Errno::Einval)
    }
}

/// Compiled 5-field POSIX cron expression backed by fixed bitmasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CronExpr {
    minutes: u64,
    hours: u32,
    doms: u32,
    months: u16,
    dows: u8,
    dom_wildcard: bool,
    dow_wildcard: bool,
}

impl CronExpr {
    /// Parses a 5-field POSIX cron expression (`minute hour dom month dow`).
    ///
    /// Supports `*`, exact values, ranges `a-b`, comma-separated lists, and
    /// steps `*/n` / `a-b/n`. Allows `7` as Sunday in the day-of-week field.
    ///
    /// Returns [`Errno::Einval`] on wrong field count, out-of-range values,
    /// inverted ranges, or zero step.
    pub fn parse(s: &str) -> Result<Self, Errno> {
        let mut fields = s.split_ascii_whitespace();
        let f_min = fields.next().ok_or(Errno::Einval)?;
        let f_hour = fields.next().ok_or(Errno::Einval)?;
        let f_dom = fields.next().ok_or(Errno::Einval)?;
        let f_month = fields.next().ok_or(Errno::Einval)?;
        let f_dow = fields.next().ok_or(Errno::Einval)?;
        if fields.next().is_some() {
            return Err(Errno::Einval);
        }

        let (minutes, _) = parse_field(f_min.as_bytes(), 0, 59, false)?;
        let (hours_raw, _) = parse_field(f_hour.as_bytes(), 0, 23, false)?;
        let (doms_raw, dom_wildcard) = parse_field(f_dom.as_bytes(), 1, 31, false)?;
        let (months_raw, _) = parse_field(f_month.as_bytes(), 1, 12, false)?;
        let (dows_raw, dow_wildcard) = parse_field(f_dow.as_bytes(), 0, 6, true)?;

        Ok(Self {
            minutes,
            hours: u32::try_from(hours_raw).map_err(|_| Errno::Einval)?,
            doms: u32::try_from(doms_raw).map_err(|_| Errno::Einval)?,
            months: u16::try_from(months_raw).map_err(|_| Errno::Einval)?,
            dows: u8::try_from(dows_raw).map_err(|_| Errno::Einval)?,
            dom_wildcard,
            dow_wildcard,
        })
    }

    /// Returns `true` if `dt` matches this cron expression using standard
    /// POSIX DOM/DOW OR semantics when both fields are restricted.
    #[inline]
    pub const fn matches(&self, dt: &DateTime) -> bool {
        let min_ok = (self.minutes & (1_u64 << (dt.minute as u32))) != 0;
        let hour_ok = (self.hours & (1_u32 << (dt.hour as u32))) != 0;
        let month_ok = (self.months & (1_u16 << (dt.month as u32))) != 0;
        if !(min_ok && hour_ok && month_ok) {
            return false;
        }
        let dom_ok = (self.doms & (1_u32 << (dt.day as u32))) != 0;
        let dow_ok = (self.dows & (1_u8 << (dt.weekday as u32))) != 0;

        if !self.dom_wildcard && !self.dow_wildcard {
            dom_ok || dow_ok
        } else if !self.dom_wildcard {
            dom_ok
        } else if !self.dow_wildcard {
            dow_ok
        } else {
            true
        }
    }

    /// Finds the first matching [`DateTime`] strictly after `dt`, searching up
    /// to `max_years` years ahead.
    pub fn next_after(&self, dt: &DateTime, max_years: u16) -> Option<DateTime> {
        let max_year = dt.year.saturating_add(i32::from(max_years));
        let mut cur = DateTime {
            year: dt.year,
            month: dt.month,
            day: dt.day,
            hour: dt.hour,
            minute: dt.minute,
            weekday: dt.weekday,
        };
        advance_minute(&mut cur);

        while cur.year <= max_year {
            if (self.months & (1_u16 << u32::from(cur.month))) == 0 {
                advance_month(&mut cur);
                continue;
            }
            let dom_ok = (self.doms & (1_u32 << u32::from(cur.day))) != 0;
            let dow_ok = (self.dows & (1_u8 << u32::from(cur.weekday))) != 0;
            let day_match = if !self.dom_wildcard && !self.dow_wildcard {
                dom_ok || dow_ok
            } else if !self.dom_wildcard {
                dom_ok
            } else if !self.dow_wildcard {
                dow_ok
            } else {
                true
            };
            if !day_match {
                advance_day(&mut cur);
                continue;
            }
            if (self.hours & (1_u32 << u32::from(cur.hour))) == 0 {
                advance_hour(&mut cur);
                continue;
            }
            if (self.minutes & (1_u64 << u32::from(cur.minute))) == 0 {
                advance_minute(&mut cur);
                continue;
            }
            return Some(cur);
        }
        None
    }
}

fn parse_field(
    field: &[u8],
    min: u8,
    max: u8,
    allow_seven_as_zero: bool,
) -> Result<(u64, bool), Errno> {
    if field.is_empty() {
        return Err(Errno::Einval);
    }
    let is_wildcard = field == b"*";
    let mut mask = 0_u64;
    let hi_limit = if allow_seven_as_zero { 7 } else { max };

    for part in field.split(|&b| b == b',') {
        if part.is_empty() {
            return Err(Errno::Einval);
        }
        let mut slash_iter = part.split(|&b| b == b'/');
        let range_part = slash_iter.next().ok_or(Errno::Einval)?;
        let step = if let Some(step_bytes) = slash_iter.next() {
            if slash_iter.next().is_some() {
                return Err(Errno::Einval);
            }
            let s = parse_u8(step_bytes)?;
            if s == 0 {
                return Err(Errno::Einval);
            }
            s
        } else {
            1
        };
        let has_step = part.contains(&b'/');

        let (lo, hi) = if range_part == b"*" {
            (min, hi_limit)
        } else if let Some(dash_pos) = range_part.iter().position(|&b| b == b'-') {
            let a_bytes = range_part.get(..dash_pos).ok_or(Errno::Einval)?;
            let b_bytes = range_part
                .get(dash_pos.saturating_add(1)..)
                .ok_or(Errno::Einval)?;
            let a = parse_u8(a_bytes)?;
            let b = parse_u8(b_bytes)?;
            if a < min || b > hi_limit || a > b {
                return Err(Errno::Einval);
            }
            (a, b)
        } else {
            let a = parse_u8(range_part)?;
            if a < min || a > hi_limit {
                return Err(Errno::Einval);
            }
            if has_step { (a, hi_limit) } else { (a, a) }
        };

        let mut v = lo;
        while v <= hi {
            let bit_val = if allow_seven_as_zero && v == 7 { 0 } else { v };
            mask |= 1_u64 << u32::from(bit_val);
            match v.checked_add(step) {
                Some(next) => v = next,
                None => break,
            }
        }
    }

    Ok((mask, is_wildcard))
}

fn parse_u8(bytes: &[u8]) -> Result<u8, Errno> {
    if bytes.is_empty() {
        return Err(Errno::Einval);
    }
    let mut val = 0_u8;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = b.saturating_sub(b'0');
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(Errno::Einval)?;
    }
    Ok(val)
}

#[inline]
const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

#[inline]
const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's `days_from_civil` (days since 1970-01-01).
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year).saturating_sub(i64::from(month <= 2));
    let era = if y >= 0 {
        y.checked_div(400).unwrap_or(0)
    } else {
        y.saturating_sub(399).checked_div(400).unwrap_or(0)
    };
    let yoe = y.saturating_sub(era.saturating_mul(400));
    let m = i64::from(month);
    let m_adj = if m > 2 {
        m.saturating_sub(3)
    } else {
        m.saturating_add(9)
    };
    let doy = m_adj
        .saturating_mul(153)
        .saturating_add(2)
        .checked_div(5)
        .unwrap_or(0)
        .saturating_add(i64::from(day))
        .saturating_sub(1);
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe.checked_div(4).unwrap_or(0))
        .saturating_sub(yoe.checked_div(100).unwrap_or(0))
        .saturating_add(doy);
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

/// Howard Hinnant's `civil_from_days` (inverse of `days_from_civil`).
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days.saturating_add(719_468);
    let era = if z >= 0 {
        z.checked_div(146_097).unwrap_or(0)
    } else {
        z.saturating_sub(146_096).checked_div(146_097).unwrap_or(0)
    };
    let doe = z.saturating_sub(era.saturating_mul(146_097));
    let yoe = doe
        .saturating_sub(doe.checked_div(1_460).unwrap_or(0))
        .saturating_add(doe.checked_div(36_524).unwrap_or(0))
        .saturating_sub(doe.checked_div(146_096).unwrap_or(0))
        .checked_div(365)
        .unwrap_or(0);
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe.checked_div(4).unwrap_or(0))
            .saturating_sub(yoe.checked_div(100).unwrap_or(0)),
    );
    let mp = doy
        .saturating_mul(5)
        .saturating_add(2)
        .checked_div(153)
        .unwrap_or(0);
    let d = doy
        .saturating_sub(
            mp.saturating_mul(153)
                .saturating_add(2)
                .checked_div(5)
                .unwrap_or(0),
        )
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = i32::try_from(y.saturating_add(i64::from(m <= 2))).unwrap_or(0);
    let month = u8::try_from(m).unwrap_or(1);
    let day = u8::try_from(d).unwrap_or(1);
    (year, month, day)
}

fn recompute_weekday(dt: &mut DateTime) {
    let days = days_from_civil(dt.year, dt.month, dt.day);
    dt.weekday = u8::try_from(days.saturating_add(4).rem_euclid(7)).unwrap_or(0);
}

fn advance_minute(dt: &mut DateTime) {
    if dt.minute < 59 {
        dt.minute = dt.minute.saturating_add(1);
    } else {
        dt.minute = 0;
        advance_hour(dt);
    }
}

fn advance_hour(dt: &mut DateTime) {
    dt.minute = 0;
    if dt.hour < 23 {
        dt.hour = dt.hour.saturating_add(1);
    } else {
        advance_day(dt);
    }
}

fn advance_day(dt: &mut DateTime) {
    dt.hour = 0;
    dt.minute = 0;
    if dt.day < days_in_month(dt.year, dt.month) {
        dt.day = dt.day.saturating_add(1);
        dt.weekday = dt.weekday.saturating_add(1).checked_rem(7).unwrap_or(0);
    } else {
        advance_month(dt);
    }
}

fn advance_month(dt: &mut DateTime) {
    dt.hour = 0;
    dt.minute = 0;
    dt.day = 1;
    if dt.month < 12 {
        dt.month = dt.month.saturating_add(1);
    } else {
        dt.month = 1;
        dt.year = dt.year.saturating_add(1);
    }
    recompute_weekday(dt);
}
