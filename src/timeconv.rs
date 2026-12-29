// SPDX-License-Identifier: GPL-2.0
//! Linux `time64_to_tm` from `kernel/time/timeconv.c`.

use crate::math::{div_s64_rem, div_u64_rem};

const SECS_PER_DAY: i32 = 86_400;
const SECS_PER_HOUR: i64 = 3_600;

/// Broken-down UTC time matching Linux `struct tm` fields used by `%pt`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tm {
    /// Seconds after the minute.
    pub tm_sec: i32,
    /// Minutes after the hour.
    pub tm_min: i32,
    /// Hours since midnight.
    pub tm_hour: i32,
    /// Day of the month.
    pub tm_mday: i32,
    /// Month, 0 through 11.
    pub tm_mon: i32,
    /// Years since 1900.
    pub tm_year: i64,
    /// Days since Sunday.
    pub tm_wday: i32,
    /// Days since January 1.
    pub tm_yday: i32,
}

/// Linux `time64_to_tm`.
#[must_use]
pub fn time64_to_tm(totalsecs: i64, offset: i32) -> Tm {
    let (mut days, remainder) = div_s64_rem(totalsecs, SECS_PER_DAY);
    let mut rem = i64::from(remainder) + i64::from(offset);
    while rem < 0 {
        rem += i64::from(SECS_PER_DAY);
        days -= 1;
    }
    while rem >= i64::from(SECS_PER_DAY) {
        rem -= i64::from(SECS_PER_DAY);
        days += 1;
    }

    let tm_hour = (rem / SECS_PER_HOUR) as i32;
    rem %= SECS_PER_HOUR;
    let tm_min = (rem / 60) as i32;
    let tm_sec = (rem % 60) as i32;

    let (_, mut tm_wday) = div_s64_rem(days + 4, 7);
    if tm_wday < 0 {
        tm_wday += 7;
    }

    let udays = (days as u64).wrapping_add(2_305_843_009_213_814_918);
    let u64tmp = 4 * udays + 3;
    let (century, u32tmp) = div_u64_rem(u64tmp, 146_097);
    let day_of_century = u32tmp / 4;

    let u32tmp = 4 * day_of_century + 3;
    let u64tmp = 2_939_745u64 * u64::from(u32tmp);
    let year_of_century = (u64tmp >> 32) as u32;
    let mut day_of_year = ((u64tmp as u32) / 2_939_745) / 4;

    let mut year = 100 * century + u64::from(year_of_century);
    let is_leap_year = if year_of_century != 0 {
        year_of_century.is_multiple_of(4)
    } else {
        century.is_multiple_of(4)
    };

    let u32tmp = 2_141 * day_of_year + 132_377;
    let mut month = u32tmp >> 16;
    let mut day = (u32tmp as u16) as u32 / 2_141;

    let is_jan_or_feb = day_of_year >= 306;
    year = year + u64::from(is_jan_or_feb) - 6_313_183_731_940_000;
    if is_jan_or_feb {
        month -= 12;
        day_of_year -= 306;
    } else {
        day_of_year += 31 + 28 + u32::from(is_leap_year);
    }
    day += 1;

    Tm {
        tm_sec,
        tm_min,
        tm_hour,
        tm_mday: day as i32,
        tm_mon: month as i32,
        tm_year: year as i64 - 1900,
        tm_wday,
        tm_yday: day_of_year as i32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time64_to_tm_matches_printf_kunit_stamps() {
        let tm = time64_to_tm(1_546_615_943, 0);
        assert_eq!(tm.tm_year, 119);
        assert_eq!(tm.tm_mon, 0);
        assert_eq!(tm.tm_mday, 4);
        assert_eq!(tm.tm_hour, 15);
        assert_eq!(tm.tm_min, 32);
        assert_eq!(tm.tm_sec, 23);

        let tm = time64_to_tm(-1, 0);
        assert_eq!(tm.tm_year, 69);
        assert_eq!(tm.tm_mon, 11);
        assert_eq!(tm.tm_mday, 31);
        assert_eq!(tm.tm_hour, 23);
        assert_eq!(tm.tm_min, 59);
        assert_eq!(tm.tm_sec, 59);
    }
}
