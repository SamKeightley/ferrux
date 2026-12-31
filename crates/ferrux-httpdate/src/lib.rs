//! Deterministic, zero-allocation RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`)
//! parser, formatter, and Unix timestamp converter.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Exact byte length of an `IMF-fixdate` string (e.g. `Sun, 06 Nov 1994 08:49:37 GMT`).
pub const IMF_FIXDATE_LEN: usize = 29;

const WEEKDAYS: [&[u8; 3]; 7] = [
    b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat",
];

const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// Parsed UTC calendar date and time from an `IMF-fixdate` header value.
///
/// `weekday` uses `0 = Sun ..= 6 = Sat`, `month` uses `1..=12`, and `day` uses
/// `1..=31`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub weekday: u8,
}

const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u16, month: u8) -> u8 {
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

fn validate_date(date: HttpDate) -> Result<(), Errno> {
    let max_day = days_in_month(date.year, date.month);
    if max_day == 0 || date.day == 0 || date.day > max_day {
        return Err(Errno::Einval);
    }
    if date.hour > 23 || date.minute > 59 || date.second > 59 {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// Howard Hinnant's civil-to-days algorithm returning days since 1970-01-01.
fn days_from_civil(year: u16, month: u8, day: u8) -> i64 {
    let m = i64::from(month);
    let y = i64::from(year);
    let y_adj = if m <= 2 { y.wrapping_sub(1) } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let mp = if m > 2 {
        m.wrapping_sub(3)
    } else {
        m.wrapping_add(9)
    };
    let doy = 153i64
        .wrapping_mul(mp)
        .wrapping_add(2)
        .div_euclid(5)
        .wrapping_add(i64::from(day).wrapping_sub(1));
    let doe = yoe
        .wrapping_mul(365)
        .wrapping_add(yoe.div_euclid(4))
        .wrapping_sub(yoe.div_euclid(100))
        .wrapping_add(doy);
    era.wrapping_mul(146_097)
        .wrapping_add(doe)
        .wrapping_sub(719_468)
}

fn weekday_from_days(days: i64) -> u8 {
    // 1970-01-01 (days = 0) was Thursday (4).
    let w = days.wrapping_add(4).rem_euclid(7);
    w as u8
}

fn parse_digits_u16(bytes: &[u8]) -> Result<u16, Errno> {
    let mut val = 0u16;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = u16::from(b.wrapping_sub(b'0'));
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(Errno::Einval)?;
    }
    Ok(val)
}

fn parse_2_digits(bytes: &[u8], start: usize) -> Result<u8, Errno> {
    let end = start.checked_add(2).ok_or(Errno::Einval)?;
    let slice = bytes.get(start..end).ok_or(Errno::Einval)?;
    let v = parse_digits_u16(slice)?;
    u8::try_from(v).map_err(|_| Errno::Einval)
}

fn parse_weekday(s: &[u8]) -> Result<u8, Errno> {
    for (idx, name) in WEEKDAYS.iter().enumerate() {
        if s == name.as_slice() {
            return u8::try_from(idx).map_err(|_| Errno::Einval);
        }
    }
    Err(Errno::Einval)
}

fn parse_month(s: &[u8]) -> Result<u8, Errno> {
    for (idx, name) in MONTHS.iter().enumerate() {
        if s == name.as_slice() {
            return u8::try_from(idx.checked_add(1).ok_or(Errno::Einval)?)
                .map_err(|_| Errno::Einval);
        }
    }
    Err(Errno::Einval)
}

/// Strictly parses an exact 29-byte RFC 9110 `IMF-fixdate` string
/// (e.g. `Sun, 06 Nov 1994 08:49:37 GMT`).
///
/// Validates weekday/month names, Gregorian leap-year calendar bounds, time
/// ranges (`00..=23`, `00..=59`, `00..=59`), timezone literal `GMT`, and
/// verifies that the weekday matches the calendar date.
pub fn parse_imf_fixdate(input: &[u8]) -> Result<HttpDate, Errno> {
    if input.len() != IMF_FIXDATE_LEN {
        return Err(Errno::Einval);
    }

    if input.get(3..5) != Some(b", ")
        || input.get(7) != Some(&b' ')
        || input.get(11) != Some(&b' ')
        || input.get(16) != Some(&b' ')
        || input.get(19) != Some(&b':')
        || input.get(22) != Some(&b':')
        || input.get(25..29) != Some(b" GMT")
    {
        return Err(Errno::Einval);
    }

    let weekday = parse_weekday(input.get(0..3).ok_or(Errno::Einval)?)?;
    let day = parse_2_digits(input, 5)?;
    let month = parse_month(input.get(8..11).ok_or(Errno::Einval)?)?;
    let year = parse_digits_u16(input.get(12..16).ok_or(Errno::Einval)?)?;
    let hour = parse_2_digits(input, 17)?;
    let minute = parse_2_digits(input, 20)?;
    let second = parse_2_digits(input, 23)?;

    let date = HttpDate {
        year,
        month,
        day,
        hour,
        minute,
        second,
        weekday,
    };
    validate_date(date)?;

    let expected_wd = weekday_from_days(days_from_civil(year, month, day));
    if weekday != expected_wd {
        return Err(Errno::Einval);
    }

    Ok(date)
}

fn write_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) -> Result<(), Errno> {
    let end = pos.checked_add(src.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(*pos..end).ok_or(Errno::Enomem)?;
    dst.copy_from_slice(src);
    *pos = end;
    Ok(())
}

fn write_2_digits(out: &mut [u8], pos: &mut usize, val: u8) -> Result<(), Errno> {
    let tens = b'0'.wrapping_add(val / 10);
    let ones = b'0'.wrapping_add(val % 10);
    write_bytes(out, pos, &[tens, ones])
}

fn write_4_digits(out: &mut [u8], pos: &mut usize, val: u16) -> Result<(), Errno> {
    let d0 = b'0'.wrapping_add((val / 1000) as u8);
    let d1 = b'0'.wrapping_add(((val / 100) % 10) as u8);
    let d2 = b'0'.wrapping_add(((val / 10) % 10) as u8);
    let d3 = b'0'.wrapping_add((val % 10) as u8);
    write_bytes(out, pos, &[d0, d1, d2, d3])
}

/// Validates `date`, computes its Gregorian weekday, and writes the exact
/// 29-byte `IMF-fixdate` representation into `out`.
///
/// Returns `Errno::Einval` if the date/time is invalid or `year > 9999`, and
/// `Errno::Enomem` if `out.len() < 29`.
pub fn format_imf_fixdate(date: HttpDate, out: &mut [u8]) -> Result<usize, Errno> {
    if date.year > 9999 {
        return Err(Errno::Einval);
    }
    validate_date(date)?;
    if out.len() < IMF_FIXDATE_LEN {
        return Err(Errno::Enomem);
    }

    let wd_idx = usize::from(weekday_from_days(days_from_civil(
        date.year, date.month, date.day,
    )));
    let mo_idx = usize::from(date.month.checked_sub(1).ok_or(Errno::Einval)?);
    let wd = WEEKDAYS.get(wd_idx).ok_or(Errno::Einval)?;
    let mo = MONTHS.get(mo_idx).ok_or(Errno::Einval)?;

    let mut pos = 0usize;
    write_bytes(out, &mut pos, wd.as_slice())?;
    write_bytes(out, &mut pos, b", ")?;
    write_2_digits(out, &mut pos, date.day)?;
    write_bytes(out, &mut pos, b" ")?;
    write_bytes(out, &mut pos, mo.as_slice())?;
    write_bytes(out, &mut pos, b" ")?;
    write_4_digits(out, &mut pos, date.year)?;
    write_bytes(out, &mut pos, b" ")?;
    write_2_digits(out, &mut pos, date.hour)?;
    write_bytes(out, &mut pos, b":")?;
    write_2_digits(out, &mut pos, date.minute)?;
    write_bytes(out, &mut pos, b":")?;
    write_2_digits(out, &mut pos, date.second)?;
    write_bytes(out, &mut pos, b" GMT")?;
    Ok(pos)
}

/// Converts a validated `HttpDate` to Unix timestamp seconds since
/// `1970-01-01T00:00:00Z` using Howard Hinnant's civil-to-days algorithm.
pub fn to_unix_secs(date: HttpDate) -> Result<i64, Errno> {
    validate_date(date)?;
    let days = days_from_civil(date.year, date.month, date.day);
    let day_secs = days.checked_mul(86_400).ok_or(Errno::Einval)?;
    let tod = i64::from(date.hour)
        .wrapping_mul(3_600)
        .wrapping_add(i64::from(date.minute).wrapping_mul(60))
        .wrapping_add(i64::from(date.second));
    day_secs.checked_add(tod).ok_or(Errno::Einval)
}
