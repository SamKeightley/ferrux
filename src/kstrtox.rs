// SPDX-License-Identifier: GPL-2.0
//! Linux `lib/kstrtox.c` integer conversion.
//!
//! `kstrtoull` accepts an optional leading `+`, an optional trailing newline,
//! and base 0 autodetection. `kstrtoll` also accepts a leading `-`.
//! Narrower `kstrto*` parsers reuse those 64-bit parsers, then reject values
//! that do not fit in 32, 16, or 8 bits. `kstrtobool` matches a prefix:
//! `e/y/t/1`, `d/n/f/0`, or `on`/`off`. Overflow returns `ERANGE`. Parse
//! errors return `EINVAL`. The result is written only on success.
//! `kstrtoudec64` parses a scaled decimal: scale 3 turns `"123.45"` into
//! `123450`. Extra fractional digits are truncated. `kstrtodec64` also
//! accepts a leading `-`.

use crate::errno::Errno;

/// Linux `kstrtoull`.
pub fn kstrtoull(s: &[u8], base: u32) -> Result<u64, Errno> {
    let mut rest = s;
    if byte_at(rest, 0) == b'+' {
        rest = rest.get(1..).unwrap_or(&[]);
    }
    parse_u64(rest, base)
}

/// Linux `kstrtoll`.
pub fn kstrtoll(s: &[u8], base: u32) -> Result<i64, Errno> {
    if byte_at(s, 0) == b'-' {
        let tmp = parse_u64(s.get(1..).unwrap_or(&[]), base)?;
        // Linux rejects when `(long long)-tmp > 0`, so `-0` and `LLONG_MIN` pass.
        if tmp > (i64::MAX as u64) + 1 {
            return Err(Errno::Range);
        }
        Ok((tmp as i64).wrapping_neg())
    } else {
        let tmp = kstrtoull(s, base)?;
        if tmp > i64::MAX as u64 {
            return Err(Errno::Range);
        }
        Ok(tmp as i64)
    }
}

/// Linux `kstrtouint`.
pub fn kstrtouint(s: &[u8], base: u32) -> Result<u32, Errno> {
    let tmp = kstrtoull(s, base)?;
    if tmp > u64::from(u32::MAX) {
        return Err(Errno::Range);
    }
    Ok(tmp as u32)
}

/// Linux `kstrtoint`.
pub fn kstrtoint(s: &[u8], base: u32) -> Result<i32, Errno> {
    let tmp = kstrtoll(s, base)?;
    if tmp < i64::from(i32::MIN) || tmp > i64::from(i32::MAX) {
        return Err(Errno::Range);
    }
    Ok(tmp as i32)
}

/// Linux `kstrtou16`.
pub fn kstrtou16(s: &[u8], base: u32) -> Result<u16, Errno> {
    let tmp = kstrtoull(s, base)?;
    if tmp > u64::from(u16::MAX) {
        return Err(Errno::Range);
    }
    Ok(tmp as u16)
}

/// Linux `kstrtos16`.
pub fn kstrtos16(s: &[u8], base: u32) -> Result<i16, Errno> {
    let tmp = kstrtoll(s, base)?;
    if tmp < i64::from(i16::MIN) || tmp > i64::from(i16::MAX) {
        return Err(Errno::Range);
    }
    Ok(tmp as i16)
}

/// Linux `kstrtou8`.
pub fn kstrtou8(s: &[u8], base: u32) -> Result<u8, Errno> {
    let tmp = kstrtoull(s, base)?;
    if tmp > u64::from(u8::MAX) {
        return Err(Errno::Range);
    }
    Ok(tmp as u8)
}

/// Linux `kstrtos8`.
pub fn kstrtos8(s: &[u8], base: u32) -> Result<i8, Errno> {
    let tmp = kstrtoll(s, base)?;
    if tmp < i64::from(i8::MIN) || tmp > i64::from(i8::MAX) {
        return Err(Errno::Range);
    }
    Ok(tmp as i8)
}

/// Linux `kstrtobool`.
pub fn kstrtobool(s: &[u8]) -> Result<bool, Errno> {
    match byte_at(s, 0) {
        b'e' | b'E' | b'y' | b'Y' | b't' | b'T' | b'1' => Ok(true),
        b'd' | b'D' | b'n' | b'N' | b'f' | b'F' | b'0' => Ok(false),
        b'o' | b'O' => match byte_at(s, 1) {
            b'n' | b'N' => Ok(true),
            b'f' | b'F' => Ok(false),
            _ => Err(Errno::Inval),
        },
        _ => Err(Errno::Inval),
    }
}

/// Linux `kstrtoudec64`.
pub fn kstrtoudec64(s: &[u8], scale: u32) -> Result<u64, Errno> {
    let mut rest = s;
    if byte_at(rest, 0) == b'+' {
        rest = rest.get(1..).unwrap_or(&[]);
    }
    parse_udec64(rest, scale)
}

/// Linux `kstrtodec64`.
pub fn kstrtodec64(s: &[u8], scale: u32) -> Result<i64, Errno> {
    if byte_at(s, 0) == b'-' {
        let tmp = parse_udec64(s.get(1..).unwrap_or(&[]), scale)?;
        // Linux rejects when `(s64)-tmp > 0`, so `-0` and `LLONG_MIN` pass.
        if tmp > (i64::MAX as u64) + 1 {
            return Err(Errno::Range);
        }
        Ok((tmp as i64).wrapping_neg())
    } else {
        let tmp = kstrtoudec64(s, scale)?;
        if tmp > i64::MAX as u64 {
            return Err(Errno::Range);
        }
        Ok(tmp as i64)
    }
}

fn parse_udec64(s: &[u8], scale: u32) -> Result<u64, Errno> {
    let (mut result, rv_int) = parse_dec_digits(s, 0, u32::MAX, 0)?;
    let mut i = rv_int as usize;
    if byte_at(s, i) == b'.' {
        i += 1;
    }
    let (frac, rv_frac) = parse_dec_digits(s, i, scale, result)?;
    result = frac;
    i += rv_frac as usize;
    if rv_int == 0 && rv_frac == 0 && !byte_at(s, i).is_ascii_digit() {
        return Err(Errno::Inval);
    }
    while byte_at(s, i).is_ascii_digit() {
        i += 1;
    }
    if byte_at(s, i) == b'\n' {
        i += 1;
    }
    if byte_at(s, i) != 0 {
        return Err(Errno::Inval);
    }
    let pad = scale - rv_frac;
    if result != 0 {
        if pad > 19 {
            return Err(Errno::Range);
        }
        result = result.checked_mul(pow10(pad)).ok_or(Errno::Range)?;
    }
    Ok(result)
}

fn parse_dec_digits(
    s: &[u8],
    start: usize,
    max_chars: u32,
    init: u64,
) -> Result<(u64, u32), Errno> {
    let mut result = init;
    let mut consumed = 0u32;
    let mut i = start;
    while consumed < max_chars && i < s.len() && s[i] != 0 {
        if !s[i].is_ascii_digit() {
            break;
        }
        let val = u64::from(s[i] - b'0');
        result = result
            .checked_mul(10)
            .and_then(|v| v.checked_add(val))
            .ok_or(Errno::Range)?;
        i += 1;
        consumed += 1;
    }
    Ok((result, consumed))
}

fn pow10(exp: u32) -> u64 {
    let mut value = 1u64;
    let mut n = 0u32;
    while n < exp {
        value *= 10;
        n += 1;
    }
    value
}

fn parse_u64(s: &[u8], mut base: u32) -> Result<u64, Errno> {
    let (start, base) = fixup_radix(s, &mut base);
    let mut result = 0u64;
    let mut i = start;
    let mut digits = 0usize;
    while i < s.len() && s[i] != 0 {
        let Some(val) = digit_value(s[i]) else {
            break;
        };
        if val >= base {
            break;
        }
        result = result
            .checked_mul(u64::from(base))
            .and_then(|v| v.checked_add(u64::from(val)))
            .ok_or(Errno::Range)?;
        i += 1;
        digits += 1;
    }
    if digits == 0 {
        return Err(Errno::Inval);
    }
    if byte_at(s, i) == b'\n' {
        i += 1;
    }
    if byte_at(s, i) != 0 {
        return Err(Errno::Inval);
    }
    Ok(result)
}

fn fixup_radix(s: &[u8], base: &mut u32) -> (usize, u32) {
    if *base == 0 {
        if byte_at(s, 0) == b'0' {
            if ascii_tolower(byte_at(s, 1)) == b'x' && digit_value(byte_at(s, 2)).is_some() {
                *base = 16;
            } else {
                *base = 8;
            }
        } else {
            *base = 10;
        }
    }
    let start = if *base == 16 && byte_at(s, 0) == b'0' && ascii_tolower(byte_at(s, 1)) == b'x' {
        2
    } else {
        0
    };
    (start, *base)
}

fn digit_value(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some(u32::from(c - b'0')),
        b'a'..=b'f' => Some(u32::from(c - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(c - b'A' + 10)),
        _ => None,
    }
}

fn ascii_tolower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        c + (b'a' - b'A')
    } else {
        c
    }
}

fn byte_at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kstrtoull_parses_bases_and_rejects_junk() {
        assert_eq!(kstrtoull(b"42\0", 10).unwrap(), 42);
        assert_eq!(kstrtoull(b"+42\n\0", 10).unwrap(), 42);
        assert_eq!(kstrtoull(b"0x10\0", 0).unwrap(), 16);
        assert_eq!(kstrtoull(b"010\0", 0).unwrap(), 8);
        assert_eq!(kstrtoull(b"10\0", 0).unwrap(), 10);
        assert_eq!(kstrtoull(b"ff\0", 16).unwrap(), 255);
        assert_eq!(kstrtoull(b"-1\0", 10).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoull(b"12x\0", 10).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoull(b"\0", 10).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoull(b"0x\0", 0).unwrap_err(), Errno::Inval);
        assert_eq!(
            kstrtoull(b"18446744073709551616\0", 10).unwrap_err(),
            Errno::Range
        );
        assert_eq!(kstrtoull(b"18446744073709551615\0", 10).unwrap(), u64::MAX);
    }

    #[test]
    fn kstrtoll_accepts_sign_and_rejects_range() {
        assert_eq!(kstrtoll(b"42\0", 10).unwrap(), 42);
        assert_eq!(kstrtoll(b"+42\n\0", 10).unwrap(), 42);
        assert_eq!(kstrtoll(b"-42\0", 10).unwrap(), -42);
        assert_eq!(kstrtoll(b"-0\0", 10).unwrap(), 0);
        assert_eq!(kstrtoll(b"-0x10\0", 0).unwrap(), -16);
        assert_eq!(kstrtoll(b"9223372036854775807\0", 10).unwrap(), i64::MAX);
        assert_eq!(kstrtoll(b"-9223372036854775808\0", 10).unwrap(), i64::MIN);
        assert_eq!(
            kstrtoll(b"9223372036854775808\0", 10).unwrap_err(),
            Errno::Range
        );
        assert_eq!(
            kstrtoll(b"-9223372036854775809\0", 10).unwrap_err(),
            Errno::Range
        );
        assert_eq!(kstrtoll(b"-+1\0", 10).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoll(b"+-1\0", 10).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoll(b"--1\0", 10).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoll(b"-12x\0", 10).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoll(b"-\0", 10).unwrap_err(), Errno::Inval);
    }

    #[test]
    fn kstrtoint_rejects_values_outside_32_bits() {
        assert_eq!(kstrtouint(b"4294967295\0", 10).unwrap(), u32::MAX);
        assert_eq!(kstrtouint(b"+42\n\0", 10).unwrap(), 42);
        assert_eq!(kstrtouint(b"0xffffffff\0", 0).unwrap(), u32::MAX);
        assert_eq!(kstrtouint(b"4294967296\0", 10).unwrap_err(), Errno::Range);
        assert_eq!(kstrtouint(b"-1\0", 10).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoint(b"2147483647\0", 10).unwrap(), i32::MAX);
        assert_eq!(kstrtoint(b"-2147483648\0", 10).unwrap(), i32::MIN);
        assert_eq!(kstrtoint(b"-42\0", 10).unwrap(), -42);
        assert_eq!(kstrtoint(b"2147483648\0", 10).unwrap_err(), Errno::Range);
        assert_eq!(kstrtoint(b"-2147483649\0", 10).unwrap_err(), Errno::Range);
        assert_eq!(kstrtoint(b"12x\0", 10).unwrap_err(), Errno::Inval);
    }

    #[test]
    fn kstrto16_rejects_values_outside_16_bits() {
        assert_eq!(kstrtou16(b"65535\0", 10).unwrap(), u16::MAX);
        assert_eq!(kstrtou16(b"+42\n\0", 10).unwrap(), 42);
        assert_eq!(kstrtou16(b"0xffff\0", 0).unwrap(), u16::MAX);
        assert_eq!(kstrtou16(b"65536\0", 10).unwrap_err(), Errno::Range);
        assert_eq!(kstrtou16(b"-1\0", 10).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtos16(b"32767\0", 10).unwrap(), i16::MAX);
        assert_eq!(kstrtos16(b"-32768\0", 10).unwrap(), i16::MIN);
        assert_eq!(kstrtos16(b"-42\0", 10).unwrap(), -42);
        assert_eq!(kstrtos16(b"32768\0", 10).unwrap_err(), Errno::Range);
        assert_eq!(kstrtos16(b"-32769\0", 10).unwrap_err(), Errno::Range);
        assert_eq!(kstrtos16(b"12x\0", 10).unwrap_err(), Errno::Inval);
    }

    #[test]
    fn kstrto8_rejects_values_outside_8_bits() {
        assert_eq!(kstrtou8(b"255\0", 10).unwrap(), u8::MAX);
        assert_eq!(kstrtou8(b"+42\n\0", 10).unwrap(), 42);
        assert_eq!(kstrtou8(b"0xff\0", 0).unwrap(), u8::MAX);
        assert_eq!(kstrtou8(b"256\0", 10).unwrap_err(), Errno::Range);
        assert_eq!(kstrtou8(b"-1\0", 10).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtos8(b"127\0", 10).unwrap(), i8::MAX);
        assert_eq!(kstrtos8(b"-128\0", 10).unwrap(), i8::MIN);
        assert_eq!(kstrtos8(b"-42\0", 10).unwrap(), -42);
        assert_eq!(kstrtos8(b"128\0", 10).unwrap_err(), Errno::Range);
        assert_eq!(kstrtos8(b"-129\0", 10).unwrap_err(), Errno::Range);
        assert_eq!(kstrtos8(b"12x\0", 10).unwrap_err(), Errno::Inval);
    }

    #[test]
    fn kstrtobool_matches_linux_prefixes() {
        assert!(kstrtobool(b"yes\0").unwrap());
        assert!(kstrtobool(b"TRUE\0").unwrap());
        assert!(kstrtobool(b"enable\0").unwrap());
        assert!(kstrtobool(b"1\0").unwrap());
        assert!(kstrtobool(b"on\0").unwrap());
        assert!(kstrtobool(b"ON\0").unwrap());
        assert!(!kstrtobool(b"no\0").unwrap());
        assert!(!kstrtobool(b"false\0").unwrap());
        assert!(!kstrtobool(b"disable\0").unwrap());
        assert!(!kstrtobool(b"0\0").unwrap());
        assert!(!kstrtobool(b"off\0").unwrap());
        assert!(!kstrtobool(b"OFF\0").unwrap());
        assert_eq!(kstrtobool(b"o\0").unwrap_err(), Errno::Inval);
        assert_eq!(kstrtobool(b"maybe\0").unwrap_err(), Errno::Inval);
        assert_eq!(kstrtobool(b"\0").unwrap_err(), Errno::Inval);
        assert_eq!(kstrtobool(b" yes\0").unwrap_err(), Errno::Inval);
    }

    #[test]
    fn kstrtoudec64_scales_and_truncates() {
        assert_eq!(kstrtoudec64(b"1.5\0", 1).unwrap(), 15);
        assert_eq!(kstrtoudec64(b"1.234\0", 3).unwrap(), 1234);
        assert_eq!(kstrtoudec64(b"42\0", 3).unwrap(), 42000);
        assert_eq!(kstrtoudec64(b"123.\0", 2).unwrap(), 12300);
        assert_eq!(kstrtoudec64(b".5\0", 1).unwrap(), 5);
        assert_eq!(kstrtoudec64(b".5\0", 0).unwrap(), 0);
        assert_eq!(kstrtoudec64(b"1.2\0", 3).unwrap(), 1200);
        assert_eq!(kstrtoudec64(b"1.23456\0", 3).unwrap(), 1234);
        assert_eq!(kstrtoudec64(b"1.234\0", 0).unwrap(), 1);
        assert_eq!(kstrtoudec64(b"+1.5\n\0", 1).unwrap(), 15);
        assert_eq!(kstrtoudec64(b"1.\0", 0).unwrap(), 1);
        assert_eq!(
            kstrtoudec64(b"18446744073.709551615\0", 9).unwrap(),
            u64::MAX
        );
        assert_eq!(kstrtoudec64(b"0.00000000000000000001\0", 20).unwrap(), 1);
        assert_eq!(
            kstrtoudec64(b"0.0000000000000000000012345\0", 23).unwrap(),
            123
        );
        assert_eq!(kstrtoudec64(b"\0", 3).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoudec64(b".\0", 3).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoudec64(b"-1.5\0", 1).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoudec64(b"1.2x\0", 3).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtoudec64(b" 1.5\0", 1).unwrap_err(), Errno::Inval);
        assert_eq!(
            kstrtoudec64(b"18446744073710.551615\0", 6).unwrap_err(),
            Errno::Range
        );
        assert_eq!(kstrtoudec64(b"1.0\0", 21).unwrap_err(), Errno::Range);
        assert_eq!(kstrtoudec64(b"0.2\0", 20).unwrap_err(), Errno::Range);
        assert_eq!(kstrtoudec64(b"1\0", 20).unwrap_err(), Errno::Range);
    }

    #[test]
    fn kstrtodec64_accepts_sign_and_rejects_range() {
        assert_eq!(kstrtodec64(b"1.5\0", 1).unwrap(), 15);
        assert_eq!(kstrtodec64(b"-1.5\0", 1).unwrap(), -15);
        assert_eq!(kstrtodec64(b"-0\0", 1).unwrap(), 0);
        assert_eq!(kstrtodec64(b"-.5\0", 1).unwrap(), -5);
        assert_eq!(kstrtodec64(b"-1.23456\0", 3).unwrap(), -1234);
        assert_eq!(kstrtodec64(b"+1.5\n\0", 1).unwrap(), 15);
        assert_eq!(kstrtodec64(b"9223372036.854775807\0", 9).unwrap(), i64::MAX);
        assert_eq!(
            kstrtodec64(b"-9223372036.854775808\0", 9).unwrap(),
            i64::MIN
        );
        assert_eq!(kstrtodec64(b"-0.00000000000000000001\0", 20).unwrap(), -1);
        assert_eq!(kstrtodec64(b"\0", 3).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtodec64(b"-.\0", 3).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtodec64(b"-\0", 3).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtodec64(b"-+1.5\0", 1).unwrap_err(), Errno::Inval);
        assert_eq!(kstrtodec64(b"-1.2x\0", 3).unwrap_err(), Errno::Inval);
        assert_eq!(
            kstrtodec64(b"9223372036.854775808\0", 9).unwrap_err(),
            Errno::Range
        );
        assert_eq!(
            kstrtodec64(b"-9223372036.854775809\0", 9).unwrap_err(),
            Errno::Range
        );
        assert_eq!(kstrtodec64(b"0.1\0", 20).unwrap_err(), Errno::Range);
        assert_eq!(kstrtodec64(b"-0.1\0", 20).unwrap_err(), Errno::Range);
    }
}
