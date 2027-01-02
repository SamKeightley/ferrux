// SPDX-License-Identifier: GPL-2.0-only
//! Kernel `vsscanf` matching Linux `lib/vsprintf.c`.

use crate::ctype::{isdigit, isodigit, isspace, isxdigit, tolower};
use crate::string::skip_spaces;

/// One `vsscanf` destination.
#[derive(Debug)]
pub enum ScanArg<'a> {
    Char(&'a mut [u8]),
    Str(&'a mut [u8]),
    I8(&'a mut i8),
    U8(&'a mut u8),
    I16(&'a mut i16),
    U16(&'a mut u16),
    I32(&'a mut i32),
    U32(&'a mut u32),
    I64(&'a mut i64),
    U64(&'a mut u64),
    Skip,
    Count(&'a mut i32),
}

/// Linux `vsscanf`. Returns the number of assigned conversions.
pub fn vsscanf(buf: &[u8], fmt: &[u8], args: &mut [ScanArg<'_>]) -> usize {
    let mut str = 0usize;
    let mut fi = 0usize;
    let mut arg = 0usize;
    let mut num = 0usize;

    while at(fmt, fi) != 0 {
        if isspace(at(fmt, fi)) {
            fi += 1;
            fi += skip_from(fmt, fi);
            str += skip_from(buf, str);
        }
        if at(fmt, fi) != b'%' && at(fmt, fi) != 0 {
            if at(fmt, fi) != at(buf, str) {
                break;
            }
            fi += 1;
            str += 1;
            continue;
        }
        if at(fmt, fi) == 0 {
            break;
        }
        fi += 1;

        if at(fmt, fi) == b'*' {
            if at(buf, str) == 0 {
                break;
            }
            fi += 1;
            while at(fmt, fi) != 0 && !isspace(at(fmt, fi)) && at(fmt, fi) != b'%' {
                if at(fmt, fi) == b'[' {
                    return num;
                }
                fi += 1;
            }
            while at(buf, str) != 0 && !isspace(at(buf, str)) {
                str += 1;
            }
            continue;
        }

        let mut field_width = -1i32;
        if isdigit(at(fmt, fi)) {
            field_width = skip_atoi(fmt, &mut fi);
            if field_width <= 0 {
                break;
            }
        }

        let mut qualifier = 0u8;
        let q = at(fmt, fi);
        if q == b'h' || tolower(q) == b'l' || q == b'z' {
            qualifier = q;
            fi += 1;
            if qualifier == at(fmt, fi) {
                if qualifier == b'h' {
                    qualifier = b'H';
                    fi += 1;
                } else if qualifier == b'l' {
                    qualifier = b'L';
                    fi += 1;
                }
            }
        }

        if at(fmt, fi) == 0 {
            break;
        }

        if at(fmt, fi) == b'n' {
            if let Some(ScanArg::Count(dst)) = args.get_mut(arg) {
                **dst = str as i32;
            }
            arg += 1;
            fi += 1;
            continue;
        }

        if at(buf, str) == 0 {
            break;
        }

        let conv = at(fmt, fi);
        fi += 1;
        match conv {
            b'c' => {
                let width = if field_width == -1 { 1 } else { field_width };
                if let Some(ScanArg::Char(dst)) = args.get_mut(arg) {
                    let mut n = 0i32;
                    let mut out = 0usize;
                    while n < width && at(buf, str) != 0 {
                        if out < dst.len() {
                            dst[out] = at(buf, str);
                            out += 1;
                        }
                        str += 1;
                        n += 1;
                    }
                } else {
                    let mut n = 0i32;
                    while n < width && at(buf, str) != 0 {
                        str += 1;
                        n += 1;
                    }
                }
                arg += 1;
                num += 1;
            }
            b's' => {
                let mut width = if field_width == -1 {
                    i16::MAX as i32
                } else {
                    field_width
                };
                str += skip_from(buf, str);
                if let Some(ScanArg::Str(dst)) = args.get_mut(arg) {
                    let mut out = 0usize;
                    while at(buf, str) != 0 && !isspace(at(buf, str)) && width > 0 {
                        if out + 1 < dst.len() {
                            dst[out] = at(buf, str);
                            out += 1;
                        }
                        str += 1;
                        width -= 1;
                    }
                    if out < dst.len() {
                        dst[out] = 0;
                    }
                } else {
                    while at(buf, str) != 0 && !isspace(at(buf, str)) && width > 0 {
                        str += 1;
                        width -= 1;
                    }
                }
                arg += 1;
                num += 1;
            }
            b'[' => {
                if field_width == -1 {
                    return num;
                }
                let negate = at(fmt, fi) == b'^';
                if negate {
                    fi += 1;
                }
                let mut set = [false; 256];
                let mut len = 0usize;
                while at(fmt, fi) != 0 && at(fmt, fi) != b']' {
                    set[at(fmt, fi) as usize] = true;
                    fi += 1;
                    len += 1;
                }
                if at(fmt, fi) == 0 || len == 0 {
                    return num;
                }
                fi += 1;
                if negate {
                    for bit in set.iter_mut() {
                        *bit = !*bit;
                    }
                    set[0] = false;
                }
                if !set[at(buf, str) as usize] {
                    return num;
                }
                let mut width = field_width;
                if let Some(ScanArg::Str(dst)) = args.get_mut(arg) {
                    let mut out = 0usize;
                    while set[at(buf, str) as usize] && width > 0 {
                        if out + 1 < dst.len() {
                            dst[out] = at(buf, str);
                            out += 1;
                        }
                        str += 1;
                        width -= 1;
                    }
                    if out < dst.len() {
                        dst[out] = 0;
                    }
                } else {
                    while set[at(buf, str) as usize] && width > 0 {
                        str += 1;
                        width -= 1;
                    }
                }
                arg += 1;
                num += 1;
            }
            b'%' => {
                if at(buf, str) != b'%' {
                    return num;
                }
                str += 1;
            }
            b'o' | b'x' | b'X' | b'i' | b'd' | b'u' => {
                let mut base = 10u32;
                let mut is_sign = false;
                match conv {
                    b'o' => base = 8,
                    b'x' | b'X' => base = 16,
                    b'i' => {
                        base = 0;
                        is_sign = true;
                    }
                    b'd' => is_sign = true,
                    _ => {}
                }
                str += skip_from(buf, str);
                let mut digit = at(buf, str);
                if is_sign && digit == b'-' {
                    if field_width == 1 {
                        break;
                    }
                    digit = at(buf, str + 1);
                }
                if digit == 0
                    || (base == 16 && !isxdigit(digit))
                    || (base == 10 && !isdigit(digit))
                    || (base == 8 && !isodigit(digit))
                    || (base == 0 && !isdigit(digit))
                {
                    break;
                }
                let max_chars = if field_width >= 0 {
                    field_width as usize
                } else {
                    i32::MAX as usize
                };
                let (value, next) = if is_sign {
                    let (v, n) = simple_strntoll(buf, str, base, max_chars);
                    (v as u64, n)
                } else {
                    simple_strntoull(buf, str, base, max_chars)
                };
                store_number(args.get_mut(arg), qualifier, is_sign, value);
                arg += 1;
                num += 1;
                str = next;
            }
            _ => return num,
        }
    }
    num
}

fn store_number(arg: Option<&mut ScanArg<'_>>, qualifier: u8, signed: bool, value: u64) {
    match (arg, qualifier, signed) {
        (Some(ScanArg::I8(dst)), b'H', true) => **dst = value as i8,
        (Some(ScanArg::U8(dst)), b'H', false) => **dst = value as u8,
        (Some(ScanArg::I16(dst)), b'h', true) => **dst = value as i16,
        (Some(ScanArg::U16(dst)), b'h', false) => **dst = value as u16,
        (Some(ScanArg::I64(dst)), b'l' | b'L', true) => **dst = value as i64,
        (Some(ScanArg::U64(dst)), b'l' | b'L', false) => **dst = value,
        (Some(ScanArg::U64(dst)), b'z', _) => **dst = value,
        (Some(ScanArg::I32(dst)), 0, true) => **dst = value as i32,
        (Some(ScanArg::U32(dst)), 0, false) => **dst = value as u32,
        (Some(ScanArg::I64(dst)), _, true) => **dst = value as i64,
        (Some(ScanArg::U64(dst)), _, _) => **dst = value,
        (Some(ScanArg::I32(dst)), _, true) => **dst = value as i32,
        (Some(ScanArg::U32(dst)), _, false) => **dst = value as u32,
        _ => {}
    }
}

pub(crate) fn simple_strntoull(
    buf: &[u8],
    start: usize,
    mut base: u32,
    max_chars: usize,
) -> (u64, usize) {
    let (digit_at, base) = fixup_radix(buf, start, &mut base);
    let prefix = digit_at - start;
    if prefix < max_chars {
        let (value, consumed) = parse_integer(buf, digit_at, base, max_chars - prefix);
        (value, digit_at + consumed)
    } else {
        (0, start + max_chars)
    }
}

pub(crate) fn simple_strntoll(
    buf: &[u8],
    start: usize,
    base: u32,
    max_chars: usize,
) -> (i64, usize) {
    if at(buf, start) == b'-' && max_chars > 0 {
        let (value, next) = simple_strntoull(buf, start + 1, base, max_chars - 1);
        ((value as i64).wrapping_neg(), next)
    } else {
        let (value, next) = simple_strntoull(buf, start, base, max_chars);
        (value as i64, next)
    }
}

fn fixup_radix(buf: &[u8], start: usize, base: &mut u32) -> (usize, u32) {
    if *base == 0 {
        if at(buf, start) == b'0' {
            if tolower(at(buf, start + 1)) == b'x' && isxdigit(at(buf, start + 2)) {
                *base = 16;
            } else {
                *base = 8;
            }
        } else {
            *base = 10;
        }
    }
    let digit_at = if *base == 16 && at(buf, start) == b'0' && tolower(at(buf, start + 1)) == b'x' {
        start + 2
    } else {
        start
    };
    (digit_at, *base)
}

fn parse_integer(buf: &[u8], start: usize, base: u32, max_chars: usize) -> (u64, usize) {
    let mut res = 0u64;
    let mut rv = 0usize;
    while rv < max_chars {
        let c = at(buf, start + rv);
        let val = if isdigit(c) {
            u32::from(c - b'0')
        } else {
            let lc = tolower(c);
            if (b'a'..=b'f').contains(&lc) {
                u32::from(lc - b'a' + 10)
            } else {
                break;
            }
        };
        if val >= base {
            break;
        }
        if res & (!0u64 << 60) != 0 {
            match res
                .checked_mul(u64::from(base))
                .and_then(|v| v.checked_add(u64::from(val)))
            {
                Some(next) => res = next,
                None => res = u64::MAX,
            }
        } else {
            res = res * u64::from(base) + u64::from(val);
        }
        rv += 1;
    }
    (res, rv)
}

fn skip_atoi(fmt: &[u8], i: &mut usize) -> i32 {
    let mut n = 0i32;
    while isdigit(at(fmt, *i)) {
        n = n
            .saturating_mul(10)
            .saturating_add(i32::from(at(fmt, *i) - b'0'));
        *i += 1;
    }
    n
}

fn skip_from(s: &[u8], start: usize) -> usize {
    let rest = if start < s.len() { &s[start..] } else { &[] };
    skip_spaces(rest)
}

fn at(s: &[u8], i: usize) -> u8 {
    match s.get(i) {
        Some(0) | None => 0,
        Some(b) => *b,
    }
}

#[cfg(test)]
#[path = "vsscanf_tests.rs"]
mod tests;
