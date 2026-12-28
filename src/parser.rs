// SPDX-License-Identifier: GPL-2.0-only
//! Linux `lib/parser.c` option tokenizer.
//!
//! `match_token` walks a table of `token=arg` patterns. Conversions are `%s`,
//! `%d`, `%u`, `%o`, and `%x`, with an optional width and `%%` for a literal
//! percent. Captured arguments are index ranges into the input slice. The
//! table ends with a `pattern` of `None`, which always matches.
//! `match_int` parses a captured substring with `simple_strtol` base 0.
//! `match_uint` parses a captured substring with `kstrtouint` base 10.
//! `match_u64` parses a captured substring with `kstrtoull` base 0.
//! `match_octal` parses a captured substring with `simple_strtol` base 8.
//! `match_hex` parses a captured substring with `simple_strtol` base 16.
//! `match_wildcard` matches `*` and `?` wildcards.
//! `match_strlcpy` copies a captured substring into a sized buffer.

use crate::errno::Errno;
use crate::kstrtox::{kstrtouint, kstrtoull};
use crate::string::{strcmp, strlen, strncmp};

/// Linux `MAX_OPT_ARGS`.
pub const MAX_OPT_ARGS: usize = 3;

/// Linux `NUMBER_BUF_LEN` in `lib/parser.c`.
const NUMBER_BUF_LEN: usize = 24;

/// Linux `substring_t` as a half-open index range into the matched string.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Substring {
    /// Inclusive start index.
    pub from: usize,
    /// Exclusive end index.
    pub to: usize,
}

/// Linux `struct match_token`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MatchToken<'a> {
    /// Value returned when this pattern matches.
    pub token: i32,
    /// Pattern bytes, or `None` for the table terminator.
    pub pattern: Option<&'a [u8]>,
}

/// Linux `match_token`.
///
/// Returns the token of the first matching pattern. The terminator pattern
/// `None` always matches. A table with no terminator returns `0`.
#[must_use]
pub fn match_token(s: &[u8], table: &[MatchToken<'_>], args: &mut [Substring]) -> i32 {
    for entry in table {
        if match_one(s, entry.pattern, args) {
            return entry.token;
        }
    }
    0
}

/// Linux `match_int`.
///
/// Parses `arg` from `s` with `simple_strtol` base 0. Trailing bytes after the
/// number are ignored. A substring of 24 or more bytes returns `ERANGE`.
pub fn match_int(s: &[u8], arg: Substring) -> Result<i32, Errno> {
    match_number(s, arg, 0)
}

/// Linux `match_octal`.
///
/// Parses `arg` from `s` with `simple_strtol` base 8. Trailing bytes after the
/// number are ignored. A substring of 24 or more bytes returns `ERANGE`.
pub fn match_octal(s: &[u8], arg: Substring) -> Result<i32, Errno> {
    match_number(s, arg, 8)
}

/// Linux `match_hex`.
///
/// Parses `arg` from `s` with `simple_strtol` base 16. A leading `0x` is
/// skipped. Trailing bytes after the number are ignored. A substring of 24 or
/// more bytes returns `ERANGE`.
pub fn match_hex(s: &[u8], arg: Substring) -> Result<i32, Errno> {
    match_number(s, arg, 16)
}

/// Linux `match_wildcard`.
///
/// `*` matches zero or more bytes. `?` matches one byte. The comparison stops
/// at the first NUL or the slice end.
#[must_use]
pub fn match_wildcard(pattern: &[u8], s: &[u8]) -> bool {
    let mut si = 0usize;
    let mut pi = 0usize;
    let mut star = false;
    let mut star_s = 0usize;
    let mut star_p = 0usize;

    while byte_at(s, si) != 0 {
        match byte_at(pattern, pi) {
            b'?' => {
                si += 1;
                pi += 1;
            }
            b'*' => {
                star = true;
                star_s = si;
                pi += 1;
                if byte_at(pattern, pi) == 0 {
                    return true;
                }
                star_p = pi;
            }
            c => {
                if byte_at(s, si) == c {
                    si += 1;
                    pi += 1;
                } else if !star {
                    return false;
                } else {
                    star_s += 1;
                    si = star_s;
                    pi = star_p;
                }
            }
        }
    }

    while byte_at(pattern, pi) == b'*' {
        pi += 1;
    }
    byte_at(pattern, pi) == 0
}

/// Linux `match_uint`.
///
/// Parses `arg` from `s` with `kstrtouint` base 10. The whole substring must
/// be a decimal integer. A substring of 24 or more bytes returns `ERANGE`.
pub fn match_uint(s: &[u8], arg: Substring) -> Result<u32, Errno> {
    let mut buf = [0u8; NUMBER_BUF_LEN];
    if match_strlcpy(&mut buf, s, arg, NUMBER_BUF_LEN) >= NUMBER_BUF_LEN {
        return Err(Errno::Range);
    }
    kstrtouint(&buf, 10)
}

/// Linux `match_u64`.
///
/// Parses `arg` from `s` with `kstrtoull` base 0. The whole substring must
/// be an integer. A substring of 24 or more bytes returns `ERANGE`.
pub fn match_u64(s: &[u8], arg: Substring) -> Result<u64, Errno> {
    match_u64int(s, arg, 0)
}

fn match_u64int(s: &[u8], arg: Substring, base: u32) -> Result<u64, Errno> {
    let mut buf = [0u8; NUMBER_BUF_LEN];
    if match_strlcpy(&mut buf, s, arg, NUMBER_BUF_LEN) >= NUMBER_BUF_LEN {
        return Err(Errno::Range);
    }
    kstrtoull(&buf, base)
}

fn match_number(s: &[u8], arg: Substring, base: u32) -> Result<i32, Errno> {
    let mut buf = [0u8; NUMBER_BUF_LEN];
    if match_strlcpy(&mut buf, s, arg, NUMBER_BUF_LEN) >= NUMBER_BUF_LEN {
        return Err(Errno::Range);
    }
    let (val, end) = simple_strtol(&buf, 0, base);
    if end == 0 {
        return Err(Errno::Inval);
    }
    if val < i64::from(i32::MIN) || val > i64::from(i32::MAX) {
        return Err(Errno::Range);
    }
    Ok(val as i32)
}

/// Linux `match_strlcpy`.
///
/// Copies `arg` from `s` into `dest`, writing at most `size - 1` bytes plus a
/// trailing NUL. Returns the source substring length. `size == 0` writes
/// nothing. Writes are also bounded by `dest.len()`.
pub fn match_strlcpy(dest: &mut [u8], s: &[u8], arg: Substring, size: usize) -> usize {
    let ret = arg.to.saturating_sub(arg.from);
    if size == 0 || dest.is_empty() {
        return ret;
    }
    let copy_cap = size.min(dest.len()).saturating_sub(1);
    let len = ret.min(copy_cap);
    let mut i = 0usize;
    while i < len {
        dest[i] = byte_at(s, arg.from + i);
        i += 1;
    }
    if len < dest.len() {
        dest[len] = 0;
    }
    ret
}

fn simple_strtol(s: &[u8], start: usize, base: u32) -> (i64, usize) {
    if byte_at(s, start) == b'-' {
        let (val, end) = simple_strtoul(s, start + 1, base);
        ((val as i64).wrapping_neg(), end)
    } else {
        let (val, end) = simple_strtoul(s, start, base);
        (val as i64, end)
    }
}

fn match_one(s: &[u8], pattern: Option<&[u8]>, args: &mut [Substring]) -> bool {
    let Some(p) = pattern else {
        return true;
    };
    let mut si = 0usize;
    let mut pi = 0usize;
    let mut argc = 0usize;

    loop {
        let mut len: Option<usize> = None;
        let Some(meta) = find_percent(p, pi) else {
            return strcmp(&p[pi..], &s[si.min(s.len())..]) == 0;
        };

        if strncmp(&p[pi..], &s[si.min(s.len())..], meta - pi) != 0 {
            return false;
        }

        si += meta - pi;
        pi = meta + 1;

        if isdigit(byte_at(p, pi)) {
            let (width, next) = simple_strtoul(p, pi, 10);
            len = Some(width as usize);
            pi = next;
        } else if byte_at(p, pi) == b'%' {
            if byte_at(s, si) != b'%' {
                return false;
            }
            si += 1;
            pi += 1;
            continue;
        }

        if argc >= MAX_OPT_ARGS || argc >= args.len() {
            return false;
        }

        args[argc].from = si;
        match byte_at(p, pi) {
            b's' => {
                pi += 1;
                let str_len = strlen(&s[si.min(s.len())..]);
                if str_len == 0 {
                    return false;
                }
                let take = match len {
                    Some(width) if width <= str_len => width,
                    _ => str_len,
                };
                args[argc].to = si + take;
            }
            b'd' => {
                pi += 1;
                let mut num = si;
                if byte_at(s, num) == b'-' {
                    num += 1;
                }
                args[argc].to = simple_strtoul(s, num, 0).1;
                if args[argc].to == args[argc].from {
                    return false;
                }
            }
            b'u' => {
                pi += 1;
                args[argc].to = simple_strtoul(s, si, 0).1;
                if args[argc].to == args[argc].from {
                    return false;
                }
            }
            b'o' => {
                pi += 1;
                args[argc].to = simple_strtoul(s, si, 8).1;
                if args[argc].to == args[argc].from {
                    return false;
                }
            }
            b'x' => {
                pi += 1;
                args[argc].to = simple_strtoul(s, si, 16).1;
                if args[argc].to == args[argc].from {
                    return false;
                }
            }
            _ => return false,
        }
        si = args[argc].to;
        argc += 1;
    }
}

fn find_percent(p: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < p.len() && p[i] != 0 {
        if p[i] == b'%' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn simple_strtoul(s: &[u8], start: usize, mut base: u32) -> (u64, usize) {
    let mut i = start;
    if base == 0 {
        if byte_at(s, i) == b'0' {
            if ascii_tolower(byte_at(s, i + 1)) == b'x' && is_xdigit(byte_at(s, i + 2)) {
                base = 16;
            } else {
                base = 8;
            }
        } else {
            base = 10;
        }
    }
    if base == 16 && byte_at(s, i) == b'0' && ascii_tolower(byte_at(s, i + 1)) == b'x' {
        i += 2;
    }
    let mut result = 0u64;
    loop {
        let c = byte_at(s, i);
        if c == 0 {
            break;
        }
        let Some(val) = digit_value(c) else {
            break;
        };
        if val >= base {
            break;
        }
        result = result
            .saturating_mul(u64::from(base))
            .saturating_add(u64::from(val));
        i += 1;
    }
    (result, i)
}

fn isdigit(c: u8) -> bool {
    c.is_ascii_digit()
}

fn is_xdigit(c: u8) -> bool {
    digit_value(c).is_some()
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

    const TABLE: &[MatchToken<'static>] = &[
        MatchToken {
            token: 1,
            pattern: Some(b"ro"),
        },
        MatchToken {
            token: 2,
            pattern: Some(b"size=%u"),
        },
        MatchToken {
            token: 3,
            pattern: Some(b"%u.%u.%u"),
        },
        MatchToken {
            token: 4,
            pattern: Some(b"name=%3s"),
        },
        MatchToken {
            token: 5,
            pattern: Some(b"pct=%%"),
        },
        MatchToken {
            token: 6,
            pattern: Some(b"off=%d"),
        },
        MatchToken {
            token: 7,
            pattern: Some(b"hex=%x"),
        },
        MatchToken {
            token: 0,
            pattern: None,
        },
    ];

    fn captured(s: &[u8], arg: Substring) -> &[u8] {
        &s[arg.from..arg.to]
    }

    #[test]
    fn match_token_finds_literals_and_conversions() {
        let mut args = [Substring::default(); MAX_OPT_ARGS];

        assert_eq!(match_token(b"ro", TABLE, &mut args), 1);
        assert_eq!(match_token(b"rw", TABLE, &mut args), 0);

        assert_eq!(match_token(b"size=10", TABLE, &mut args), 2);
        assert_eq!(captured(b"size=10", args[0]), b"10");

        assert_eq!(match_token(b"size=0x10", TABLE, &mut args), 2);
        assert_eq!(captured(b"size=0x10", args[0]), b"0x10");

        assert_eq!(match_token(b"1.2.3", TABLE, &mut args), 3);
        assert_eq!(captured(b"1.2.3", args[0]), b"1");
        assert_eq!(captured(b"1.2.3", args[1]), b"2");
        assert_eq!(captured(b"1.2.3", args[2]), b"3");

        assert_eq!(match_token(b"name=abc", TABLE, &mut args), 4);
        assert_eq!(captured(b"name=abc", args[0]), b"abc");
        assert_eq!(match_token(b"name=abcdef", TABLE, &mut args), 0);

        assert_eq!(match_token(b"pct=%", TABLE, &mut args), 5);
        assert_eq!(match_token(b"off=-12", TABLE, &mut args), 6);
        assert_eq!(captured(b"off=-12", args[0]), b"-12");

        assert_eq!(match_token(b"hex=0x2a", TABLE, &mut args), 7);
        assert_eq!(captured(b"hex=0x2a", args[0]), b"0x2a");

        assert_eq!(match_token(b"size=", TABLE, &mut args), 0);
        assert_eq!(match_token(b"name=", TABLE, &mut args), 0);
    }

    #[test]
    fn match_int_parses_base0_and_rejects_range() {
        let mut args = [Substring::default(); MAX_OPT_ARGS];
        let input = b"size=42";
        assert_eq!(match_token(input, TABLE, &mut args), 2);
        assert_eq!(match_int(input, args[0]), Ok(42));

        assert_eq!(match_int(b"-7", Substring { from: 0, to: 2 }), Ok(-7));
        assert_eq!(match_int(b"0x10", Substring { from: 0, to: 4 }), Ok(16));
        assert_eq!(match_int(b"010", Substring { from: 0, to: 3 }), Ok(8));
        assert_eq!(match_int(b"12abc", Substring { from: 0, to: 5 }), Ok(12));
        assert_eq!(match_int(b"-", Substring { from: 0, to: 1 }), Ok(0));
        assert_eq!(
            match_int(b"", Substring { from: 0, to: 0 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_int(b"abc", Substring { from: 0, to: 3 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_int(b"2147483647", Substring { from: 0, to: 10 }),
            Ok(i32::MAX)
        );
        assert_eq!(
            match_int(b"2147483648", Substring { from: 0, to: 10 }),
            Err(Errno::Range)
        );
        assert_eq!(
            match_int(b"-2147483648", Substring { from: 0, to: 11 }),
            Ok(i32::MIN)
        );
        assert_eq!(
            match_int(b"-2147483649", Substring { from: 0, to: 11 }),
            Err(Errno::Range)
        );
        let long = [b'1'; 24];
        assert_eq!(
            match_int(&long, Substring { from: 0, to: 24 }),
            Err(Errno::Range)
        );
    }

    #[test]
    fn match_uint_parses_decimal_and_rejects_junk() {
        let table = [
            MatchToken {
                token: 1,
                pattern: Some(b"%u.%u.%u"),
            },
            MatchToken {
                token: 0,
                pattern: None,
            },
        ];
        let mut args = [Substring::default(); MAX_OPT_ARGS];
        let input = b"1.2.3";
        assert_eq!(match_token(input, &table, &mut args), 1);
        assert_eq!(match_uint(input, args[0]), Ok(1));
        assert_eq!(match_uint(input, args[1]), Ok(2));
        assert_eq!(match_uint(input, args[2]), Ok(3));

        assert_eq!(match_uint(b"42", Substring { from: 0, to: 2 }), Ok(42));
        assert_eq!(match_uint(b"+42", Substring { from: 0, to: 3 }), Ok(42));
        assert_eq!(match_uint(b"010", Substring { from: 0, to: 3 }), Ok(10));
        assert_eq!(
            match_uint(b"0x10", Substring { from: 0, to: 4 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_uint(b"12abc", Substring { from: 0, to: 5 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_uint(b"-1", Substring { from: 0, to: 2 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_uint(b"", Substring { from: 0, to: 0 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_uint(b"4294967295", Substring { from: 0, to: 10 }),
            Ok(u32::MAX)
        );
        assert_eq!(
            match_uint(b"4294967296", Substring { from: 0, to: 10 }),
            Err(Errno::Range)
        );
        let long = [b'1'; 24];
        assert_eq!(
            match_uint(&long, Substring { from: 0, to: 24 }),
            Err(Errno::Range)
        );
    }

    #[test]
    fn match_u64_parses_base0_and_rejects_junk() {
        assert_eq!(match_u64(b"42", Substring { from: 0, to: 2 }), Ok(42));
        assert_eq!(match_u64(b"+42", Substring { from: 0, to: 3 }), Ok(42));
        assert_eq!(match_u64(b"010", Substring { from: 0, to: 3 }), Ok(8));
        assert_eq!(match_u64(b"0x10", Substring { from: 0, to: 4 }), Ok(16));
        assert_eq!(
            match_u64(b"18446744073709551615", Substring { from: 0, to: 20 }),
            Ok(u64::MAX)
        );
        assert_eq!(
            match_u64(b"18446744073709551616", Substring { from: 0, to: 20 }),
            Err(Errno::Range)
        );
        assert_eq!(
            match_u64(b"12abc", Substring { from: 0, to: 5 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_u64(b"-1", Substring { from: 0, to: 2 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_u64(b"", Substring { from: 0, to: 0 }),
            Err(Errno::Inval)
        );
        let long = [b'1'; 24];
        assert_eq!(
            match_u64(&long, Substring { from: 0, to: 24 }),
            Err(Errno::Range)
        );
    }

    #[test]
    fn match_octal_parses_base8_and_rejects_range() {
        assert_eq!(match_octal(b"10", Substring { from: 0, to: 2 }), Ok(8));
        assert_eq!(match_octal(b"010", Substring { from: 0, to: 3 }), Ok(8));
        assert_eq!(match_octal(b"-10", Substring { from: 0, to: 3 }), Ok(-8));
        assert_eq!(match_octal(b"12abc", Substring { from: 0, to: 5 }), Ok(10));
        assert_eq!(match_octal(b"08", Substring { from: 0, to: 2 }), Ok(0));
        assert_eq!(
            match_octal(b"8", Substring { from: 0, to: 1 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_octal(b"", Substring { from: 0, to: 0 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_octal(b"17777777777", Substring { from: 0, to: 11 }),
            Ok(i32::MAX)
        );
        assert_eq!(
            match_octal(b"20000000000", Substring { from: 0, to: 11 }),
            Err(Errno::Range)
        );
        assert_eq!(
            match_octal(b"-20000000000", Substring { from: 0, to: 12 }),
            Ok(i32::MIN)
        );
        assert_eq!(
            match_octal(b"-20000000001", Substring { from: 0, to: 12 }),
            Err(Errno::Range)
        );
        let long = [b'1'; 24];
        assert_eq!(
            match_octal(&long, Substring { from: 0, to: 24 }),
            Err(Errno::Range)
        );
    }

    #[test]
    fn match_hex_parses_base16_and_rejects_range() {
        assert_eq!(match_hex(b"ff", Substring { from: 0, to: 2 }), Ok(255));
        assert_eq!(match_hex(b"FF", Substring { from: 0, to: 2 }), Ok(255));
        assert_eq!(match_hex(b"0x10", Substring { from: 0, to: 4 }), Ok(16));
        assert_eq!(match_hex(b"-0x10", Substring { from: 0, to: 5 }), Ok(-16));
        assert_eq!(match_hex(b"10xyz", Substring { from: 0, to: 5 }), Ok(16));
        assert_eq!(match_hex(b"0x", Substring { from: 0, to: 2 }), Ok(0));
        assert_eq!(
            match_hex(b"g", Substring { from: 0, to: 1 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_hex(b"", Substring { from: 0, to: 0 }),
            Err(Errno::Inval)
        );
        assert_eq!(
            match_hex(b"7fffffff", Substring { from: 0, to: 8 }),
            Ok(i32::MAX)
        );
        assert_eq!(
            match_hex(b"80000000", Substring { from: 0, to: 8 }),
            Err(Errno::Range)
        );
        assert_eq!(
            match_hex(b"-80000000", Substring { from: 0, to: 9 }),
            Ok(i32::MIN)
        );
        assert_eq!(
            match_hex(b"-80000001", Substring { from: 0, to: 9 }),
            Err(Errno::Range)
        );
        let long = [b'1'; 24];
        assert_eq!(
            match_hex(&long, Substring { from: 0, to: 24 }),
            Err(Errno::Range)
        );
    }

    #[test]
    fn match_wildcard_handles_star_and_question() {
        assert!(match_wildcard(b"abc", b"abc"));
        assert!(!match_wildcard(b"abc", b"abd"));
        assert!(match_wildcard(b"*", b""));
        assert!(match_wildcard(b"*", b"abc"));
        assert!(match_wildcard(b"a*", b"a"));
        assert!(match_wildcard(b"a*", b"abc"));
        assert!(match_wildcard(b"*c", b"abc"));
        assert!(match_wildcard(b"a*c", b"abc"));
        assert!(match_wildcard(b"a?c", b"abc"));
        assert!(!match_wildcard(b"a?c", b"ac"));
        assert!(!match_wildcard(b"?", b""));
        assert!(match_wildcard(b"", b""));
        assert!(!match_wildcard(b"", b"a"));
        assert!(match_wildcard(b"**", b"xyz"));
        assert!(match_wildcard(b"*a", b"ba"));
        assert!(!match_wildcard(b"*a", b"bb"));
        assert!(match_wildcard(b"mod*", b"module"));
    }

    #[test]
    fn match_strlcpy_copies_and_truncates() {
        let mut args = [Substring::default(); MAX_OPT_ARGS];
        let input = b"name=abcdef";
        let table = [
            MatchToken {
                token: 1,
                pattern: Some(b"name=%s"),
            },
            MatchToken {
                token: 0,
                pattern: None,
            },
        ];
        assert_eq!(match_token(input, &table, &mut args), 1);

        let mut dest = [0xffu8; 8];
        let n = match_strlcpy(&mut dest, input, args[0], 8);
        assert_eq!(n, 6);
        assert_eq!(&dest[..7], b"abcdef\0");

        let mut tiny = [0xffu8; 4];
        let n = match_strlcpy(&mut tiny, input, args[0], 4);
        assert_eq!(n, 6);
        assert_eq!(&tiny, b"abc\0");

        let mut untouched = [0xaau8; 4];
        let n = match_strlcpy(&mut untouched, input, args[0], 0);
        assert_eq!(n, 6);
        assert_eq!(&untouched, &[0xaa; 4]);

        let mut empty = [0xffu8; 2];
        let n = match_strlcpy(&mut empty, b"", Substring { from: 0, to: 0 }, 2);
        assert_eq!(n, 0);
        assert_eq!(&empty, b"\0\xff");
    }
}
