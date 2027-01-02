// SPDX-License-Identifier: GPL-2.0-only
//! Linux `lib/cmdline.c` helpers.
//!
//! `memparse` uses `simple_strtoull` with base 0, then applies a K/M/G/T/P/E
//! suffix. Overflow saturates to `u64::MAX` and still consumes a valid suffix.
//! `get_option` parses one integer and reports a trailing comma or hyphen.
//! `get_options` expands comma lists and positive hyphen ranges into `ints`.
//! `parse_option_str` finds a whole comma-separated option name.
//! `next_arg` splits one `param` or `param=value` token and mutates separators.

use crate::errno::Errno;
use crate::string::{isspace, skip_spaces, strlen, strncmp};

/// Linux `memparse`. Returns the parsed value and the index after the parse.
#[must_use]
pub fn memparse(s: &[u8]) -> (u64, usize) {
    let (mut ret, mut end) = simple_strtoull(s);
    let shl = suffix_shift(byte_at(s, end));
    if shl != 0 && end != 0 {
        ret = match ret.checked_shl(shl) {
            Some(shifted) if shifted >> shl == ret => shifted,
            _ => u64::MAX,
        };
        end += 1;
    }
    (ret, end)
}

/// Linux `get_option`.
///
/// Returns `0` when no integer is present, `1` for an integer, `2` when a
/// comma follows and is consumed, and `3` when a hyphen follows.
pub fn get_option(s: &[u8], index: &mut usize, pint: Option<&mut i32>) -> i32 {
    if *index >= s.len() || s[*index] == 0 {
        return 0;
    }
    let mut cur = *index;
    let negative = s[cur] == b'-';
    if negative {
        cur += 1;
    }
    let (parsed, consumed) = if cur < s.len() {
        simple_strtoull(&s[cur..])
    } else {
        (0, 0)
    };
    *index = cur + consumed;
    let value = if negative {
        (parsed as i32).wrapping_neg()
    } else {
        parsed as i32
    };
    if let Some(out) = pint {
        *out = value;
    }
    if consumed == 0 {
        return 0;
    }
    match byte_at(s, *index) {
        b',' => {
            *index += 1;
            2
        }
        b'-' => 3,
        _ => 1,
    }
}

/// Linux `get_options`.
///
/// `ints[0]` receives the collected count. Values follow in `ints[1..]`.
/// `nints == 0` validates and still writes the count to `ints[0]`.
/// Returns the index where parsing stopped.
pub fn get_options(s: &[u8], nints: usize, ints: &mut [i32]) -> Result<usize, Errno> {
    if ints.is_empty() || (nints > 0 && ints.len() < nints) {
        return Err(Errno::Inval);
    }
    let validate = nints == 0;
    let mut index = 0usize;
    let mut i = 1usize;
    while i < nints || validate {
        let res = if validate {
            get_option(s, &mut index, Some(&mut ints[0]))
        } else {
            get_option(s, &mut index, Some(&mut ints[i]))
        };
        if res == 0 {
            break;
        }
        if res == 3 {
            let lower = if validate { ints[0] } else { ints[i] };
            let n = if validate { 0 } else { nints - i };
            let range_nums = if validate {
                get_range(s, &mut index, lower, 0, None)
            } else {
                let (head, tail) = ints.split_at_mut(i);
                let _ = head;
                get_range(s, &mut index, lower, n, Some(tail))
            };
            if range_nums < 0 {
                break;
            }
            if !validate && range_nums as usize > n {
                i = nints;
                break;
            }
            if i >= i32::MAX as usize || range_nums >= i32::MAX - i as i32 {
                break;
            }
            if range_nums == 0 {
                i -= 1;
            } else {
                i += (range_nums as usize) - 1;
            }
        }
        i += 1;
        if res == 1 {
            break;
        }
    }
    ints[0] = (i - 1) as i32;
    Ok(index)
}

/// Linux `parse_option_str`. True when `option` is a whole comma-separated token.
#[must_use]
pub fn parse_option_str(s: &[u8], option: &[u8]) -> bool {
    let mut index = 0usize;
    let opt_len = strlen(option);
    while index < s.len() && s[index] != 0 {
        if strncmp(&s[index..], option, opt_len) == 0 {
            let after = index + opt_len;
            let next = byte_at(s, after);
            if next == 0 || next == b',' {
                return true;
            }
        }
        while index < s.len() && s[index] != 0 && s[index] != b',' {
            index += 1;
        }
        if byte_at(s, index) == b',' {
            index += 1;
        }
    }
    false
}

/// Result of Linux `next_arg`. Indices are into the mutated argument buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NextArg {
    /// Start of the parameter name.
    pub param: usize,
    /// Start of the value, if the token contained `=`.
    pub val: Option<usize>,
    /// Start of the remaining arguments after trailing spaces.
    pub next: usize,
}

/// Linux `next_arg`. Splits one token and writes NULs over `=` and separators.
pub fn next_arg(args: &mut [u8]) -> NextArg {
    let mut base = 0usize;
    let mut in_quote = false;
    let mut quoted = false;
    if byte_at(args, 0) == b'"' {
        base = 1;
        in_quote = true;
        quoted = true;
    }

    let mut i = 0usize;
    let mut equals = None;
    while base + i < args.len() && args[base + i] != 0 {
        let c = args[base + i];
        if isspace(c) && !in_quote {
            break;
        }
        if equals.is_none() && c == b'=' {
            equals = Some(i);
        }
        if c == b'"' {
            in_quote = !in_quote;
        }
        i += 1;
    }

    let param = base;
    let val = if let Some(eq) = equals {
        args[base + eq] = 0;
        let mut value = base + eq + 1;
        if byte_at(args, value) == b'"' {
            value += 1;
            if i > 0 && args[base + i - 1] == b'"' {
                args[base + i - 1] = 0;
            }
        }
        Some(value)
    } else {
        None
    };

    if quoted && i > 0 && args[base + i - 1] == b'"' {
        args[base + i - 1] = 0;
    }

    let mut next = base + i;
    if next < args.len() && args[next] != 0 {
        args[next] = 0;
        next += 1;
    }
    next += skip_spaces(&args[next.min(args.len())..]);
    NextArg { param, val, next }
}

fn get_range(s: &[u8], index: &mut usize, lower: i32, n: usize, out: Option<&mut [i32]>) -> i32 {
    *index = index.saturating_add(1);
    let mut upper_at = *index;
    let upper = simple_strtol(s, &mut upper_at);
    let range_nums = match upper.checked_sub(lower) {
        Some(diff) => diff,
        None if upper < lower => -1,
        None => i32::MAX,
    };
    if let Some(out) = out {
        let mut x = lower;
        let mut written = 0usize;
        let mut left = n;
        while left > 0 && x < upper && written < out.len() {
            out[written] = x;
            written += 1;
            x = x.saturating_add(1);
            left -= 1;
        }
    }
    range_nums
}

fn simple_strtol(s: &[u8], index: &mut usize) -> i32 {
    if *index >= s.len() || s[*index] == 0 {
        return 0;
    }
    let negative = s[*index] == b'-';
    if negative {
        *index += 1;
    }
    let (parsed, consumed) = if *index < s.len() {
        simple_strtoull(&s[*index..])
    } else {
        (0, 0)
    };
    *index += consumed;
    if negative {
        (parsed as i32).wrapping_neg()
    } else {
        parsed as i32
    }
}

fn suffix_shift(c: u8) -> u32 {
    match c {
        b'E' | b'e' => 60,
        b'P' | b'p' => 50,
        b'T' | b't' => 40,
        b'G' | b'g' => 30,
        b'M' | b'm' => 20,
        b'K' | b'k' => 10,
        _ => 0,
    }
}

fn simple_strtoull(s: &[u8]) -> (u64, usize) {
    let (start, base) = fixup_radix(s);
    let mut result = 0u64;
    let mut i = start;
    while i < s.len() && s[i] != 0 {
        let Some(val) = digit_value(s[i]) else {
            break;
        };
        if val >= base {
            break;
        }
        result = match result
            .checked_mul(u64::from(base))
            .and_then(|v| v.checked_add(u64::from(val)))
        {
            Some(next) => next,
            None => {
                while i < s.len() && s[i] != 0 {
                    let Some(more) = digit_value(s[i]) else {
                        break;
                    };
                    if more >= base {
                        break;
                    }
                    i += 1;
                }
                return (u64::MAX, i);
            }
        };
        i += 1;
    }
    (result, i)
}

fn fixup_radix(s: &[u8]) -> (usize, u32) {
    let mut base = 10;
    let mut start = 0;
    if byte_at(s, 0) == b'0' {
        if ascii_tolower(byte_at(s, 1)) == b'x' && is_xdigit(byte_at(s, 2)) {
            base = 16;
        } else {
            base = 8;
        }
    }
    if base == 16 && byte_at(s, 0) == b'0' && ascii_tolower(byte_at(s, 1)) == b'x' {
        start = 2;
    }
    (start, base)
}

fn digit_value(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some(u32::from(c - b'0')),
        b'a'..=b'f' => Some(u32::from(c - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(c - b'A' + 10)),
        _ => None,
    }
}

fn is_xdigit(c: u8) -> bool {
    digit_value(c).is_some()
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
    fn memparse_suffixes_and_radix() {
        assert_eq!(memparse(b"4K\0"), (4096, 2));
        assert_eq!(memparse(b"1m\0"), (1 << 20, 2));
        assert_eq!(memparse(b"0x10K\0"), (16 << 10, 5));
        assert_eq!(memparse(b"010\0"), (8, 3));
        assert_eq!(memparse(b"8\0"), (8, 1));
        assert_eq!(memparse(b"K\0"), (0, 0));
        assert_eq!(memparse(b"1KB\0"), (1024, 2));
        assert_eq!(memparse(b"16E\0"), (u64::MAX, 3));
        assert_eq!(memparse(b"0x\0"), (0, 1));
    }

    #[test]
    fn get_option_reports_comma_and_range() {
        let mut index = 0;
        let mut value = 0;
        assert_eq!(get_option(b"42\0", &mut index, Some(&mut value)), 1);
        assert_eq!(value, 42);
        assert_eq!(index, 2);

        index = 0;
        assert_eq!(get_option(b"42,7\0", &mut index, Some(&mut value)), 2);
        assert_eq!(value, 42);
        assert_eq!(index, 3);

        index = 0;
        assert_eq!(get_option(b"1-5\0", &mut index, Some(&mut value)), 3);
        assert_eq!(value, 1);
        assert_eq!(index, 1);

        index = 0;
        assert_eq!(get_option(b"-8\0", &mut index, Some(&mut value)), 1);
        assert_eq!(value, -8);

        index = 0;
        assert_eq!(get_option(b"\0", &mut index, Some(&mut value)), 0);
        index = 0;
        assert_eq!(get_option(b"abc\0", &mut index, Some(&mut value)), 0);
        index = 0;
        assert_eq!(get_option(b"-\0", &mut index, Some(&mut value)), 0);
        assert_eq!(index, 1);

        index = 0;
        assert_eq!(get_option(b"0x10,\0", &mut index, Some(&mut value)), 2);
        assert_eq!(value, 16);
        assert_eq!(get_option(b"9\0", &mut 0, None), 1);
    }

    #[test]
    fn get_options_expands_lists_and_ranges() {
        let mut ints = [0i32; 8];
        let end = get_options(b"1,3,5\0", 8, &mut ints).unwrap();
        assert_eq!(ints[0], 3);
        assert_eq!(&ints[1..4], &[1, 3, 5]);
        assert_eq!(end, 5);

        let mut range = [0i32; 8];
        get_options(b"1-4\0", 8, &mut range).unwrap();
        assert_eq!(range[0], 4);
        assert_eq!(&range[1..5], &[1, 2, 3, 4]);

        let mut mixed = [0i32; 8];
        get_options(b"1-3,8\0", 8, &mut mixed).unwrap();
        assert_eq!(mixed[0], 4);
        assert_eq!(&mixed[1..5], &[1, 2, 3, 8]);

        let mut single = [0i32; 8];
        get_options(b"5-5\0", 8, &mut single).unwrap();
        assert_eq!(single[0], 1);
        assert_eq!(single[1], 5);

        let mut single_list = [0i32; 8];
        get_options(b"5-5,7\0", 8, &mut single_list).unwrap();
        assert_eq!(single_list[0], 2);
        assert_eq!(&single_list[1..3], &[5, 7]);

        let mut single_validate = [0i32; 1];
        get_options(b"5-5\0", 0, &mut single_validate).unwrap();
        assert_eq!(single_validate[0], 1);

        let mut small = [0i32; 3];
        get_options(b"1-4\0", 3, &mut small).unwrap();
        assert_eq!(small[0], 2);
        assert_eq!(&small[1..3], &[1, 2]);

        let mut scratch = [0i32; 1];
        get_options(b"2-4\0", 0, &mut scratch).unwrap();
        assert_eq!(scratch[0], 3);
        let end = get_options(b"2-4\0", 8, &mut ints).unwrap();
        assert_eq!(ints[0], 3);
        assert_eq!(&ints[1..4], &[2, 3, 4]);
        assert_eq!(end, 3);

        assert_eq!(get_options(b"1\0", 1, &mut []).unwrap_err(), Errno::Inval);
    }

    #[test]
    fn parse_option_str_matches_whole_tokens() {
        assert!(parse_option_str(b"foo\0", b"foo\0"));
        assert!(parse_option_str(b"bar,foo,baz\0", b"foo\0"));
        assert!(parse_option_str(b"foo,bar\0", b"foo\0"));
        assert!(!parse_option_str(b"foobar\0", b"foo\0"));
        assert!(!parse_option_str(b"foo=bar\0", b"foo\0"));
        assert!(!parse_option_str(b"bar\0", b"foo\0"));
        assert!(!parse_option_str(b"\0", b"foo\0"));
    }

    #[test]
    fn next_arg_splits_param_and_quoted_value() {
        let mut plain = *b"foo=bar baz\0";
        let got = next_arg(&mut plain);
        assert_eq!(got.param, 0);
        assert_eq!(got.val, Some(4));
        assert_eq!(&plain[got.param..got.param + 3], b"foo");
        assert_eq!(plain[3], 0);
        assert_eq!(&plain[4..7], b"bar");
        assert_eq!(&plain[got.next..got.next + 3], b"baz");

        let mut quoted = *b"foo=\"bar baz\" next\0";
        let got = next_arg(&mut quoted);
        assert_eq!(got.val, Some(5));
        assert_eq!(&quoted[5..12], b"bar baz");
        assert_eq!(quoted[12], 0);
        assert_eq!(&quoted[got.next..got.next + 4], b"next");

        let mut flag = *b"debug quiet\0";
        let got = next_arg(&mut flag);
        assert_eq!(got.val, None);
        assert_eq!(&flag[got.param..got.param + 5], b"debug");
        assert_eq!(&flag[got.next..got.next + 5], b"quiet");
    }
}
