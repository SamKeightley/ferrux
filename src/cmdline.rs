// SPDX-License-Identifier: GPL-2.0-only
//! Linux `lib/cmdline.c` helpers.
//!
//! `memparse` uses `simple_strtoull` with base 0, then applies a K/M/G/T/P/E
//! suffix. Overflow saturates to `u64::MAX` and still consumes a valid suffix.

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
}
