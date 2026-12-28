// SPDX-License-Identifier: GPL-2.0-only
//! UCS-2 string helpers matching Linux `lib/ucs2_string.c`.

use crate::errno::Errno;

/// Linux `ucs2_char_t`.
pub type Ucs2Char = u16;

fn char_at(s: &[Ucs2Char], i: usize) -> Ucs2Char {
    s.get(i).copied().unwrap_or(0)
}

/// Linux `ucs2_strnlen`. Counts characters up to `maxlength` or the first NUL.
#[must_use]
pub fn ucs2_strnlen(s: &[Ucs2Char], maxlength: usize) -> usize {
    let limit = maxlength.min(s.len());
    s[..limit].iter().position(|&c| c == 0).unwrap_or(limit)
}

/// Linux `ucs2_strlen`. Stops at the first NUL or the slice end.
#[must_use]
pub fn ucs2_strlen(s: &[Ucs2Char]) -> usize {
    ucs2_strnlen(s, usize::MAX)
}

/// Linux `ucs2_strsize`. `maxlength` is in bytes; the result is in bytes.
#[must_use]
pub fn ucs2_strsize(data: &[Ucs2Char], maxlength: usize) -> usize {
    ucs2_strnlen(data, maxlength / 2) * 2
}

/// Linux `ucs2_strscpy`.
///
/// `count` is the destination size in UCS-2 characters. The destination is
/// always NUL-terminated unless `count` is 0. Truncation returns
/// [`Errno::TooBig`]. A short destination returns [`Errno::Inval`].
pub fn ucs2_strscpy(dst: &mut [Ucs2Char], src: &[Ucs2Char], count: usize) -> Result<usize, Errno> {
    if count == 0 || count > isize::MAX as usize {
        return Err(Errno::TooBig);
    }
    if dst.len() < count {
        return Err(Errno::Inval);
    }
    for (res, slot) in dst.iter_mut().enumerate().take(count) {
        let c = char_at(src, res);
        *slot = c;
        if c == 0 {
            return Ok(res);
        }
    }
    dst[count - 1] = 0;
    Err(Errno::TooBig)
}

/// Linux `ucs2_strncmp`. Returns `-1`, `0`, or `1`. Characters compare as `u16`.
#[must_use]
pub fn ucs2_strncmp(a: &[Ucs2Char], b: &[Ucs2Char], len: usize) -> i32 {
    let mut i = 0;
    let mut remaining = len;
    loop {
        if remaining == 0 {
            return 0;
        }
        let ca = char_at(a, i);
        let cb = char_at(b, i);
        if ca < cb {
            return -1;
        }
        if ca > cb {
            return 1;
        }
        if ca == 0 {
            return 0;
        }
        i += 1;
        remaining -= 1;
    }
}

/// Linux `ucs2_utf8size`. Bytes needed for the UTF-8 form, excluding the NUL.
#[must_use]
pub fn ucs2_utf8size(src: &[Ucs2Char]) -> usize {
    let mut j = 0;
    for &c in src {
        if c == 0 {
            break;
        }
        if c >= 0x800 {
            j += 3;
        } else if c >= 0x80 {
            j += 2;
        } else {
            j += 1;
        }
    }
    j
}

/// Linux `ucs2_as_utf8_l`.
///
/// Copies at most `limit` whole characters and at most `maxlength` bytes.
/// A multi-byte character is never split. Returns the byte count excluding a
/// trailing NUL. The output is NUL-terminated only when a spare byte remains.
#[must_use]
pub fn ucs2_as_utf8_l(dest: &mut [u8], src: &[Ucs2Char], limit: usize, maxlength: usize) -> usize {
    let mut maxlength = maxlength.min(dest.len());
    let mut j = 0;
    let mut i = 0;
    while maxlength != 0 && i < limit {
        let Some(&c) = src.get(i) else {
            break;
        };
        if c >= 0x800 {
            if maxlength < 3 {
                break;
            }
            maxlength -= 3;
            dest[j] = 0xe0 | ((c & 0xf000) >> 12) as u8;
            dest[j + 1] = 0x80 | ((c & 0x0fc0) >> 6) as u8;
            dest[j + 2] = 0x80 | (c & 0x003f) as u8;
            j += 3;
        } else if c >= 0x80 {
            if maxlength < 2 {
                break;
            }
            maxlength -= 2;
            dest[j] = 0xc0 | ((c & 0x7c0) >> 6) as u8;
            dest[j + 1] = 0x80 | (c & 0x03f) as u8;
            j += 2;
        } else {
            maxlength -= 1;
            dest[j] = (c & 0x7f) as u8;
            j += 1;
        }
        i += 1;
    }
    if maxlength != 0 && j < dest.len() {
        dest[j] = 0;
    }
    j
}

/// Linux `ucs2_as_utf8`.
#[must_use]
pub fn ucs2_as_utf8(dest: &mut [u8], src: &[Ucs2Char], maxlength: usize) -> usize {
    ucs2_as_utf8_l(dest, src, ucs2_strnlen(src, maxlength), maxlength)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &[Ucs2Char] = &[b'a' as u16, b'b' as u16, b'c' as u16, 0];
    const MIXED: &[Ucs2Char] = &[b'a' as u16, 0x00e9, 0x20ac, 0];
    const EMPTY: &[Ucs2Char] = &[0];

    #[test]
    fn strnlen_matches_linux_kunit() {
        assert_eq!(ucs2_strnlen(EMPTY, 10), 0);
        assert_eq!(ucs2_strnlen(ABC, 10), 3);
        assert_eq!(ucs2_strnlen(ABC, 3), 3);
        assert_eq!(ucs2_strnlen(ABC, 2), 2);
        assert_eq!(ucs2_strnlen(ABC, 0), 0);
        assert_eq!(ucs2_strnlen(MIXED, 10), 3);
    }

    #[test]
    fn strlen_matches_linux_kunit() {
        assert_eq!(ucs2_strlen(EMPTY), 0);
        assert_eq!(ucs2_strlen(ABC), 3);
        assert_eq!(ucs2_strlen(MIXED), 3);
    }

    #[test]
    fn strsize_matches_linux_kunit() {
        assert_eq!(ucs2_strsize(ABC, 100), 6);
        assert_eq!(ucs2_strsize(ABC, 4), 4);
        assert_eq!(ucs2_strsize(ABC, 5), 4);
        assert_eq!(ucs2_strsize(ABC, 1), 0);
        assert_eq!(ucs2_strsize(EMPTY, 100), 0);
    }

    #[test]
    fn strscpy_matches_linux_kunit() {
        let mut dst = [0xffff; 8];
        assert_eq!(ucs2_strscpy(&mut dst, ABC, 8), Ok(3));
        assert_eq!(ucs2_strncmp(&dst, ABC, 8), 0);
        assert_eq!(dst[4], 0xffff);

        dst = [0xffff; 8];
        assert_eq!(ucs2_strscpy(&mut dst, ABC, 4), Ok(3));
        assert_eq!(dst[3], 0);

        dst = [0xffff; 8];
        assert_eq!(ucs2_strscpy(&mut dst, ABC, 3), Err(Errno::TooBig));
        assert_eq!(dst[0], b'a' as u16);
        assert_eq!(dst[1], b'b' as u16);
        assert_eq!(dst[2], 0);
        assert_eq!(dst[3], 0xffff);

        dst = [0xffff; 8];
        assert_eq!(ucs2_strscpy(&mut dst, ABC, 1), Err(Errno::TooBig));
        assert_eq!(dst[0], 0);
        assert_eq!(dst[1], 0xffff);

        dst = [0xffff; 8];
        assert_eq!(ucs2_strscpy(&mut dst, ABC, 0), Err(Errno::TooBig));
        assert_eq!(dst[0], 0xffff);

        dst = [0xffff; 8];
        assert_eq!(
            ucs2_strscpy(&mut dst, ABC, (isize::MAX as usize).saturating_add(1)),
            Err(Errno::TooBig)
        );
        assert_eq!(dst[0], 0xffff);

        assert_eq!(ucs2_strscpy(&mut dst, EMPTY, 8), Ok(0));
        assert_eq!(dst[0], 0);
    }

    #[test]
    fn strncmp_matches_linux_kunit() {
        const ABD: &[Ucs2Char] = &[b'a' as u16, b'b' as u16, b'd' as u16, 0];
        const AB: &[Ucs2Char] = &[b'a' as u16, b'b' as u16, 0];
        const LO: &[Ucs2Char] = &[0x0001, 0];
        const HI: &[Ucs2Char] = &[0xffff, 0];

        assert_eq!(ucs2_strncmp(ABC, ABC, 10), 0);
        assert_eq!(ucs2_strncmp(ABC, ABD, 10), -1);
        assert_eq!(ucs2_strncmp(ABD, ABC, 10), 1);
        assert_eq!(ucs2_strncmp(ABC, ABD, 2), 0);
        assert_eq!(ucs2_strncmp(ABC, ABD, 0), 0);
        assert_eq!(ucs2_strncmp(AB, ABC, 10), -1);
        assert_eq!(ucs2_strncmp(ABC, AB, 10), 1);
        assert_eq!(ucs2_strncmp(EMPTY, EMPTY, 10), 0);
        assert_eq!(ucs2_strncmp(LO, HI, 10), -1);
        assert_eq!(ucs2_strncmp(HI, LO, 10), 1);
    }

    #[test]
    fn as_utf8_char_matches_linux_kunit() {
        let cases: &[(Ucs2Char, &[u8])] = &[
            (0x0001, &[0x01]),
            (0x0041, &[0x41]),
            (0x007f, &[0x7f]),
            (0x0080, &[0xc2, 0x80]),
            (0x00e9, &[0xc3, 0xa9]),
            (0x07ff, &[0xdf, 0xbf]),
            (0x0800, &[0xe0, 0xa0, 0x80]),
            (0x20ac, &[0xe2, 0x82, 0xac]),
            (0xfffd, &[0xef, 0xbf, 0xbd]),
            (0xffff, &[0xef, 0xbf, 0xbf]),
        ];
        for &(c, utf8) in cases {
            let src = [c, 0];
            let mut dst = [0xff; 8];
            assert_eq!(ucs2_utf8size(&src), utf8.len());
            assert_eq!(ucs2_as_utf8(&mut dst, &src, 8), utf8.len());
            assert_eq!(&dst[..utf8.len()], utf8);
            assert_eq!(dst[utf8.len()], 0);
        }
    }

    #[test]
    fn utf8size_matches_linux_kunit() {
        assert_eq!(ucs2_utf8size(EMPTY), 0);
        assert_eq!(ucs2_utf8size(ABC), 3);
        assert_eq!(ucs2_utf8size(MIXED), 1 + 2 + 3);
    }

    #[test]
    fn as_utf8_string_matches_linux_kunit() {
        const MIXED_UTF8: &[u8] = &[b'a', 0xc3, 0xa9, 0xe2, 0x82, 0xac];
        let mut dst = [0xff; 16];
        assert_eq!(ucs2_as_utf8(&mut dst, MIXED, 16), MIXED_UTF8.len());
        assert_eq!(&dst[..MIXED_UTF8.len()], MIXED_UTF8);
        assert_eq!(dst[MIXED_UTF8.len()], 0);
        assert_eq!(ucs2_as_utf8(&mut dst, MIXED, 16), ucs2_utf8size(MIXED));

        dst = [0xff; 16];
        assert_eq!(ucs2_as_utf8(&mut dst, EMPTY, 16), 0);
        assert_eq!(dst[0], 0);
    }

    #[test]
    fn as_utf8_truncate_matches_linux_kunit() {
        let mut dst = [0xff; 16];
        assert_eq!(ucs2_as_utf8(&mut dst, ABC, 3), 3);
        assert_eq!(&dst[..3], b"abc");
        assert_eq!(dst[3], 0xff);

        dst = [0xff; 16];
        assert_eq!(ucs2_as_utf8(&mut dst, ABC, 2), 2);
        assert_eq!(&dst[..2], b"ab");
        assert_eq!(dst[2], 0xff);

        dst = [0xff; 16];
        assert_eq!(ucs2_as_utf8(&mut dst, MIXED, 4), 3);
        assert_eq!(&dst[..3], &[b'a', 0xc3, 0xa9]);
        assert_eq!(dst[3], 0);
        assert_eq!(dst[4], 0xff);

        dst = [0xff; 16];
        assert_eq!(ucs2_as_utf8(&mut dst, MIXED, 5), 3);
        assert_eq!(&dst[..3], &[b'a', 0xc3, 0xa9]);
        assert_eq!(dst[3], 0);
        assert_eq!(dst[4], 0xff);

        dst = [0xff; 16];
        assert_eq!(ucs2_as_utf8(&mut dst, &MIXED[1..], 1), 0);
        assert_eq!(dst[0], 0);
        assert_eq!(dst[1], 0xff);

        dst = [0xff; 16];
        assert_eq!(ucs2_as_utf8(&mut dst, ABC, 0), 0);
        assert_eq!(dst[0], 0xff);
    }

    #[test]
    fn as_utf8_l_matches_linux_kunit() {
        const UNTERMINATED: &[Ucs2Char] = &[b'x' as u16, 0x00e9, b'y' as u16];
        const EXPECTED: &[u8] = &[b'x', 0xc3, 0xa9, b'y'];
        let mut dst = [0xff; 16];

        assert_eq!(
            ucs2_as_utf8_l(&mut dst, UNTERMINATED, UNTERMINATED.len(), 16),
            EXPECTED.len()
        );
        assert_eq!(&dst[..EXPECTED.len()], EXPECTED);
        assert_eq!(dst[EXPECTED.len()], 0);

        dst = [0xff; 16];
        assert_eq!(ucs2_as_utf8_l(&mut dst, UNTERMINATED, 2, 16), 3);
        assert_eq!(&dst[..3], &EXPECTED[..3]);
        assert_eq!(dst[3], 0);

        dst = [0xff; 16];
        assert_eq!(
            ucs2_as_utf8_l(&mut dst, UNTERMINATED, UNTERMINATED.len(), 2),
            1
        );
        assert_eq!(dst[0], b'x');
        assert_eq!(dst[1], 0);
        assert_eq!(dst[2], 0xff);

        dst = [0xff; 16];
        assert_eq!(ucs2_as_utf8_l(&mut dst, UNTERMINATED, 0, 16), 0);
        assert_eq!(dst[0], 0);
    }
}
