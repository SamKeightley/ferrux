// SPDX-License-Identifier: GPL-2.0
//! Linux `lib/string.c` helpers on bounded byte slices.
//!
//! C strings are `&[u8]` that stop at the first NUL or at the slice end.
//! Pointer-returning C APIs become indices. Unbounded `strcpy` / `strcat`
//! are omitted in favour of `sized_strscpy` and `strlcat`.

use crate::errno::Errno;

fn c_len(s: &[u8]) -> usize {
    s.iter().position(|&b| b == 0).unwrap_or(s.len())
}

fn byte_at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

fn ascii_tolower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        c + (b'a' - b'A')
    } else {
        c
    }
}

fn ascii_toupper(c: u8) -> u8 {
    if c.is_ascii_lowercase() {
        c - (b'a' - b'A')
    } else {
        c
    }
}

/// Linux `isspace`. Matches `lib/ctype.c`: tab through CR, space, and `0xA0`.
#[must_use]
pub fn isspace(c: u8) -> bool {
    crate::ctype::isspace(c)
}

/// Linux `strlen`. Stops at the first NUL or the slice end.
#[must_use]
pub fn strlen(s: &[u8]) -> usize {
    c_len(s)
}

/// Linux `string_is_terminated`.
///
/// True when a NUL appears in the first `len` bytes. The search is also
/// bounded by the slice length.
#[must_use]
pub fn string_is_terminated(s: &[u8], len: usize) -> bool {
    memchr(s, 0, len).is_some()
}

/// Linux `strnlen`.
#[must_use]
pub fn strnlen(s: &[u8], count: usize) -> usize {
    let limit = count.min(s.len());
    s[..limit].iter().position(|&b| b == 0).unwrap_or(limit)
}

/// Linux `strcmp`. Returns `-1`, `0`, or `1`.
#[must_use]
pub fn strcmp(cs: &[u8], ct: &[u8]) -> i32 {
    let mut i = 0;
    loop {
        let c1 = byte_at(cs, i);
        let c2 = byte_at(ct, i);
        if c1 != c2 {
            return if c1 < c2 { -1 } else { 1 };
        }
        if c1 == 0 {
            return 0;
        }
        i += 1;
    }
}

/// Linux `strncmp`.
#[must_use]
pub fn strncmp(cs: &[u8], ct: &[u8], count: usize) -> i32 {
    let mut i = 0;
    let mut left = count;
    while left > 0 {
        let c1 = byte_at(cs, i);
        let c2 = byte_at(ct, i);
        if c1 != c2 {
            return if c1 < c2 { -1 } else { 1 };
        }
        if c1 == 0 {
            break;
        }
        i += 1;
        left -= 1;
    }
    0
}

/// Linux `strcasecmp`.
#[must_use]
pub fn strcasecmp(s1: &[u8], s2: &[u8]) -> i32 {
    let mut i = 0;
    loop {
        let c1 = i32::from(ascii_tolower(byte_at(s1, i)));
        let c2 = i32::from(ascii_tolower(byte_at(s2, i)));
        if c1 != c2 {
            return c1 - c2;
        }
        if c1 == 0 {
            return 0;
        }
        i += 1;
    }
}

/// Linux `strncasecmp`. `len == 0` returns 0.
#[must_use]
pub fn strncasecmp(s1: &[u8], s2: &[u8], len: usize) -> i32 {
    if len == 0 {
        return 0;
    }
    let mut i = 0;
    let mut left = len;
    loop {
        let mut c1 = byte_at(s1, i);
        let mut c2 = byte_at(s2, i);
        if c1 == 0 || c2 == 0 {
            return i32::from(c1) - i32::from(c2);
        }
        if c1 != c2 {
            c1 = ascii_tolower(c1);
            c2 = ascii_tolower(c2);
            if c1 != c2 {
                return i32::from(c1) - i32::from(c2);
            }
        }
        left -= 1;
        if left == 0 {
            return i32::from(c1) - i32::from(c2);
        }
        i += 1;
    }
}

/// Linux `strchr`. Searching for NUL finds the terminator.
#[must_use]
pub fn strchr(s: &[u8], c: u8) -> Option<usize> {
    let mut i = 0;
    loop {
        let b = byte_at(s, i);
        if b == c {
            if i < s.len() || c == 0 {
                return Some(i.min(s.len()));
            }
            return None;
        }
        if b == 0 {
            return None;
        }
        i += 1;
    }
}

/// Linux `strrchr`.
#[must_use]
pub fn strrchr(s: &[u8], c: u8) -> Option<usize> {
    let mut last = None;
    let mut i = 0;
    loop {
        let b = byte_at(s, i);
        if b == c {
            last = Some(i.min(s.len()));
        }
        if b == 0 {
            return last;
        }
        i += 1;
    }
}

/// Linux `strnchr`.
#[must_use]
pub fn strnchr(s: &[u8], count: usize, c: u8) -> Option<usize> {
    let mut i = 0;
    let mut left = count;
    while left > 0 {
        let b = byte_at(s, i);
        if b == c {
            return Some(i.min(s.len()));
        }
        if b == 0 {
            break;
        }
        i += 1;
        left -= 1;
    }
    None
}

/// Linux `strspn`.
#[must_use]
pub fn strspn(s: &[u8], accept: &[u8]) -> usize {
    let mut i = 0;
    loop {
        let b = byte_at(s, i);
        if b == 0 || strchr(accept, b).is_none() {
            return i;
        }
        i += 1;
    }
}

/// Linux `strcspn`.
#[must_use]
pub fn strcspn(s: &[u8], reject: &[u8]) -> usize {
    let mut i = 0;
    loop {
        let b = byte_at(s, i);
        if b == 0 || strchr(reject, b).is_some() {
            return i;
        }
        i += 1;
    }
}

/// Linux `strpbrk`.
#[must_use]
pub fn strpbrk(cs: &[u8], ct: &[u8]) -> Option<usize> {
    let mut i = 0;
    loop {
        let b = byte_at(cs, i);
        if b == 0 {
            return None;
        }
        if strchr(ct, b).is_some() {
            return Some(i);
        }
        i += 1;
    }
}

/// Linux `strstr`. An empty needle returns index 0.
#[must_use]
pub fn strstr(s1: &[u8], s2: &[u8]) -> Option<usize> {
    let l2 = strlen(s2);
    if l2 == 0 {
        return Some(0);
    }
    let mut l1 = strlen(s1);
    let mut i = 0;
    while l1 >= l2 {
        l1 -= 1;
        if memcmp(&s1[i..], &s2[..l2.min(s2.len())], l2) == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Linux `strnstr`.
#[must_use]
pub fn strnstr(s1: &[u8], s2: &[u8], len: usize) -> Option<usize> {
    let l2 = strlen(s2);
    if l2 == 0 {
        return Some(0);
    }
    let mut left = len;
    let mut i = 0;
    while left >= l2 {
        left -= 1;
        if i + l2 <= s1.len() && memcmp(&s1[i..], &s2[..l2.min(s2.len())], l2) == 0 {
            return Some(i);
        }
        i += 1;
        if i >= s1.len() {
            break;
        }
    }
    None
}

/// Linux `strstarts`.
#[must_use]
pub fn strstarts(s: &[u8], prefix: &[u8]) -> bool {
    strncmp(s, prefix, strlen(prefix)) == 0
}

/// Linux `sized_strscpy`. Always NUL-terminates `dest` when `count > 0`.
pub fn sized_strscpy(dest: &mut [u8], src: &[u8], count: usize) -> Result<usize, Errno> {
    if count == 0 || count > i32::MAX as usize {
        return Err(Errno::TooBig);
    }
    if dest.len() < count {
        return Err(Errno::Inval);
    }
    let src_len = strlen(src);
    let copy = src_len.min(count - 1);
    dest[..copy].copy_from_slice(&src[..copy]);
    dest[copy] = 0;
    if src_len >= count {
        Err(Errno::TooBig)
    } else {
        Ok(copy)
    }
}

/// Linux `strlcat`. Returns the length it tried to create.
pub fn strlcat(dest: &mut [u8], src: &[u8], count: usize) -> Result<usize, Errno> {
    if dest.len() < count {
        return Err(Errno::Inval);
    }
    let dsize = strlen(&dest[..count.min(dest.len())]);
    if dsize >= count {
        return Err(Errno::Inval);
    }
    let src_len = strlen(src);
    let res = dsize + src_len;
    let room = count - dsize;
    let copy = if src_len >= room { room - 1 } else { src_len };
    dest[dsize..dsize + copy].copy_from_slice(&src[..copy]);
    dest[dsize + copy] = 0;
    Ok(res)
}

/// Linux `memset`.
pub fn memset(buf: &mut [u8], c: u8) {
    buf.fill(c);
}

/// Linux `memset16`. `count` is the number of `u16` values.
pub fn memset16(buf: &mut [u16], v: u16, count: usize) -> Result<(), Errno> {
    if buf.len() < count {
        return Err(Errno::Inval);
    }
    buf[..count].fill(v);
    Ok(())
}

/// Linux `memset32`.
pub fn memset32(buf: &mut [u32], v: u32, count: usize) -> Result<(), Errno> {
    if buf.len() < count {
        return Err(Errno::Inval);
    }
    buf[..count].fill(v);
    Ok(())
}

/// Linux `memset64`.
pub fn memset64(buf: &mut [u64], v: u64, count: usize) -> Result<(), Errno> {
    if buf.len() < count {
        return Err(Errno::Inval);
    }
    buf[..count].fill(v);
    Ok(())
}

/// Linux `memcpy`. `dest` must hold every byte of `src`.
pub fn memcpy(dest: &mut [u8], src: &[u8]) -> Result<(), Errno> {
    if dest.len() < src.len() {
        return Err(Errno::Inval);
    }
    dest[..src.len()].copy_from_slice(src);
    Ok(())
}

/// Linux `memmove` inside one buffer. Overlap is allowed.
pub fn memmove(buf: &mut [u8], dest: usize, src: usize, count: usize) -> Result<(), Errno> {
    let dest_end = dest.checked_add(count).ok_or(Errno::Inval)?;
    let src_end = src.checked_add(count).ok_or(Errno::Inval)?;
    if dest_end > buf.len() || src_end > buf.len() {
        return Err(Errno::Inval);
    }
    buf.copy_within(src..src_end, dest);
    Ok(())
}

/// Linux `memcmp`. Returns the first differing unsigned-byte difference.
#[must_use]
pub fn memcmp(cs: &[u8], ct: &[u8], count: usize) -> i32 {
    let n = count.min(cs.len()).min(ct.len());
    for i in 0..n {
        if cs[i] != ct[i] {
            return i32::from(cs[i]) - i32::from(ct[i]);
        }
    }
    0
}

/// Linux `bcmp`. Only the zero / non-zero result is meaningful.
#[must_use]
pub fn bcmp(a: &[u8], b: &[u8], len: usize) -> i32 {
    memcmp(a, b, len)
}

/// Linux `memchr`.
#[must_use]
pub fn memchr(s: &[u8], c: u8, n: usize) -> Option<usize> {
    s.iter().take(n).position(|&b| b == c)
}

/// Linux `memscan`. Returns `n` when `c` is absent, one past the searched area.
#[must_use]
pub fn memscan(s: &[u8], c: u8, size: usize) -> usize {
    memchr(s, c, size).unwrap_or(size.min(s.len()))
}

/// Linux `memchr_inv`. First byte that is not `c`.
#[must_use]
pub fn memchr_inv(start: &[u8], c: u8, bytes: usize) -> Option<usize> {
    start.iter().take(bytes).position(|&b| b != c)
}

/// Linux `memweight`. Counts set bits in the first `bytes` bytes.
#[must_use]
pub fn memweight(ptr: &[u8], bytes: usize) -> usize {
    ptr.iter()
        .take(bytes)
        .map(|b| b.count_ones() as usize)
        .sum()
}

/// Linux `skip_spaces`. Index of the first non-whitespace byte.
#[must_use]
pub fn skip_spaces(s: &[u8]) -> usize {
    let mut i = 0;
    let len = strlen(s);
    while i < len && isspace(s[i]) {
        i += 1;
    }
    i
}

/// Linux `strim`. Trims trailing whitespace in place and returns `skip_spaces`.
pub fn strim(s: &mut [u8]) -> usize {
    let size = strlen(s);
    if size == 0 {
        return 0;
    }
    let mut end = size;
    while end > 0 && isspace(s[end - 1]) {
        end -= 1;
    }
    if end < s.len() {
        s[end] = 0;
    }
    skip_spaces(s)
}

/// Linux `strstrip`. Alias of [`strim`].
pub fn strstrip(s: &mut [u8]) -> usize {
    strim(s)
}

/// Linux `sysfs_streq`. Equal if the strings match, ignoring one trailing newline.
#[must_use]
pub fn sysfs_streq(s1: &[u8], s2: &[u8]) -> bool {
    let mut i = 0;
    loop {
        let c1 = byte_at(s1, i);
        let c2 = byte_at(s2, i);
        if c1 == 0 || c1 != c2 {
            if c1 == c2 {
                return true;
            }
            if c1 == 0 && c2 == b'\n' && byte_at(s2, i + 1) == 0 {
                return true;
            }
            if c1 == b'\n' && byte_at(s1, i + 1) == 0 && c2 == 0 {
                return true;
            }
            return false;
        }
        i += 1;
    }
}

/// Linux `match_string`. Returns the index of `string` in `array`.
///
/// Scans at most `n` entries and stops at the first `None`, matching a NULL
/// terminator. A miss returns `EINVAL`.
pub fn match_string(array: &[Option<&[u8]>], n: usize, string: &[u8]) -> Result<usize, Errno> {
    let limit = n.min(array.len());
    for (index, item) in array.iter().take(limit).enumerate() {
        let Some(item) = item else {
            break;
        };
        if strcmp(item, string) == 0 {
            return Ok(index);
        }
    }
    Err(Errno::Inval)
}

/// Linux `__sysfs_match_string`. Like [`match_string`], but uses [`sysfs_streq`].
pub fn sysfs_match_string_n(
    array: &[Option<&[u8]>],
    n: usize,
    string: &[u8],
) -> Result<usize, Errno> {
    let limit = n.min(array.len());
    for (index, item) in array.iter().take(limit).enumerate() {
        let Some(item) = item else {
            break;
        };
        if sysfs_streq(item, string) {
            return Ok(index);
        }
    }
    Err(Errno::Inval)
}

/// Linux `sysfs_match_string`. Scans the whole `array`.
pub fn sysfs_match_string(array: &[Option<&[u8]>], string: &[u8]) -> Result<usize, Errno> {
    sysfs_match_string_n(array, array.len(), string)
}

/// Linux `kbasename`. Index of the filename after the last `/`.
#[must_use]
pub fn kbasename(path: &[u8]) -> usize {
    match strrchr(path, b'/') {
        Some(index) => index.saturating_add(1),
        None => 0,
    }
}

/// Linux `strreplace`. Replaces every `old` with `new` until the first NUL.
pub fn strreplace(s: &mut [u8], old: u8, new: u8) {
    let mut i = 0;
    while i < s.len() && s[i] != 0 {
        if s[i] == old {
            s[i] = new;
        }
        i += 1;
    }
}

/// Linux `UNESCAPE_SPACE`.
pub const UNESCAPE_SPACE: u32 = 1;
/// Linux `UNESCAPE_OCTAL`.
pub const UNESCAPE_OCTAL: u32 = 2;
/// Linux `UNESCAPE_HEX`.
pub const UNESCAPE_HEX: u32 = 4;
/// Linux `UNESCAPE_SPECIAL`.
pub const UNESCAPE_SPECIAL: u32 = 8;
/// Linux `UNESCAPE_ANY`.
pub const UNESCAPE_ANY: u32 = UNESCAPE_SPACE | UNESCAPE_OCTAL | UNESCAPE_HEX | UNESCAPE_SPECIAL;

/// Linux `ESCAPE_SPACE`.
pub const ESCAPE_SPACE: u32 = 1;
/// Linux `ESCAPE_SPECIAL`.
pub const ESCAPE_SPECIAL: u32 = 2;
/// Linux `ESCAPE_NULL`.
pub const ESCAPE_NULL: u32 = 4;
/// Linux `ESCAPE_OCTAL`.
pub const ESCAPE_OCTAL: u32 = 8;
/// Linux `ESCAPE_ANY`.
pub const ESCAPE_ANY: u32 = ESCAPE_SPACE | ESCAPE_OCTAL | ESCAPE_SPECIAL | ESCAPE_NULL;
/// Linux `ESCAPE_NP`.
pub const ESCAPE_NP: u32 = 16;
/// Linux `ESCAPE_ANY_NP`.
pub const ESCAPE_ANY_NP: u32 = ESCAPE_ANY | ESCAPE_NP;
/// Linux `ESCAPE_HEX`.
pub const ESCAPE_HEX: u32 = 32;
/// Linux `ESCAPE_NA`.
pub const ESCAPE_NA: u32 = 64;
/// Linux `ESCAPE_NAP`.
pub const ESCAPE_NAP: u32 = 128;
/// Linux `ESCAPE_APPEND`.
pub const ESCAPE_APPEND: u32 = 256;

/// Linux `string_unescape`.
///
/// `size == 0` means the destination length. The result is always NUL-terminated
/// when `dst` is non-empty. Returns the unescaped length excluding the NUL.
pub fn string_unescape(
    src: &[u8],
    dst: &mut [u8],
    size: usize,
    flags: u32,
) -> Result<usize, Errno> {
    if dst.is_empty() {
        return Err(Errno::Inval);
    }
    let mut limit = if size == 0 {
        dst.len()
    } else {
        size.min(dst.len())
    };
    let mut si = 0usize;
    let mut di = 0usize;
    while byte_at(src, si) != 0 && limit > 1 {
        limit -= 1;
        if src[si] == b'\\' && byte_at(src, si + 1) != 0 && limit > 1 {
            si += 1;
            limit -= 1;
            if flags & UNESCAPE_SPACE != 0 && unescape_space(src, &mut si, dst, &mut di) {
                continue;
            }
            if flags & UNESCAPE_OCTAL != 0 && unescape_octal(src, &mut si, dst, &mut di) {
                continue;
            }
            if flags & UNESCAPE_HEX != 0 && unescape_hex(src, &mut si, dst, &mut di) {
                continue;
            }
            if flags & UNESCAPE_SPECIAL != 0 && unescape_special(src, &mut si, dst, &mut di) {
                continue;
            }
            dst[di] = b'\\';
            di += 1;
        }
        dst[di] = byte_at(src, si);
        di += 1;
        si += 1;
    }
    dst[di] = 0;
    Ok(di)
}

/// Linux `string_unescape_inplace`.
pub fn string_unescape_inplace(buf: &mut [u8], flags: u32) -> Result<usize, Errno> {
    if buf.is_empty() {
        return Err(Errno::Inval);
    }
    let mut limit = buf.len();
    let mut si = 0usize;
    let mut di = 0usize;
    while byte_at(buf, si) != 0 && limit > 1 {
        limit -= 1;
        if buf[si] == b'\\' && byte_at(buf, si + 1) != 0 && limit > 1 {
            si += 1;
            limit -= 1;
            if flags & UNESCAPE_SPACE != 0 && unescape_space_inplace(buf, &mut si, &mut di) {
                continue;
            }
            if flags & UNESCAPE_OCTAL != 0 && unescape_octal_inplace(buf, &mut si, &mut di) {
                continue;
            }
            if flags & UNESCAPE_HEX != 0 && unescape_hex_inplace(buf, &mut si, &mut di) {
                continue;
            }
            if flags & UNESCAPE_SPECIAL != 0 && unescape_special_inplace(buf, &mut si, &mut di) {
                continue;
            }
            buf[di] = b'\\';
            di += 1;
        }
        buf[di] = buf[si];
        di += 1;
        si += 1;
    }
    buf[di] = 0;
    Ok(di)
}

fn unescape_space(src: &[u8], si: &mut usize, dst: &mut [u8], di: &mut usize) -> bool {
    let mapped = match byte_at(src, *si) {
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 0x0b,
        b'f' => 0x0c,
        _ => return false,
    };
    dst[*di] = mapped;
    *di += 1;
    *si += 1;
    true
}

fn unescape_octal(src: &[u8], si: &mut usize, dst: &mut [u8], di: &mut usize) -> bool {
    let start = *si;
    if !is_odigit(byte_at(src, *si)) {
        return false;
    }
    let mut num = byte_at(src, *si) & 7;
    *si += 1;
    while num < 32 && is_odigit(byte_at(src, *si)) && *si - start < 3 {
        num = (num << 3) + (byte_at(src, *si) & 7);
        *si += 1;
    }
    dst[*di] = num;
    *di += 1;
    true
}

fn unescape_hex(src: &[u8], si: &mut usize, dst: &mut [u8], di: &mut usize) -> bool {
    if byte_at(src, *si) != b'x' {
        return false;
    }
    *si += 1;
    let Ok(mut num) = crate::hex::hex_to_bin(byte_at(src, *si)) else {
        *si -= 1;
        return false;
    };
    *si += 1;
    if let Ok(digit) = crate::hex::hex_to_bin(byte_at(src, *si)) {
        num = (num << 4) | digit;
        *si += 1;
    }
    dst[*di] = num;
    *di += 1;
    true
}

fn unescape_special(src: &[u8], si: &mut usize, dst: &mut [u8], di: &mut usize) -> bool {
    let mapped = match byte_at(src, *si) {
        b'"' => b'"',
        b'\\' => b'\\',
        b'a' => 0x07,
        b'e' => 0x1b,
        _ => return false,
    };
    dst[*di] = mapped;
    *di += 1;
    *si += 1;
    true
}

fn unescape_space_inplace(buf: &mut [u8], si: &mut usize, di: &mut usize) -> bool {
    let mapped = match byte_at(buf, *si) {
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 0x0b,
        b'f' => 0x0c,
        _ => return false,
    };
    buf[*di] = mapped;
    *di += 1;
    *si += 1;
    true
}

fn unescape_octal_inplace(buf: &mut [u8], si: &mut usize, di: &mut usize) -> bool {
    let start = *si;
    if !is_odigit(byte_at(buf, *si)) {
        return false;
    }
    let mut num = byte_at(buf, *si) & 7;
    *si += 1;
    while num < 32 && is_odigit(byte_at(buf, *si)) && *si - start < 3 {
        num = (num << 3) + (byte_at(buf, *si) & 7);
        *si += 1;
    }
    buf[*di] = num;
    *di += 1;
    true
}

fn unescape_hex_inplace(buf: &mut [u8], si: &mut usize, di: &mut usize) -> bool {
    if byte_at(buf, *si) != b'x' {
        return false;
    }
    *si += 1;
    let Ok(mut num) = crate::hex::hex_to_bin(byte_at(buf, *si)) else {
        *si -= 1;
        return false;
    };
    *si += 1;
    if let Ok(digit) = crate::hex::hex_to_bin(byte_at(buf, *si)) {
        num = (num << 4) | digit;
        *si += 1;
    }
    buf[*di] = num;
    *di += 1;
    true
}

fn unescape_special_inplace(buf: &mut [u8], si: &mut usize, di: &mut usize) -> bool {
    let mapped = match byte_at(buf, *si) {
        b'"' => b'"',
        b'\\' => b'\\',
        b'a' => 0x07,
        b'e' => 0x1b,
        _ => return false,
    };
    buf[*di] = mapped;
    *di += 1;
    *si += 1;
    true
}

fn is_odigit(c: u8) -> bool {
    (b'0'..=b'7').contains(&c)
}

/// Linux `STRING_UNITS_10`.
pub const STRING_UNITS_10: u32 = 0;
/// Linux `STRING_UNITS_2`.
pub const STRING_UNITS_2: u32 = 1;
/// Linux `STRING_UNITS_NO_SPACE`.
pub const STRING_UNITS_NO_SPACE: u32 = 1 << 30;
/// Linux `STRING_UNITS_NO_BYTES`.
pub const STRING_UNITS_NO_BYTES: u32 = 1 << 31;

/// Linux `string_upper`.
///
/// Copies `src` into `dst`, converting ASCII lowercase to uppercase, including
/// the terminating NUL. A short destination returns `EINVAL`.
pub fn string_upper(dst: &mut [u8], src: &[u8]) -> Result<usize, Errno> {
    string_case(dst, src, ascii_toupper)
}

/// Linux `string_lower`.
///
/// Copies `src` into `dst`, converting ASCII uppercase to lowercase, including
/// the terminating NUL. A short destination returns `EINVAL`.
pub fn string_lower(dst: &mut [u8], src: &[u8]) -> Result<usize, Errno> {
    string_case(dst, src, ascii_tolower)
}

/// In-place Linux `string_upper`.
pub fn string_upper_inplace(s: &mut [u8]) {
    string_case_inplace(s, ascii_toupper);
}

/// In-place Linux `string_lower`.
pub fn string_lower_inplace(s: &mut [u8]) {
    string_case_inplace(s, ascii_tolower);
}

fn string_case(dst: &mut [u8], src: &[u8], map: fn(u8) -> u8) -> Result<usize, Errno> {
    let n = c_len(src);
    if dst.len() < n + 1 {
        return Err(Errno::Inval);
    }
    let mut i = 0usize;
    while i < n {
        dst[i] = map(src[i]);
        i += 1;
    }
    dst[n] = 0;
    Ok(n)
}

fn string_case_inplace(s: &mut [u8], map: fn(u8) -> u8) {
    let n = c_len(s);
    let mut i = 0usize;
    while i < n {
        s[i] = map(s[i]);
        i += 1;
    }
}

/// Linux `string_get_size`.
///
/// Formats `size * blk_size` to three significant figures. The buffer is always
/// NUL-terminated when it is non-empty. The return value is the length that
/// would have been written, excluding the NUL.
pub fn string_get_size(mut size: u64, mut blk_size: u64, units: u32, buf: &mut [u8]) -> usize {
    let units_base = units & 1;
    let divisor = if units_base == STRING_UNITS_2 {
        1024u64
    } else {
        1000u64
    };
    let mut i = 0usize;
    let mut remainder = 0u32;
    let mut frac = [0u8; 4];
    let mut frac_len = 0usize;

    if blk_size == 0 {
        size = 0;
    }
    if size != 0 {
        while blk_size >> 32 != 0 {
            blk_size /= divisor;
            i += 1;
        }
        while size >> 32 != 0 {
            size /= divisor;
            i += 1;
        }
        size *= blk_size;
        while size >= divisor {
            remainder = (size % divisor) as u32;
            size /= divisor;
            i += 1;
        }
        let mut sf_cap = size as u32;
        let mut j = 0usize;
        while sf_cap * 10 < 1000 {
            sf_cap *= 10;
            j += 1;
        }
        if units_base == STRING_UNITS_2 {
            remainder *= 1000;
            remainder >>= 10;
        }
        let rounding = [500u32, 50, 5];
        remainder += rounding[j];
        if remainder >= 1000 {
            remainder -= 1000;
            size += 1;
        }
        if j != 0 {
            frac[0] = b'.';
            frac[1] = b'0' + ((remainder / 100) % 10) as u8;
            frac[2] = b'0' + ((remainder / 10) % 10) as u8;
            frac[3] = b'0' + (remainder % 10) as u8;
            frac_len = j + 1;
        }
    }

    const UNITS_2: [&[u8]; 9] = [b"", b"Ki", b"Mi", b"Gi", b"Ti", b"Pi", b"Ei", b"Zi", b"Yi"];
    const UNITS_10: [&[u8]; 9] = [b"", b"k", b"M", b"G", b"T", b"P", b"E", b"Z", b"Y"];
    let unit: &[u8] = if i >= 9 {
        b"UNK"
    } else if units_base == STRING_UNITS_2 {
        UNITS_2[i]
    } else {
        UNITS_10[i]
    };

    let mut out = [0u8; 32];
    let mut n = write_u32(&mut out, size as u32);
    out[n..n + frac_len].copy_from_slice(&frac[..frac_len]);
    n += frac_len;
    if units & STRING_UNITS_NO_SPACE == 0 {
        out[n] = b' ';
        n += 1;
    }
    out[n..n + unit.len()].copy_from_slice(unit);
    n += unit.len();
    if units & STRING_UNITS_NO_BYTES == 0 {
        out[n] = b'B';
        n += 1;
    }

    if !buf.is_empty() {
        let copy = core::cmp::min(n, buf.len() - 1);
        buf[..copy].copy_from_slice(&out[..copy]);
        buf[copy] = 0;
    }
    n
}

fn write_u32(out: &mut [u8], mut value: u32) -> usize {
    if value == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    while value != 0 {
        tmp[n] = b'0' + (value % 10) as u8;
        value /= 10;
        n += 1;
    }
    let mut i = 0usize;
    while i < n {
        out[i] = tmp[n - 1 - i];
        i += 1;
    }
    n
}

/// Linux `string_escape_mem`.
///
/// The destination is not NUL-terminated. The return value is the length the
/// escaped output would have. Truncation happened when that length exceeds
/// `dst.len()`.
pub fn string_escape_mem(src: &[u8], dst: &mut [u8], flags: u32, only: Option<&[u8]>) -> usize {
    let is_dict = only.is_some_and(|s| byte_at(s, 0) != 0);
    let is_append = flags & ESCAPE_APPEND != 0;
    let mut di = 0usize;
    for &c in src {
        let in_dict = is_dict && only.is_some_and(|s| strchr(s, c).is_some());
        if !(is_append || in_dict) && is_dict {
            escape_byte(dst, &mut di, c);
            continue;
        }
        if !(is_append && in_dict) && is_ascii(c) && is_print(c) && flags & ESCAPE_NAP != 0 {
            escape_byte(dst, &mut di, c);
            continue;
        }
        if !(is_append && in_dict) && is_print(c) && flags & ESCAPE_NP != 0 {
            escape_byte(dst, &mut di, c);
            continue;
        }
        if !(is_append && in_dict) && is_ascii(c) && flags & ESCAPE_NA != 0 {
            escape_byte(dst, &mut di, c);
            continue;
        }
        if flags & ESCAPE_SPACE != 0 && escape_space(dst, &mut di, c) {
            continue;
        }
        if flags & ESCAPE_SPECIAL != 0 && escape_special(dst, &mut di, c) {
            continue;
        }
        if flags & ESCAPE_NULL != 0 && c == 0 {
            escape_pair(dst, &mut di, b'0');
            continue;
        }
        if flags & ESCAPE_OCTAL != 0 {
            escape_octal(dst, &mut di, c);
            continue;
        }
        if flags & ESCAPE_HEX != 0 {
            escape_hex_byte(dst, &mut di, c);
            continue;
        }
        escape_byte(dst, &mut di, c);
    }
    di
}

fn escape_byte(dst: &mut [u8], di: &mut usize, c: u8) {
    if *di < dst.len() {
        dst[*di] = c;
    }
    *di += 1;
}

fn escape_pair(dst: &mut [u8], di: &mut usize, c: u8) {
    escape_byte(dst, di, b'\\');
    escape_byte(dst, di, c);
}

fn escape_space(dst: &mut [u8], di: &mut usize, c: u8) -> bool {
    let to = match c {
        b'\n' => b'n',
        b'\r' => b'r',
        b'\t' => b't',
        0x0b => b'v',
        0x0c => b'f',
        _ => return false,
    };
    escape_pair(dst, di, to);
    true
}

fn escape_special(dst: &mut [u8], di: &mut usize, c: u8) -> bool {
    let to = match c {
        b'\\' => b'\\',
        0x07 => b'a',
        0x1b => b'e',
        b'"' => b'"',
        _ => return false,
    };
    escape_pair(dst, di, to);
    true
}

fn escape_octal(dst: &mut [u8], di: &mut usize, c: u8) {
    escape_byte(dst, di, b'\\');
    escape_byte(dst, di, b'0' + ((c >> 6) & 0x07));
    escape_byte(dst, di, b'0' + ((c >> 3) & 0x07));
    escape_byte(dst, di, b'0' + (c & 0x07));
}

fn escape_hex_byte(dst: &mut [u8], di: &mut usize, c: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    escape_byte(dst, di, b'\\');
    escape_byte(dst, di, b'x');
    escape_byte(dst, di, HEX[(c >> 4) as usize]);
    escape_byte(dst, di, HEX[(c & 0x0f) as usize]);
}

fn is_ascii(c: u8) -> bool {
    crate::ctype::isascii(c)
}

fn is_print(c: u8) -> bool {
    crate::ctype::isprint(c)
}

/// Linux `memcpy_and_pad`. Copies `count` bytes, then pads the rest of `dest`.
///
/// When `dest` is not longer than `count`, copies only `dest.len()` bytes.
pub fn memcpy_and_pad(dest: &mut [u8], src: &[u8], count: usize, pad: u8) -> Result<(), Errno> {
    if dest.len() > count {
        if src.len() < count {
            return Err(Errno::Inval);
        }
        dest[..count].copy_from_slice(&src[..count]);
        dest[count..].fill(pad);
    } else {
        if src.len() < dest.len() {
            return Err(Errno::Inval);
        }
        dest.copy_from_slice(&src[..dest.len()]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strlen_and_compare_match_linux() {
        assert_eq!(strlen(b"abc\0xyz"), 3);
        assert_eq!(strnlen(b"abcdef", 3), 3);
        assert_eq!(strcmp(b"abc\0", b"abd\0"), -1);
        assert_eq!(strcmp(b"abc\0", b"abc\0"), 0);
        assert_eq!(strncmp(b"abc", b"abd", 2), 0);
        assert_eq!(strcasecmp(b"AbC\0", b"aBc\0"), 0);
        assert_eq!(strncasecmp(b"AbC", b"abd", 0), 0);
        assert!(strcasecmp(b"abc\0", b"ABD\0") < 0);
    }

    #[test]
    fn search_and_span_match_linux() {
        assert_eq!(strchr(b"abc\0", b'b'), Some(1));
        assert_eq!(strchr(b"abc\0", 0), Some(3));
        assert_eq!(strrchr(b"abca\0", b'a'), Some(3));
        assert_eq!(strnchr(b"abc", 2, b'c'), None);
        assert_eq!(strspn(b"aabbc", b"ab\0"), 4);
        assert_eq!(strcspn(b"hello", b"l\0"), 2);
        assert_eq!(strpbrk(b"hello", b"ol\0"), Some(2));
        assert_eq!(strstr(b"hello", b""), Some(0));
        assert_eq!(strstr(b"hello", b"ll\0"), Some(2));
        assert_eq!(strnstr(b"hello", b"lo\0", 4), None);
        assert!(strstarts(b"kernel", b"kern"));
    }

    #[test]
    fn copy_concat_and_memory_ops() {
        let mut dest = [0xffu8; 8];
        assert_eq!(sized_strscpy(&mut dest, b"hi\0", 8).unwrap(), 2);
        assert_eq!(&dest[..3], b"hi\0");
        assert_eq!(
            sized_strscpy(&mut dest, b"toolong\0", 4).unwrap_err(),
            Errno::TooBig
        );
        assert_eq!(&dest[..4], b"too\0");
        assert_eq!(
            sized_strscpy(&mut dest, b"x", 0).unwrap_err(),
            Errno::TooBig
        );

        let mut cat = *b"ab\0xxxxx";
        assert_eq!(strlcat(&mut cat, b"cd\0", 8).unwrap(), 4);
        assert_eq!(&cat[..5], b"abcd\0");

        let mut mem = [1u8, 2, 3, 4, 5];
        memset(&mut mem[1..3], 9);
        assert_eq!(mem, [1, 9, 9, 4, 5]);
        memcpy(&mut mem[3..], &[7, 8]).unwrap();
        assert_eq!(mem, [1, 9, 9, 7, 8]);
        memmove(&mut mem, 1, 0, 4).unwrap();
        assert_eq!(mem, [1, 1, 9, 9, 7]);
        assert_eq!(memcmp(b"ab", b"ac", 2), -1);
        assert_eq!(bcmp(b"ab", b"ab", 2), 0);
        assert_eq!(memchr(b"abcd", b'c', 4), Some(2));
        assert_eq!(memscan(b"abcd", b'z', 4), 4);
        assert_eq!(memchr_inv(&[7, 7, 7, 1], 7, 4), Some(3));
        assert_eq!(memchr_inv(&[7, 7], 7, 2), None);

        let mut w16 = [0u16; 3];
        memset16(&mut w16, 0xb1b2, 2).unwrap();
        assert_eq!(w16, [0xb1b2, 0xb1b2, 0]);
        let mut w32 = [0u32; 2];
        memset32(&mut w32, 0xb1b2_b3b4, 1).unwrap();
        assert_eq!(w32, [0xb1b2_b3b4, 0]);
        let mut w64 = [0u64; 2];
        memset64(&mut w64, 9, 2).unwrap();
        assert_eq!(w64, [9, 9]);
    }

    #[test]
    fn skip_spaces_and_strim_match_linux() {
        assert_eq!(skip_spaces(b"  \thi\0"), 3);
        assert_eq!(skip_spaces(b"hi\0"), 0);
        assert_eq!(skip_spaces(b"   \0"), 3);
        assert_eq!(skip_spaces(&[0xa0, b'x', 0]), 1);
        assert!(!isspace(0));
        assert!(isspace(b'\n'));

        let mut empty = *b"\0xxxx";
        assert_eq!(strim(&mut empty), 0);
        assert_eq!(empty[0], 0);

        let mut padded = *b"  hi  \0xx";
        assert_eq!(strim(&mut padded), 2);
        assert_eq!(&padded[..5], b"  hi\0");

        let mut only_space = *b" \t\n\0";
        assert_eq!(strstrip(&mut only_space), 0);
        assert_eq!(only_space[0], 0);
    }

    #[test]
    fn sysfs_streq_ignores_one_trailing_newline() {
        assert!(sysfs_streq(b"foo\0", b"foo\0"));
        assert!(sysfs_streq(b"foo\0", b"foo\n\0"));
        assert!(sysfs_streq(b"foo\n\0", b"foo\0"));
        assert!(sysfs_streq(b"\0", b"\n\0"));
        assert!(sysfs_streq(b"\n\0", b"\0"));
        assert!(sysfs_streq(b"foo\n\0", b"foo\n\0"));
        assert!(!sysfs_streq(b"foo\0", b"bar\0"));
        assert!(!sysfs_streq(b"foo\0", b"foo\nbar\0"));
        assert!(!sysfs_streq(b"foo\n\n\0", b"foo\0"));
        assert!(!sysfs_streq(b"foo\r\0", b"foo\0"));
    }

    #[test]
    fn match_string_finds_index_or_einval() {
        let table = [
            Some(b"alpha\0".as_slice()),
            Some(b"beta\0".as_slice()),
            Some(b"gamma\0".as_slice()),
            None,
            Some(b"delta\0".as_slice()),
        ];
        assert_eq!(match_string(&table, 5, b"alpha\0").unwrap(), 0);
        assert_eq!(match_string(&table, 5, b"gamma\0").unwrap(), 2);
        assert_eq!(
            match_string(&table, 5, b"delta\0").unwrap_err(),
            Errno::Inval
        );
        assert_eq!(
            match_string(&table, 2, b"gamma\0").unwrap_err(),
            Errno::Inval
        );
        assert_eq!(
            match_string(&table, 5, b"missing\0").unwrap_err(),
            Errno::Inval
        );
        assert_eq!(
            match_string(&table, 0, b"alpha\0").unwrap_err(),
            Errno::Inval
        );
    }

    #[test]
    fn sysfs_match_string_accepts_trailing_newline() {
        let table = [
            Some(b"alpha\0".as_slice()),
            Some(b"beta\0".as_slice()),
            None,
            Some(b"gamma\0".as_slice()),
        ];
        assert_eq!(sysfs_match_string(&table, b"beta\n\0").unwrap(), 1);
        assert_eq!(sysfs_match_string_n(&table, 4, b"alpha\0").unwrap(), 0);
        assert_eq!(
            match_string(&table, 4, b"beta\n\0").unwrap_err(),
            Errno::Inval
        );
        assert_eq!(
            sysfs_match_string(&table, b"gamma\n\0").unwrap_err(),
            Errno::Inval
        );
        assert_eq!(
            sysfs_match_string_n(&table, 1, b"beta\n\0").unwrap_err(),
            Errno::Inval
        );
    }

    #[test]
    fn kbasename_returns_tail_after_last_slash() {
        assert_eq!(kbasename(b"usr/bin/ls\0"), 8);
        assert_eq!(&b"usr/bin/ls\0"[kbasename(b"usr/bin/ls\0")..], b"ls\0");
        assert_eq!(kbasename(b"ls\0"), 0);
        assert_eq!(kbasename(b"/ls/\0"), 4);
        assert_eq!(kbasename(b"/\0"), 1);
        assert_eq!(kbasename(b"a/b\0/c"), 2);
    }

    #[test]
    fn strreplace_stops_at_nul() {
        let mut path = *b"a/b/c\0/d";
        strreplace(&mut path, b'/', b':');
        assert_eq!(&path, b"a:b:c\0/d");

        let mut cut = *b"axbxc\0";
        strreplace(&mut cut, b'x', 0);
        assert_eq!(&cut, b"a\0b\0c\0");

        let mut none = *b"abc\0";
        strreplace(&mut none, b'z', b'y');
        assert_eq!(&none, b"abc\0");
    }

    #[test]
    fn memcpy_and_pad_fills_or_truncates() {
        let mut dest = [0xffu8; 6];
        memcpy_and_pad(&mut dest, b"abcd", 4, 0).unwrap();
        assert_eq!(&dest, b"abcd\0\0");

        let mut trunc = [0u8; 3];
        memcpy_and_pad(&mut trunc, b"abcdef", 6, b' ').unwrap();
        assert_eq!(&trunc, b"abc");

        let mut exact = [0u8; 3];
        memcpy_and_pad(&mut exact, b"xyz", 3, b'!').unwrap();
        assert_eq!(&exact, b"xyz");

        let mut short = [0u8; 4];
        assert_eq!(
            memcpy_and_pad(&mut short, b"ab", 3, 0).unwrap_err(),
            Errno::Inval
        );
    }

    #[test]
    fn string_unescape_applies_selected_flags() {
        let mut out = [0u8; 32];
        let n = string_unescape(b"\\f\\ \\n\\r\\t\\v\0", &mut out, 32, UNESCAPE_SPACE).unwrap();
        assert_eq!(&out[..n], b"\x0c\\ \n\r\t\x0b");

        let n = string_unescape(
            b"\\40\\1\\387\\0064\\05\\040\\8a\\110\\777\0",
            &mut out,
            32,
            UNESCAPE_OCTAL,
        )
        .unwrap();
        assert_eq!(&out[..n], b" \x01\x0387\x064\x05 \\8aH?7");

        let n = string_unescape(b"\\xv\\xa\\x2c\\xD\\x6f2\0", &mut out, 32, UNESCAPE_HEX).unwrap();
        assert_eq!(&out[..n], b"\\xv\n,\ro2");

        let n = string_unescape(b"\\h\\\\\\\"\\a\\e\\\0", &mut out, 32, UNESCAPE_SPECIAL).unwrap();
        assert_eq!(&out[..n], b"\\h\\\"\x07\x1b\\");

        let mut inplace = *b"\\n\\t\0xxxx";
        let n = string_unescape_inplace(&mut inplace, UNESCAPE_ANY).unwrap();
        assert_eq!(&inplace[..n], b"\n\t");
        assert_eq!(inplace[n], 0);
    }

    #[test]
    fn string_escape_mem_quotes_selected_classes() {
        let mut out = [0u8; 64];
        let n = string_escape_mem(b"\x0c\\ \n\r\t\x0b", &mut out, ESCAPE_SPACE, None);
        assert_eq!(&out[..n], b"\\f\\ \\n\\r\\t\\v");

        let n = string_escape_mem(
            b"\x0c\\ \n\r\t\x0b",
            &mut out,
            ESCAPE_SPACE | ESCAPE_OCTAL,
            None,
        );
        assert_eq!(&out[..n], b"\\f\\134\\040\\n\\r\\t\\v");

        let n = string_escape_mem(b"\\h\\\"\x07\x1b\\", &mut out, ESCAPE_SPECIAL, None);
        assert_eq!(&out[..n], b"\\\\h\\\\\\\"\\a\\e\\\\");

        let mut tiny = [0u8; 2];
        let n = string_escape_mem(b"\n", &mut tiny, ESCAPE_SPACE, None);
        assert_eq!(n, 2);
        assert_eq!(&tiny, b"\\n");
        let n = string_escape_mem(b"\n\t", &mut tiny, ESCAPE_SPACE, None);
        assert_eq!(n, 4);
        assert_eq!(&tiny, b"\\n");
    }

    #[test]
    fn string_get_size_formats_three_digits() {
        let mut buf = [0u8; 16];
        let n = string_get_size(0, 1, STRING_UNITS_2, &mut buf);
        assert_eq!(n, 3);
        assert_eq!(&buf[..4], b"0 B\0");

        let n = string_get_size(500, 1, STRING_UNITS_2, &mut buf);
        assert_eq!(&buf[..n], b"500 B");

        let n = string_get_size(1024, 1, STRING_UNITS_2, &mut buf);
        assert_eq!(&buf[..n], b"1.00 KiB");

        let n = string_get_size(1000, 1, STRING_UNITS_10, &mut buf);
        assert_eq!(&buf[..n], b"1.00 kB");

        let n = string_get_size(1100, 1, STRING_UNITS_10, &mut buf);
        assert_eq!(&buf[..n], b"1.10 kB");
        let n = string_get_size(1100, 1, STRING_UNITS_2, &mut buf);
        assert_eq!(&buf[..n], b"1.07 KiB");

        let n = string_get_size(16384, 512, STRING_UNITS_10, &mut buf);
        assert_eq!(&buf[..n], b"8.39 MB");
        let n = string_get_size(16384, 512, STRING_UNITS_2, &mut buf);
        assert_eq!(&buf[..n], b"8.00 MiB");

        let n = string_get_size(u64::MAX, 4096, STRING_UNITS_10, &mut buf);
        assert_eq!(&buf[..n], b"75.6 ZB");
        let n = string_get_size(u64::MAX, 4096, STRING_UNITS_2, &mut buf);
        assert_eq!(&buf[..n], b"64.0 ZiB");

        let n = string_get_size(
            1024,
            1,
            STRING_UNITS_2 | STRING_UNITS_NO_SPACE | STRING_UNITS_NO_BYTES,
            &mut buf,
        );
        assert_eq!(&buf[..n], b"1.00Ki");

        let mut tiny = [0xffu8; 4];
        let n = string_get_size(1024, 1, STRING_UNITS_2, &mut tiny);
        assert_eq!(n, 8);
        assert_eq!(&tiny, b"1.0\0");
    }

    #[test]
    fn string_upper_and_lower_match_linux() {
        let mut dst = [0u8; 32];
        let n = string_upper(&mut dst, b"abcdefgh1234567890test").unwrap();
        assert_eq!(n, 22);
        assert_eq!(&dst[..n + 1], b"ABCDEFGH1234567890TEST\0");

        let n = string_upper(&mut dst, b"abCdeFgH1234567890TesT").unwrap();
        assert_eq!(&dst[..n + 1], b"ABCDEFGH1234567890TEST\0");

        let n = string_lower(&mut dst, b"ABCDEFGH1234567890TEST").unwrap();
        assert_eq!(&dst[..n + 1], b"abcdefgh1234567890test\0");

        let n = string_lower(&mut dst, b"abCdeFgH1234567890TesT").unwrap();
        assert_eq!(&dst[..n + 1], b"abcdefgh1234567890test\0");

        let mut mixed = *b"AbC\0zz";
        string_upper_inplace(&mut mixed);
        assert_eq!(&mixed, b"ABC\0zz");
        string_lower_inplace(&mut mixed);
        assert_eq!(&mixed, b"abc\0zz");

        let mut high = [0x80, b'a', 0];
        string_upper_inplace(&mut high);
        assert_eq!(&high, &[0x80, b'A', 0]);

        let mut tiny = [0u8; 2];
        assert_eq!(string_upper(&mut tiny, b"ab"), Err(Errno::Inval));
        assert_eq!(string_lower(&mut tiny, b"AB"), Err(Errno::Inval));
    }

    #[test]
    fn string_is_terminated_finds_nul_in_len() {
        assert!(string_is_terminated(b"abc\0", 4));
        assert!(!string_is_terminated(b"abc", 3));
        assert!(!string_is_terminated(b"abc\0", 3));
        assert!(!string_is_terminated(b"abc\0", 0));
        assert!(string_is_terminated(b"\0abc", 1));
        assert!(string_is_terminated(b"ab\0c", 8));
    }

    #[test]
    fn memweight_counts_set_bits() {
        assert_eq!(memweight(b"", 0), 0);
        assert_eq!(memweight(&[0], 1), 0);
        assert_eq!(memweight(&[0xff], 1), 8);
        assert_eq!(memweight(&[0x01, 0x80, 0xff], 3), 10);
        assert_eq!(memweight(&[0x01, 0x80, 0xff], 2), 2);
        assert_eq!(memweight(&[0xff], 8), 8);
        assert_eq!(memweight(&[0xaa, 0x55], 2), 8);
    }
}
