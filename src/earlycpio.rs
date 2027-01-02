// SPDX-License-Identifier: GPL-2.0-only
//! Early uncompressed cpio search matching Linux `lib/earlycpio.c`.
//!
//! `find_cpio_data` walks a newc or crc cpio archive and returns the first
//! regular file whose name starts with `path`. The returned name is the
//! remainder after that prefix, truncated to `MAX_CPIO_FILE_NAME`.

use crate::string::sized_strscpy;

/// Linux `MAX_CPIO_FILE_NAME`.
pub const MAX_CPIO_FILE_NAME: usize = 18;

const C_NFIELDS: usize = 14;
const CPIO_HEADER_LEN: usize = 8 * C_NFIELDS - 2;
const C_MAGIC: usize = 0;
const C_MODE: usize = 2;
const C_FILESIZE: usize = 7;
const C_NAMESIZE: usize = 12;
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;

/// Linux `struct cpio_data`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpioData<'a> {
    /// File contents, or `None` when no match was found.
    pub data: Option<&'a [u8]>,
    /// File name with the search path removed, NUL-terminated.
    pub name: [u8; MAX_CPIO_FILE_NAME],
}

impl CpioData<'_> {
    fn empty() -> Self {
        Self {
            data: None,
            name: [0; MAX_CPIO_FILE_NAME],
        }
    }
}

/// Linux `find_cpio_data`.
///
/// `path` is the directory prefix, including the trailing slash, or the full
/// member name. On a match, `nextoff` is the offset of the next member.
pub fn find_cpio_data<'a>(path: &[u8], data: &'a [u8], nextoff: Option<&mut i64>) -> CpioData<'a> {
    let mut found = CpioData::empty();
    let mut pos = 0usize;
    let mut len = data.len();
    while len > CPIO_HEADER_LEN {
        if data.get(pos).copied().unwrap_or(1) == 0 {
            pos = pos.saturating_add(4);
            len = len.saturating_sub(4);
            continue;
        }
        let Some(fields) = parse_header(data, pos) else {
            return found;
        };
        pos += CPIO_HEADER_LEN;
        len -= CPIO_HEADER_LEN;
        let Some(name_end) = pos.checked_add(fields[C_NAMESIZE] as usize) else {
            return found;
        };
        let Some(dptr) = align4(name_end) else {
            return found;
        };
        let Some(data_end) = dptr.checked_add(fields[C_FILESIZE] as usize) else {
            return found;
        };
        let Some(nptr) = align4(data_end) else {
            return found;
        };
        let buf_end = match pos.checked_add(len) {
            Some(end) => end,
            None => return found,
        };
        if nptr > buf_end || dptr < pos || nptr < dptr || nptr > data.len() {
            return found;
        }
        let namesize = fields[C_NAMESIZE] as usize;
        let path_end = match pos.checked_add(path.len()) {
            Some(end) => end,
            None => return found,
        };
        if fields[C_MODE] & S_IFMT == S_IFREG
            && namesize >= path.len()
            && data.get(pos..path_end) == Some(path)
        {
            if let Some(slot) = nextoff {
                *slot = nptr as i64;
            }
            let rest = data.get(path_end..name_end.min(data.len())).unwrap_or(&[]);
            let _ = sized_strscpy(&mut found.name, rest, MAX_CPIO_FILE_NAME);
            found.data = data.get(dptr..data_end);
            return found;
        }
        let skip = nptr - pos;
        if skip > len {
            return found;
        }
        len -= skip;
        pos = nptr;
    }
    found
}

fn parse_header(data: &[u8], pos: usize) -> Option<[u32; C_NFIELDS]> {
    let mut fields = [0u32; C_NFIELDS];
    let mut at = pos;
    let mut width = 6usize;
    let mut i = 0usize;
    while i < C_NFIELDS {
        let mut value = 0u32;
        let mut left = width;
        while left > 0 {
            left -= 1;
            let digit = hex_digit(*data.get(at)?)?;
            value = (value << 4) + digit;
            at += 1;
        }
        fields[i] = value;
        i += 1;
        width = 8;
    }
    let magic = fields[C_MAGIC];
    if magic.wrapping_sub(0x0007_0701) > 1 {
        return None;
    }
    Some(fields)
}

fn hex_digit(c: u8) -> Option<u32> {
    let digit = c.wrapping_sub(b'0');
    if digit < 10 {
        return Some(u32::from(digit));
    }
    let letter = (c | 0x20).wrapping_sub(b'a');
    if letter < 6 {
        return Some(u32::from(letter) + 10);
    }
    None
}

fn align4(value: usize) -> Option<usize> {
    Some(value.checked_add(3)? & !3)
}

#[cfg(test)]
#[path = "earlycpio_tests.rs"]
mod tests;
