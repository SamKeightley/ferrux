// SPDX-License-Identifier: GPL-2.0-only
//! Linux `lib/hexdump.c` helpers.
//!
//! `hex_to_bin` converts one ASCII hex digit to `0..=15`. Invalid input
//! returns `EINVAL`. Linux returns `-1` for the same case.
//! `hex2bin` writes `count` bytes from `2 * count` hex digits. Extra source
//! bytes are ignored. A short buffer or a bad digit returns `EINVAL`.
//! `bin2hex` writes lowercase hex and does not add a trailing NUL. It returns
//! the index after the last written digit.
//! `hex_dump_to_buffer` formats one line of hex plus optional ASCII. Group
//! sizes 2, 4, and 8 use little-endian words. Truncation still returns the
//! length that a full buffer would have held, excluding the NUL.
//! `print_hex_dump` writes every row into a caller buffer.
//! `mac_pton` parses `xx:xx:xx:xx:xx:xx`. Trailing bytes after those 17
//! characters are ignored. A short or malformed string returns `EINVAL`.

use crate::errno::Errno;

/// Linux `hex_to_bin`.
pub fn hex_to_bin(ch: u8) -> Result<u8, Errno> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'a'..=b'f' => Ok(ch - b'a' + 10),
        b'A'..=b'F' => Ok(ch - b'A' + 10),
        _ => Err(Errno::Inval),
    }
}

/// Linux `hex2bin`.
pub fn hex2bin(dst: &mut [u8], src: &[u8], count: usize) -> Result<(), Errno> {
    if dst.len() < count {
        return Err(Errno::Inval);
    }
    let need = count.checked_mul(2).ok_or(Errno::Inval)?;
    if src.len() < need {
        return Err(Errno::Inval);
    }
    let mut i = 0usize;
    while i < count {
        let hi = hex_to_bin(src[i * 2])?;
        let lo = hex_to_bin(src[i * 2 + 1])?;
        dst[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(())
}

const HEX_ASC: &[u8; 16] = b"0123456789abcdef";

/// Linux `bin2hex`. Returns the index after the last written hex digit.
pub fn bin2hex(dst: &mut [u8], src: &[u8], count: usize) -> Result<usize, Errno> {
    if src.len() < count {
        return Err(Errno::Inval);
    }
    let need = count.checked_mul(2).ok_or(Errno::Inval)?;
    if dst.len() < need {
        return Err(Errno::Inval);
    }
    let mut i = 0usize;
    while i < count {
        let byte = src[i];
        dst[i * 2] = HEX_ASC[(byte >> 4) as usize];
        dst[i * 2 + 1] = HEX_ASC[(byte & 0x0f) as usize];
        i += 1;
    }
    Ok(need)
}

/// Linux `hex_dump_to_buffer`.
#[allow(clippy::too_many_arguments)]
pub fn hex_dump_to_buffer(
    buf: &[u8],
    mut len: usize,
    mut rowsize: i32,
    mut groupsize: i32,
    linebuf: &mut [u8],
    linebuflen: usize,
    ascii: bool,
) -> usize {
    let linebuflen = core::cmp::min(linebuflen, linebuf.len());
    if rowsize != 16 && rowsize != 32 {
        rowsize = 16;
    }
    if len > buf.len() {
        len = buf.len();
    }
    if len > rowsize as usize {
        len = rowsize as usize;
    }
    if !is_power_of_two(groupsize) || groupsize > 8 {
        groupsize = 1;
    }
    if !len.is_multiple_of(groupsize as usize) {
        groupsize = 1;
    }
    let ngroups = len / groupsize as usize;
    let ascii_column = (rowsize as usize) * 2 + (rowsize as usize) / (groupsize as usize) + 1;
    let overflow = || {
        if ascii {
            ascii_column + len
        } else {
            (groupsize as usize * 2 + 1) * ngroups - usize::from(ngroups > 0)
        }
    };

    if linebuflen == 0 {
        return overflow();
    }
    if len == 0 {
        linebuf[0] = 0;
        return 0;
    }

    let mut lx = 0usize;
    if groupsize == 8 || groupsize == 4 || groupsize == 2 {
        let width = (groupsize as usize) * 2;
        let mut j = 0usize;
        while j < ngroups {
            let mut chunk = [0u8; 17];
            let mut n = 0usize;
            if j != 0 {
                chunk[0] = b' ';
                n = 1;
            }
            let word = read_le_word(buf, j * groupsize as usize, groupsize as usize);
            write_hex_word(&mut chunk[n..n + width], word, width);
            n += width;
            match append_snprintf(linebuf, linebuflen, lx, &chunk[..n]) {
                Ok(added) => lx += added,
                Err(()) => return overflow(),
            }
            j += 1;
        }
    } else {
        let mut j = 0usize;
        while j < len {
            if linebuflen < lx + 2 {
                return overflow_nul(linebuf, lx, overflow());
            }
            linebuf[lx] = HEX_ASC[(buf[j] >> 4) as usize];
            lx += 1;
            if linebuflen < lx + 2 {
                return overflow_nul(linebuf, lx, overflow());
            }
            linebuf[lx] = HEX_ASC[(buf[j] & 0x0f) as usize];
            lx += 1;
            if linebuflen < lx + 2 {
                return overflow_nul(linebuf, lx, overflow());
            }
            linebuf[lx] = b' ';
            lx += 1;
            j += 1;
        }
        if j != 0 {
            lx -= 1;
        }
    }

    if ascii {
        while lx < ascii_column {
            if linebuflen < lx + 2 {
                return overflow_nul(linebuf, lx, overflow());
            }
            linebuf[lx] = b' ';
            lx += 1;
        }
        let mut j = 0usize;
        while j < len {
            if linebuflen < lx + 2 {
                return overflow_nul(linebuf, lx, overflow());
            }
            let ch = buf[j];
            linebuf[lx] = if is_ascii_print(ch) { ch } else { b'.' };
            lx += 1;
            j += 1;
        }
    }

    linebuf[lx] = 0;
    lx
}

/// Linux `DUMP_PREFIX_NONE`.
pub const DUMP_PREFIX_NONE: i32 = 0;
/// Linux `DUMP_PREFIX_ADDRESS`.
pub const DUMP_PREFIX_ADDRESS: i32 = 1;
/// Linux `DUMP_PREFIX_OFFSET`.
pub const DUMP_PREFIX_OFFSET: i32 = 2;

/// Linux `print_hex_dump`, writing into `out` instead of the kernel log.
#[allow(clippy::too_many_arguments)]
pub fn print_hex_dump(
    out: &mut [u8],
    prefix_str: &[u8],
    prefix_type: i32,
    mut rowsize: i32,
    groupsize: i32,
    buf: &[u8],
    mut len: usize,
    ascii: bool,
    base_addr: u64,
) -> usize {
    if rowsize != 16 && rowsize != 32 {
        rowsize = 16;
    }
    if len > buf.len() {
        len = buf.len();
    }
    let mut written = 0usize;
    let mut i = 0usize;
    let mut remaining = len;
    while i < len {
        let linelen = core::cmp::min(remaining, rowsize as usize);
        remaining = remaining.saturating_sub(rowsize as usize);
        let mut linebuf = [0u8; 32 * 3 + 2 + 32 + 1];
        let linebuflen = linebuf.len();
        hex_dump_to_buffer(
            &buf[i..],
            linelen,
            rowsize,
            groupsize,
            &mut linebuf,
            linebuflen,
            ascii,
        );
        written = append_bytes(out, written, prefix_bytes(prefix_str));
        match prefix_type {
            DUMP_PREFIX_ADDRESS => {
                written = append_hex_u64(out, written, base_addr.wrapping_add(i as u64), 16);
                written = append_bytes(out, written, b": ");
            }
            DUMP_PREFIX_OFFSET => {
                written = append_hex_u64(out, written, i as u64, 8);
                written = append_bytes(out, written, b": ");
            }
            _ => {}
        }
        written = append_cstr(out, written, &linebuf);
        written = append_bytes(out, written, b"\n");
        i += rowsize as usize;
    }
    if !out.is_empty() {
        let end = written.min(out.len() - 1);
        out[end] = 0;
    }
    written
}

fn prefix_bytes(prefix_str: &[u8]) -> &[u8] {
    let mut end = 0usize;
    while end < prefix_str.len() && prefix_str[end] != 0 {
        end += 1;
    }
    &prefix_str[..end]
}

fn append_bytes(out: &mut [u8], mut written: usize, bytes: &[u8]) -> usize {
    for byte in bytes {
        if written + 1 < out.len() {
            out[written] = *byte;
        }
        written += 1;
    }
    written
}

fn append_cstr(out: &mut [u8], written: usize, bytes: &[u8]) -> usize {
    append_bytes(out, written, prefix_bytes(bytes))
}

fn append_hex_u64(out: &mut [u8], written: usize, mut value: u64, width: usize) -> usize {
    let mut digits = [0u8; 16];
    let mut i = width;
    while i > 0 {
        i -= 1;
        digits[i] = HEX_ASC[(value & 0x0f) as usize];
        value >>= 4;
    }
    append_bytes(out, written, &digits[..width])
}

fn overflow_nul(linebuf: &mut [u8], lx: usize, ret: usize) -> usize {
    if lx < linebuf.len() {
        linebuf[lx] = 0;
    }
    ret
}

fn append_snprintf(
    linebuf: &mut [u8],
    linebuflen: usize,
    lx: usize,
    bytes: &[u8],
) -> Result<usize, ()> {
    let ret = bytes.len();
    let avail = linebuflen.saturating_sub(lx);
    if ret >= avail {
        if avail > 0 {
            let n = avail - 1;
            linebuf[lx..lx + n].copy_from_slice(&bytes[..n]);
            linebuf[lx + n] = 0;
        }
        return Err(());
    }
    linebuf[lx..lx + ret].copy_from_slice(bytes);
    Ok(ret)
}

fn read_le_word(buf: &[u8], start: usize, width: usize) -> u64 {
    let mut value = 0u64;
    let mut i = 0usize;
    while i < width {
        value |= u64::from(buf[start + i]) << (8 * i);
        i += 1;
    }
    value
}

fn write_hex_word(dst: &mut [u8], mut value: u64, width: usize) {
    let mut i = width;
    while i > 0 {
        i -= 1;
        dst[i] = HEX_ASC[(value & 0x0f) as usize];
        value >>= 4;
    }
}

fn is_power_of_two(n: i32) -> bool {
    n > 0 && (n & (n - 1)) == 0
}

fn is_ascii_print(ch: u8) -> bool {
    crate::ctype::isascii(ch) && crate::ctype::isprint(ch)
}

const ETH_ALEN: usize = 6;
const MAC_ADDR_STR_LEN: usize = 3 * ETH_ALEN - 1;

/// Linux `mac_pton`.
pub fn mac_pton(s: &[u8]) -> Result<[u8; ETH_ALEN], Errno> {
    if crate::string::strnlen(s, MAC_ADDR_STR_LEN) < MAC_ADDR_STR_LEN {
        return Err(Errno::Inval);
    }
    let mut i = 0usize;
    while i < ETH_ALEN {
        if hex_to_bin(s[i * 3]).is_err() || hex_to_bin(s[i * 3 + 1]).is_err() {
            return Err(Errno::Inval);
        }
        if i != ETH_ALEN - 1 && s[i * 3 + 2] != b':' {
            return Err(Errno::Inval);
        }
        i += 1;
    }
    let mut mac = [0u8; ETH_ALEN];
    i = 0;
    while i < ETH_ALEN {
        let hi = hex_to_bin(s[i * 3])?;
        let lo = hex_to_bin(s[i * 3 + 1])?;
        mac[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_to_bin_accepts_digits_and_rejects_junk() {
        assert_eq!(hex_to_bin(b'0').unwrap(), 0);
        assert_eq!(hex_to_bin(b'9').unwrap(), 9);
        assert_eq!(hex_to_bin(b'a').unwrap(), 10);
        assert_eq!(hex_to_bin(b'f').unwrap(), 15);
        assert_eq!(hex_to_bin(b'A').unwrap(), 10);
        assert_eq!(hex_to_bin(b'F').unwrap(), 15);
        assert_eq!(hex_to_bin(b'g').unwrap_err(), Errno::Inval);
        assert_eq!(hex_to_bin(b'G').unwrap_err(), Errno::Inval);
        assert_eq!(hex_to_bin(b'/').unwrap_err(), Errno::Inval);
        assert_eq!(hex_to_bin(b':').unwrap_err(), Errno::Inval);
        assert_eq!(hex_to_bin(b' ').unwrap_err(), Errno::Inval);
        assert_eq!(hex_to_bin(0).unwrap_err(), Errno::Inval);
    }

    #[test]
    fn hex2bin_decodes_pairs_and_rejects_junk() {
        let mut out = [0u8; 3];
        hex2bin(&mut out, b"00aBff", 3).unwrap();
        assert_eq!(&out, &[0x00, 0xab, 0xff]);

        let mut prefix = [0u8; 1];
        hex2bin(&mut prefix, b"7eZZ", 1).unwrap();
        assert_eq!(prefix[0], 0x7e);

        let mut empty = [0xffu8; 1];
        hex2bin(&mut empty, b"", 0).unwrap();
        assert_eq!(empty[0], 0xff);

        let mut short_src = [0u8; 2];
        assert_eq!(
            hex2bin(&mut short_src, b"abc", 2).unwrap_err(),
            Errno::Inval
        );

        let mut bad = [0u8; 1];
        assert_eq!(hex2bin(&mut bad, b"0g", 1).unwrap_err(), Errno::Inval);
        assert_eq!(hex2bin(&mut bad, b"0\0", 1).unwrap_err(), Errno::Inval);

        let mut short_dst = [0u8; 1];
        assert_eq!(
            hex2bin(&mut short_dst, b"aabb", 2).unwrap_err(),
            Errno::Inval
        );
    }

    #[test]
    fn bin2hex_writes_lowercase_without_nul() {
        let mut out = [0xffu8; 7];
        let end = bin2hex(&mut out, &[0x00, 0xab, 0xff], 3).unwrap();
        assert_eq!(end, 6);
        assert_eq!(&out[..6], b"00abff");
        assert_eq!(out[6], 0xff);

        let mut empty = [0xaau8; 1];
        assert_eq!(bin2hex(&mut empty, &[], 0).unwrap(), 0);
        assert_eq!(empty[0], 0xaa);

        let mut short_dst = [0u8; 3];
        assert_eq!(
            bin2hex(&mut short_dst, &[0x11, 0x22], 2).unwrap_err(),
            Errno::Inval
        );

        let mut short_src = [0u8; 4];
        assert_eq!(
            bin2hex(&mut short_src, &[0x11], 2).unwrap_err(),
            Errno::Inval
        );
    }

    #[test]
    fn hex_dump_to_buffer_formats_one_line() {
        let data = [
            0x40u8, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f,
        ];
        let mut line = [0u8; 80];
        let n = hex_dump_to_buffer(&data, 16, 16, 1, &mut line, 80, true);
        assert_eq!(n, 65);
        assert_eq!(
            core::str::from_utf8(&line[..n]).unwrap(),
            "40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f  @ABCDEFGHIJKLMNO"
        );

        let raw = [
            0xbeu8, 0x32, 0xdb, 0x7b, 0x0a, 0x18, 0x93, 0xb2, 0x70, 0xba, 0xc4, 0x24, 0x7d, 0x83,
            0x34, 0x9b,
        ];
        let mut le = [0u8; 80];
        let n = hex_dump_to_buffer(&raw, 16, 16, 2, &mut le, 80, false);
        assert_eq!(n, 39);
        assert_eq!(
            core::str::from_utf8(&le[..n]).unwrap(),
            "32be 7bdb 180a b293 ba70 24c4 837d 9b34"
        );

        let mut short = [0u8; 8];
        let n = hex_dump_to_buffer(&data, 16, 16, 1, &mut short, 8, false);
        assert_eq!(n, 47);
        assert_eq!(&short[..7], b"40 41 4");
        assert_eq!(short[7], 0);

        let mut empty = [0xffu8; 4];
        assert_eq!(hex_dump_to_buffer(&data, 0, 16, 1, &mut empty, 4, true), 0);
        assert_eq!(empty[0], 0);
    }

    const DATA_B: [u8; 32] = [
        0xbe, 0x32, 0xdb, 0x7b, 0x0a, 0x18, 0x93, 0xb2, 0x70, 0xba, 0xc4, 0x24, 0x7d, 0x83, 0x34,
        0x9b, 0xa6, 0x9c, 0x31, 0xad, 0x9c, 0x0f, 0xac, 0xe9, 0x4c, 0xd1, 0x19, 0x99, 0x43, 0xb1,
        0xaf, 0x0c,
    ];

    #[test]
    fn hex_dump_to_buffer_matches_test_hexdump() {
        let mut line = [0u8; 32 * 3 + 2 + 32 + 1];
        let line_len = line.len();
        let n = hex_dump_to_buffer(&DATA_B, 16, 16, 1, &mut line, line_len, true);
        assert_eq!(
            core::str::from_utf8(&line[..n]).unwrap(),
            "be 32 db 7b 0a 18 93 b2 70 ba c4 24 7d 83 34 9b  .2.{....p..$}.4."
        );

        let n = hex_dump_to_buffer(&DATA_B, 16, 16, 4, &mut line, line_len, false);
        assert_eq!(
            core::str::from_utf8(&line[..n]).unwrap(),
            "7bdb32be b293180a 24c4ba70 9b34837d"
        );
    }

    #[test]
    fn print_hex_dump_matches_hexdump_c_examples() {
        let data = [
            0x40u8, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f,
        ];
        let mut out = [0u8; 96];
        let n = print_hex_dump(
            &mut out,
            b"\0",
            DUMP_PREFIX_OFFSET,
            16,
            1,
            &data,
            16,
            true,
            0,
        );
        assert_eq!(
            core::str::from_utf8(&out[..n]).unwrap(),
            "00000000: 40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f  @ABCDEFGHIJKLMNO\n"
        );

        let mut two = [0u8; 192];
        let n = print_hex_dump(
            &mut two,
            b"raw data: \0",
            DUMP_PREFIX_OFFSET,
            16,
            1,
            &DATA_B,
            32,
            true,
            0,
        );
        let text = core::str::from_utf8(&two[..n]).unwrap();
        assert!(text.starts_with(
            "raw data: 00000000: be 32 db 7b 0a 18 93 b2 70 ba c4 24 7d 83 34 9b  .2.{....p..$}.4.\n"
        ));
        assert!(text.contains(
            "raw data: 00000010: a6 9c 31 ad 9c 0f ac e9 4c d1 19 99 43 b1 af 0c  ..1.....L...C...\n"
        ));

        let mut addr = [0u8; 96];
        let n = print_hex_dump(
            &mut addr,
            b"\0",
            DUMP_PREFIX_ADDRESS,
            16,
            4,
            &DATA_B,
            16,
            true,
            0xffff_ffff_8808_9af0,
        );
        assert!(
            core::str::from_utf8(&addr[..n])
                .unwrap()
                .starts_with("ffffffff88089af0: 7bdb32be b293180a 24c4ba70 9b34837d  ")
        );
    }

    #[test]
    fn mac_pton_parses_colon_separated_hex() {
        assert_eq!(
            mac_pton(b"00:11:22:33:44:55\0").unwrap(),
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
        );
        assert_eq!(
            mac_pton(b"aa:BB:cc:DD:ee:FF").unwrap(),
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
        );
        assert_eq!(
            mac_pton(b"00:11:22:33:44:55xyz").unwrap(),
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
        );
        assert_eq!(mac_pton(b"00:11:22:33:44:5\0").unwrap_err(), Errno::Inval);
        assert_eq!(mac_pton(b"00-11-22-33-44-55\0").unwrap_err(), Errno::Inval);
        assert_eq!(mac_pton(b"00:11:22:33:44:5g\0").unwrap_err(), Errno::Inval);
        assert_eq!(mac_pton(b"\0").unwrap_err(), Errno::Inval);
    }
}
