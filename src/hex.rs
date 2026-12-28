// SPDX-License-Identifier: GPL-2.0-only
//! Linux `lib/hexdump.c` helpers.
//!
//! `hex_to_bin` converts one ASCII hex digit to `0..=15`. Invalid input
//! returns `EINVAL`. Linux returns `-1` for the same case.
//! `hex2bin` writes `count` bytes from `2 * count` hex digits. Extra source
//! bytes are ignored. A short buffer or a bad digit returns `EINVAL`.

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
}
