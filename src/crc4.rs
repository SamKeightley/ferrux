// SPDX-License-Identifier: GPL-2.0-only
//! Linux CRC-4 helper from `lib/crc/crc4.c`.
//!
//! `crc4` folds 4-bit nibbles of a value with polynomial `0b10111`.

const CRC4_TAB: [u8; 16] = [
    0x0, 0x7, 0xe, 0x9, 0xb, 0xc, 0x5, 0x2, 0x1, 0x6, 0xf, 0x8, 0xa, 0xd, 0x4, 0x3,
];

/// Linux `crc4`. `c` is the starting CRC, `x` is the value, and `bits` is how
/// many low bits of `x` to include. `bits` is rounded up to a multiple of 4.
#[must_use]
pub fn crc4(mut c: u8, mut x: u64, bits: u32) -> u8 {
    let bits = bits.min(64);
    if bits == 0 {
        x = 0;
    } else if bits < 64 {
        x &= (1u64 << bits) - 1;
    }

    let mut bits = (bits + 3) & !3;
    while bits >= 4 {
        bits -= 4;
        let nibble = ((x >> bits) & 0xf) as u8;
        c = CRC4_TAB[usize::from((c ^ nibble) & 0x0f)];
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc4_matches_linux_table() {
        assert_eq!(crc4(0, 0, 0), 0);
        assert_eq!(crc4(0, 0, 4), 0);
        assert_eq!(crc4(0, 0xf, 4), 3);
        assert_eq!(crc4(0, 0x1234, 16), 2);
        assert_eq!(crc4(0, 0x12345, 17), 2);
        assert_eq!(crc4(0, u64::MAX, 64), 10);
        assert_eq!(crc4(0, 0xabc, 12), 2);
        assert_eq!(crc4(0xa, 0x5, 4), 3);
        assert_eq!(crc4(0, 0xff00, 8), 0);
        assert_eq!(crc4(0, 0x1234_ffff, 16), 9);
        // bits > 64 (including u32::MAX) must clamp to 64 without shift/add overflow.
        assert_eq!(crc4(0, u64::MAX, 65), crc4(0, u64::MAX, 64));
        assert_eq!(crc4(0, u64::MAX, u32::MAX), crc4(0, u64::MAX, 64));
    }
}
