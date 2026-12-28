// SPDX-License-Identifier: GPL-2.0
//! GF(2^128) multiplication matching Linux `lib/crypto/gf128mul.c`.
//!
//! `be128` stores two big-endian halves. `le128` stores the low half first.
//! Full `lle` multiplication is checked against the existing GHASH multiply.

const fn xda_be(i: u16) -> u16 {
    (if i & 0x80 != 0 { 0x4380 } else { 0 })
        ^ (if i & 0x40 != 0 { 0x21c0 } else { 0 })
        ^ (if i & 0x20 != 0 { 0x10e0 } else { 0 })
        ^ (if i & 0x10 != 0 { 0x0870 } else { 0 })
        ^ (if i & 0x08 != 0 { 0x0438 } else { 0 })
        ^ (if i & 0x04 != 0 { 0x021c } else { 0 })
        ^ (if i & 0x02 != 0 { 0x010e } else { 0 })
        ^ (if i & 0x01 != 0 { 0x0087 } else { 0 })
}

const fn xda_le(i: u16) -> u16 {
    (if i & 0x80 != 0 { 0xe100 } else { 0 })
        ^ (if i & 0x40 != 0 { 0x7080 } else { 0 })
        ^ (if i & 0x20 != 0 { 0x3840 } else { 0 })
        ^ (if i & 0x10 != 0 { 0x1c20 } else { 0 })
        ^ (if i & 0x08 != 0 { 0x0e10 } else { 0 })
        ^ (if i & 0x04 != 0 { 0x0708 } else { 0 })
        ^ (if i & 0x02 != 0 { 0x0384 } else { 0 })
        ^ (if i & 0x01 != 0 { 0x01c2 } else { 0 })
}

fn be64_at(data: &[u8; 16], offset: usize) -> u64 {
    u64::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

fn le64_at(data: &[u8; 16], offset: usize) -> u64 {
    u64::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

fn put_be64(data: &mut [u8; 16], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

fn put_le64(data: &mut [u8; 16], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn xor16(dst: &mut [u8; 16], src: &[u8; 16]) {
    for (out, byte) in dst.iter_mut().zip(src.iter()) {
        *out ^= *byte;
    }
}

/// Linux `gf128mul_x_lle`.
pub fn gf128mul_x_lle(r: &mut [u8; 16], x: &[u8; 16]) {
    let a = be64_at(x, 0);
    let b = be64_at(x, 8);
    let mask = if b & 1 != 0 { u64::MAX } else { 0 };
    put_be64(r, 8, (b >> 1) | (a << 63));
    put_be64(r, 0, (a >> 1) ^ (mask & (0xe1u64 << 56)));
}

/// Linux `gf128mul_x_bbe`.
pub fn gf128mul_x_bbe(r: &mut [u8; 16], x: &[u8; 16]) {
    let a = be64_at(x, 0);
    let b = be64_at(x, 8);
    let mask = if (a as i64) < 0 { u64::MAX } else { 0 };
    put_be64(r, 0, (a << 1) | (b >> 63));
    put_be64(r, 8, (b << 1) ^ (mask & 0x87));
}

/// Linux `gf128mul_x_ble`. `le128` stores the low half in the first 8 bytes.
pub fn gf128mul_x_ble(r: &mut [u8; 16], x: &[u8; 16]) {
    let b = le64_at(x, 0);
    let a = le64_at(x, 8);
    let mask = if (a as i64) < 0 { 0x87 } else { 0 };
    put_le64(r, 0, (b << 1) ^ mask);
    put_le64(r, 8, (a << 1) | (b >> 63));
}

/// Linux `gf128mul_x8_ble`.
pub fn gf128mul_x8_ble(r: &mut [u8; 16], x: &[u8; 16]) {
    let b = le64_at(x, 0);
    let a = le64_at(x, 8);
    let tt = u64::from(xda_be((a >> 56) as u16));
    put_le64(r, 8, (a << 8) | (b >> 56));
    put_le64(r, 0, (b << 8) ^ tt);
}

fn gf128mul_x8_lle(x: &mut [u8; 16]) {
    let a = be64_at(x, 0);
    let b = be64_at(x, 8);
    let tt = u64::from(xda_le((b & 0xff) as u16));
    put_be64(x, 8, (b >> 8) | (a << 56));
    put_be64(x, 0, (a >> 8) ^ (tt << 48));
}

/// Linux `gf128mul_lle`. Multiplies `r` by `b` in place.
pub fn gf128mul_lle(r: &mut [u8; 16], b: &[u8; 16]) {
    let mut p = [[0u8; 16]; 16];
    p[0] = *r;
    for i in 0..7 {
        let prev = p[2 * i];
        gf128mul_x_lle(&mut p[2 * i + 2], &prev);
    }
    *r = [0u8; 16];
    let mut i = 0usize;
    loop {
        let ch = b[15 - i];
        xor16(r, &p[usize::from(ch & 0x80 == 0)]);
        xor16(r, &p[2 + usize::from(ch & 0x40 == 0)]);
        xor16(r, &p[4 + usize::from(ch & 0x20 == 0)]);
        xor16(r, &p[6 + usize::from(ch & 0x10 == 0)]);
        xor16(r, &p[8 + usize::from(ch & 0x08 == 0)]);
        xor16(r, &p[10 + usize::from(ch & 0x04 == 0)]);
        xor16(r, &p[12 + usize::from(ch & 0x02 == 0)]);
        xor16(r, &p[14 + usize::from(ch & 0x01 == 0)]);
        i += 1;
        if i >= 16 {
            break;
        }
        gf128mul_x8_lle(r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ghash::{GhashKey, ghash, ghash_preparekey};

    #[test]
    fn gf128mul_x8_matches_eight_multiplies_by_x() {
        let start = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let mut by_x = start;
        for _ in 0..8 {
            let prev = by_x;
            gf128mul_x_ble(&mut by_x, &prev);
        }
        let mut by_x8 = [0u8; 16];
        gf128mul_x8_ble(&mut by_x8, &start);
        assert_eq!(by_x8, by_x);

        let mut lle = start;
        for _ in 0..8 {
            let prev = lle;
            gf128mul_x_lle(&mut lle, &prev);
        }
        let mut lle8 = start;
        gf128mul_x8_lle(&mut lle8);
        assert_eq!(lle8, lle);
    }

    #[test]
    fn gf128mul_lle_matches_ghash() {
        let key_bytes = [
            0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
            0x2b, 0x2e,
        ];
        let block = [
            0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
            0xfe, 0x78,
        ];
        let mut product = block;
        gf128mul_lle(&mut product, &key_bytes);
        let mut key = GhashKey::default();
        ghash_preparekey(&mut key, &key_bytes);
        let mut digest = [0u8; 16];
        ghash(&key, &block, &mut digest);
        assert_eq!(product, digest);
    }

    #[test]
    fn gf128mul_x_bbe_shifts_toward_low_bytes() {
        let mut x = [0u8; 16];
        x[15] = 1;
        let mut r = [0u8; 16];
        gf128mul_x_bbe(&mut r, &x);
        assert_eq!(r[15], 2);
        x = [0u8; 16];
        x[0] = 0x80;
        gf128mul_x_bbe(&mut r, &x);
        assert_eq!(r[15], 0x87);
    }
}
