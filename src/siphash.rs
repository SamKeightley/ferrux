// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
//! SipHash matching Linux `lib/crypto/siphash.c`.
//!
//! `siphash` is SipHash2-4. This port sets `BITS_PER_LONG = 64`, so `hsiphash`
//! is SipHash1-3 and returns the low 32 bits of that 64-bit result.

use core::fmt;

use crate::memneq::memzero_explicit_u64;

/// Linux `SIPHASH_CONST_0`.
const SIPHASH_CONST_0: u64 = 0x736f_6d65_7073_6575;
/// Linux `SIPHASH_CONST_1`.
const SIPHASH_CONST_1: u64 = 0x646f_7261_6e64_6f6d;
/// Linux `SIPHASH_CONST_2`.
const SIPHASH_CONST_2: u64 = 0x6c79_6765_6e65_7261;
/// Linux `SIPHASH_CONST_3`.
const SIPHASH_CONST_3: u64 = 0x7465_6462_7974_6573;

/// Linux `siphash_key_t`.
#[derive(Clone, Copy)]
pub struct SiphashKey {
    /// Two 64-bit key words.
    pub key: [u64; 2],
}

impl fmt::Debug for SiphashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiphashKey")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Linux `hsiphash_key_t` on a 64-bit kernel.
pub type HsiphashKey = SiphashKey;

impl SiphashKey {
    /// Build a key from two 64-bit words.
    #[must_use]
    pub const fn new(k0: u64, k1: u64) -> Self {
        Self { key: [k0, k1] }
    }

    /// Explicitly zeroize the SipHash key words.
    pub fn zeroize(&mut self) {
        memzero_explicit_u64(&mut self.key);
    }
}

/// Linux `siphash_key_is_zero`.
#[must_use]
pub fn siphash_key_is_zero(key: &SiphashKey) -> bool {
    (key.key[0] | key.key[1]) == 0
}

fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

fn preamble(len: usize, key: &SiphashKey) -> (u64, u64, u64, u64, u64) {
    let mut v0 = SIPHASH_CONST_0;
    let mut v1 = SIPHASH_CONST_1;
    let mut v2 = SIPHASH_CONST_2;
    let mut v3 = SIPHASH_CONST_3;
    let b = (len as u64) << 56;
    v3 ^= key.key[1];
    v2 ^= key.key[0];
    v1 ^= key.key[1];
    v0 ^= key.key[0];
    (v0, v1, v2, v3, b)
}

fn postamble(
    mut v0: u64,
    mut v1: u64,
    mut v2: u64,
    mut v3: u64,
    b: u64,
    compress_rounds: u32,
    final_rounds: u32,
) -> u64 {
    v3 ^= b;
    for _ in 0..compress_rounds {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^= b;
    v2 ^= 0xff;
    for _ in 0..final_rounds {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    (v0 ^ v1) ^ (v2 ^ v3)
}

fn le64_at(data: &[u8], offset: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&data[offset..offset + 8]);
    u64::from_le_bytes(buf)
}

fn tail_bytes(data: &[u8], start: usize) -> u64 {
    let mut b = 0u64;
    for (i, byte) in data[start..].iter().enumerate() {
        b |= u64::from(*byte) << (8 * i);
    }
    b
}

fn hash_bytes(data: &[u8], key: &SiphashKey, compress_rounds: u32, final_rounds: u32) -> u64 {
    let (mut v0, mut v1, mut v2, mut v3, mut b) = preamble(data.len(), key);
    let full = data.len() - (data.len() % 8);
    let mut offset = 0;
    while offset < full {
        let m = le64_at(data, offset);
        v3 ^= m;
        for _ in 0..compress_rounds {
            sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        }
        v0 ^= m;
        offset += 8;
    }
    b |= tail_bytes(data, full);
    postamble(v0, v1, v2, v3, b, compress_rounds, final_rounds)
}

fn mix_u64(
    v0: &mut u64,
    v1: &mut u64,
    v2: &mut u64,
    v3: &mut u64,
    word: u64,
    compress_rounds: u32,
) {
    *v3 ^= word;
    for _ in 0..compress_rounds {
        sipround(v0, v1, v2, v3);
    }
    *v0 ^= word;
}

/// Linux `siphash`.
#[must_use]
pub fn siphash(data: &[u8], key: &SiphashKey) -> u64 {
    hash_bytes(data, key, 2, 4)
}

/// Linux `__siphash_unaligned`. Same result as [`siphash`] on a byte slice.
#[must_use]
pub fn siphash_unaligned(data: &[u8], key: &SiphashKey) -> u64 {
    siphash(data, key)
}

/// Linux `__siphash_aligned`. Same result as [`siphash`] on a byte slice.
#[must_use]
pub fn siphash_aligned(data: &[u8], key: &SiphashKey) -> u64 {
    siphash(data, key)
}

/// Linux `siphash_1u64`.
#[must_use]
pub fn siphash_1u64(first: u64, key: &SiphashKey) -> u64 {
    let (mut v0, mut v1, mut v2, mut v3, b) = preamble(8, key);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, first, 2);
    postamble(v0, v1, v2, v3, b, 2, 4)
}

/// Linux `siphash_2u64`.
#[must_use]
pub fn siphash_2u64(first: u64, second: u64, key: &SiphashKey) -> u64 {
    let (mut v0, mut v1, mut v2, mut v3, b) = preamble(16, key);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, first, 2);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, second, 2);
    postamble(v0, v1, v2, v3, b, 2, 4)
}

/// Linux `siphash_3u64`.
#[must_use]
pub fn siphash_3u64(first: u64, second: u64, third: u64, key: &SiphashKey) -> u64 {
    let (mut v0, mut v1, mut v2, mut v3, b) = preamble(24, key);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, first, 2);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, second, 2);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, third, 2);
    postamble(v0, v1, v2, v3, b, 2, 4)
}

/// Linux `siphash_4u64`.
#[must_use]
pub fn siphash_4u64(first: u64, second: u64, third: u64, forth: u64, key: &SiphashKey) -> u64 {
    let (mut v0, mut v1, mut v2, mut v3, b) = preamble(32, key);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, first, 2);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, second, 2);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, third, 2);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, forth, 2);
    postamble(v0, v1, v2, v3, b, 2, 4)
}

/// Linux `siphash_1u32`.
#[must_use]
pub fn siphash_1u32(first: u32, key: &SiphashKey) -> u64 {
    let (v0, v1, v2, v3, mut b) = preamble(4, key);
    b |= u64::from(first);
    postamble(v0, v1, v2, v3, b, 2, 4)
}

/// Linux `siphash_2u32`.
#[must_use]
pub fn siphash_2u32(first: u32, second: u32, key: &SiphashKey) -> u64 {
    siphash_1u64((u64::from(second) << 32) | u64::from(first), key)
}

/// Linux `siphash_3u32`.
#[must_use]
pub fn siphash_3u32(first: u32, second: u32, third: u32, key: &SiphashKey) -> u64 {
    let combined = (u64::from(second) << 32) | u64::from(first);
    let (mut v0, mut v1, mut v2, mut v3, mut b) = preamble(12, key);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, combined, 2);
    b |= u64::from(third);
    postamble(v0, v1, v2, v3, b, 2, 4)
}

/// Linux `siphash_4u32`.
#[must_use]
pub fn siphash_4u32(first: u32, second: u32, third: u32, forth: u32, key: &SiphashKey) -> u64 {
    siphash_2u64(
        (u64::from(second) << 32) | u64::from(first),
        (u64::from(forth) << 32) | u64::from(third),
        key,
    )
}

/// Linux `hsiphash`. On 64-bit this is SipHash1-3 truncated to 32 bits.
#[must_use]
pub fn hsiphash(data: &[u8], key: &HsiphashKey) -> u32 {
    hash_bytes(data, key, 1, 3) as u32
}

/// Linux `__hsiphash_unaligned`.
#[must_use]
pub fn hsiphash_unaligned(data: &[u8], key: &HsiphashKey) -> u32 {
    hsiphash(data, key)
}

/// Linux `__hsiphash_aligned`.
#[must_use]
pub fn hsiphash_aligned(data: &[u8], key: &HsiphashKey) -> u32 {
    hsiphash(data, key)
}

/// Linux `hsiphash_1u32` on a 64-bit kernel.
#[must_use]
pub fn hsiphash_1u32(first: u32, key: &HsiphashKey) -> u32 {
    let (v0, v1, v2, v3, mut b) = preamble(4, key);
    b |= u64::from(first);
    postamble(v0, v1, v2, v3, b, 1, 3) as u32
}

/// Linux `hsiphash_2u32` on a 64-bit kernel.
#[must_use]
pub fn hsiphash_2u32(first: u32, second: u32, key: &HsiphashKey) -> u32 {
    let combined = (u64::from(second) << 32) | u64::from(first);
    let (mut v0, mut v1, mut v2, mut v3, b) = preamble(8, key);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, combined, 1);
    postamble(v0, v1, v2, v3, b, 1, 3) as u32
}

/// Linux `hsiphash_3u32` on a 64-bit kernel.
#[must_use]
pub fn hsiphash_3u32(first: u32, second: u32, third: u32, key: &HsiphashKey) -> u32 {
    let combined = (u64::from(second) << 32) | u64::from(first);
    let (mut v0, mut v1, mut v2, mut v3, mut b) = preamble(12, key);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, combined, 1);
    b |= u64::from(third);
    postamble(v0, v1, v2, v3, b, 1, 3) as u32
}

/// Linux `hsiphash_4u32` on a 64-bit kernel.
#[must_use]
pub fn hsiphash_4u32(first: u32, second: u32, third: u32, forth: u32, key: &HsiphashKey) -> u32 {
    let mut combined = (u64::from(second) << 32) | u64::from(first);
    let (mut v0, mut v1, mut v2, mut v3, b) = preamble(16, key);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, combined, 1);
    combined = (u64::from(forth) << 32) | u64::from(third);
    mix_u64(&mut v0, &mut v1, &mut v2, &mut v3, combined, 1);
    postamble(v0, v1, v2, v3, b, 1, 3) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: SiphashKey = SiphashKey::new(0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);

    const TEST_VECTORS_SIPHASH: [u64; 64] = [
        0x726f_db47_dd0e_0e31,
        0x74f8_39c5_93dc_67fd,
        0x0d6c_8009_d9a9_4f5a,
        0x8567_6696_d7fb_7e2d,
        0xcf27_94e0_2771_87b7,
        0x1876_5564_cd99_a68d,
        0xcbc9_466e_58fe_e3ce,
        0xab02_00f5_8b01_d137,
        0x93f5_f579_9a93_2462,
        0x9e00_82df_0ba9_e4b0,
        0x7a5d_bbc5_94dd_b9f3,
        0xf4b3_2f46_226b_ada7,
        0x751e_8fbc_860e_e5fb,
        0x14ea_5627_c084_3d90,
        0xf723_ca90_8e7a_f2ee,
        0xa129_ca61_49be_45e5,
        0x3f2a_cc7f_57c2_9bdb,
        0x699a_e9f5_2cbe_4794,
        0x4bc1_b3f0_968d_d39c,
        0xbb6d_c91d_a779_61bd,
        0xbed6_5cf2_1aa2_ee98,
        0xd0f2_cbb0_2e3b_67c7,
        0x9353_6795_e3a3_3e88,
        0xa80c_038c_cd5c_cec8,
        0xb8ad_50c6_f649_af94,
        0xbce1_92de_8a85_b8ea,
        0x17d8_35b8_5bbb_15f3,
        0x2f2e_6163_076b_cfad,
        0xde4d_aaac_a71d_c9a5,
        0xa6a2_5066_8795_6571,
        0xad87_a353_5c49_ef28,
        0x32d8_92fa_d841_c342,
        0x7127_512f_72f2_7cce,
        0xa7f3_2346_f959_78e3,
        0x12e0_b01a_bb05_1238,
        0x15e0_34d4_0fa1_97ae,
        0x314d_ffbe_0815_a3b4,
        0x0279_90f0_2962_3981,
        0xcadc_d4e5_9ef4_0c4d,
        0x9abf_d876_6a33_735c,
        0x0e3e_a96b_5304_a7d0,
        0xad0c_42d6_fc58_5992,
        0x1873_06c8_9bc2_15a9,
        0xd4a6_0abc_f379_2b95,
        0xf935_451d_e4f2_1df2,
        0xa953_8f04_1975_5787,
        0xdb9a_cddf_f56c_a510,
        0xd06c_98cd_5c09_75eb,
        0xe612_a3cb_9ecb_a951,
        0xc766_e62c_fcad_af96,
        0xee64_435a_9752_fe72,
        0xa192_d576_b245_165a,
        0x0a87_87bf_8ecb_74b2,
        0x81b3_e73d_20b4_9b6f,
        0x7fa8_220b_a3b2_ecea,
        0x2457_31c1_3ca4_2499,
        0xb78d_bfaf_3a8d_83bd,
        0xea1a_d565_322a_1a0b,
        0x60e6_1c23_a379_5013,
        0x6606_d7e4_4628_2b93,
        0x6ca4_ecb1_5c5f_91e1,
        0x9f62_6da1_5c96_25f3,
        0xe51b_3860_8ef2_5f57,
        0x958a_324c_eb06_4572,
    ];

    const TEST_VECTORS_HSIPHASH: [u32; 64] = [
        0x050f_c4dc,
        0x7d57_ca93,
        0x4dc7_d44d,
        0xe7dd_f7fb,
        0x88d3_8328,
        0x4953_3b67,
        0xc59f_22a7,
        0x9bb1_1140,
        0x8d29_9a8e,
        0x6c06_3de4,
        0x92ff_097f,
        0xf94d_c352,
        0x57b4_d9a2,
        0x1229_ffa7,
        0xc0f9_5d34,
        0x2a51_9956,
        0x7d90_8b66,
        0x63db_d80c,
        0xb473_e63e,
        0x8d29_7d1c,
        0xa6cc_e040,
        0x2b45_f844,
        0xa320_872e,
        0xdae6_c123,
        0x6734_9c8c,
        0x705b_0979,
        0xca99_13a5,
        0x4ade_3b35,
        0xef6c_d00d,
        0x4ab1_e1f4,
        0x43c5_e663,
        0x8c21_d1bc,
        0x16a7_b60d,
        0x7a8f_f9bf,
        0x1f2a_753e,
        0xbf18_6b91,
        0xada2_6206,
        0xa3c3_3057,
        0xae3a_36a1,
        0x7b10_8392,
        0x99e4_1531,
        0x3f1a_d944,
        0xc813_8825,
        0xc289_49a6,
        0xfaf8_876b,
        0x9f04_2196,
        0x68b1_d623,
        0x8b51_14fd,
        0xdf07_4c46,
        0x12cc_86b3,
        0x0a52_098f,
        0x9d29_2f9a,
        0xa2f4_1f12,
        0x43a7_1ed0,
        0x73f0_bce6,
        0x70a7_e980,
        0x243c_6d75,
        0xfdb7_1513,
        0xa67d_8a08,
        0xb7e8_f148,
        0xf7a6_44ee,
        0x0f18_37f2,
        0x4b66_94e0,
        0xb7bb_b3a8,
    ];

    #[test]
    fn siphash_matches_linux_kunit() {
        let mut input = [0u8; 64];
        for i in 0..64 {
            input[i] = i as u8;
            assert_eq!(siphash(&input[..i], &TEST_KEY), TEST_VECTORS_SIPHASH[i]);
            assert_eq!(
                siphash_unaligned(&input[..i], &TEST_KEY),
                TEST_VECTORS_SIPHASH[i]
            );
            assert_eq!(hsiphash(&input[..i], &TEST_KEY), TEST_VECTORS_HSIPHASH[i]);
        }
        assert_eq!(
            siphash_1u64(0x0706_0504_0302_0100, &TEST_KEY),
            TEST_VECTORS_SIPHASH[8]
        );
        assert_eq!(
            siphash_2u64(0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908, &TEST_KEY),
            TEST_VECTORS_SIPHASH[16]
        );
        assert_eq!(
            siphash_3u64(
                0x0706_0504_0302_0100,
                0x0f0e_0d0c_0b0a_0908,
                0x1716_1514_1312_1110,
                &TEST_KEY
            ),
            TEST_VECTORS_SIPHASH[24]
        );
        assert_eq!(
            siphash_4u64(
                0x0706_0504_0302_0100,
                0x0f0e_0d0c_0b0a_0908,
                0x1716_1514_1312_1110,
                0x1f1e_1d1c_1b1a_1918,
                &TEST_KEY
            ),
            TEST_VECTORS_SIPHASH[32]
        );
        assert_eq!(
            siphash_1u32(0x0302_0100, &TEST_KEY),
            TEST_VECTORS_SIPHASH[4]
        );
        assert_eq!(
            siphash_2u32(0x0302_0100, 0x0706_0504, &TEST_KEY),
            TEST_VECTORS_SIPHASH[8]
        );
        assert_eq!(
            siphash_3u32(0x0302_0100, 0x0706_0504, 0x0b0a_0908, &TEST_KEY),
            TEST_VECTORS_SIPHASH[12]
        );
        assert_eq!(
            siphash_4u32(
                0x0302_0100,
                0x0706_0504,
                0x0b0a_0908,
                0x0f0e_0d0c,
                &TEST_KEY
            ),
            TEST_VECTORS_SIPHASH[16]
        );
        assert_eq!(
            hsiphash_1u32(0x0302_0100, &TEST_KEY),
            TEST_VECTORS_HSIPHASH[4]
        );
        assert_eq!(
            hsiphash_2u32(0x0302_0100, 0x0706_0504, &TEST_KEY),
            TEST_VECTORS_HSIPHASH[8]
        );
        assert_eq!(
            hsiphash_3u32(0x0302_0100, 0x0706_0504, 0x0b0a_0908, &TEST_KEY),
            TEST_VECTORS_HSIPHASH[12]
        );
        assert_eq!(
            hsiphash_4u32(
                0x0302_0100,
                0x0706_0504,
                0x0b0a_0908,
                0x0f0e_0d0c,
                &TEST_KEY
            ),
            TEST_VECTORS_HSIPHASH[16]
        );
        assert!(siphash_key_is_zero(&SiphashKey::new(0, 0)));
        assert!(!siphash_key_is_zero(&TEST_KEY));
    }
}
