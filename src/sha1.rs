// SPDX-License-Identifier: GPL-2.0
//! SHA-1 and HMAC-SHA1 matching Linux `lib/crypto/sha1.c`.
//!
//! Digests are 20 bytes. Blocks are 64 bytes. `sha1_final` zeroizes the context.

use core::fmt;

use crate::memneq::{memzero_explicit, memzero_explicit_u32};

/// Linux `SHA1_DIGEST_SIZE`.
pub const SHA1_DIGEST_SIZE: usize = 20;
/// Linux `SHA1_BLOCK_SIZE`.
pub const SHA1_BLOCK_SIZE: usize = 64;

const SHA1_H0: u32 = 0x6745_2301;
const SHA1_H1: u32 = 0xefcd_ab89;
const SHA1_H2: u32 = 0x98ba_dcfe;
const SHA1_H3: u32 = 0x1032_5476;
const SHA1_H4: u32 = 0xc3d2_e1f0;
const HMAC_IPAD: u8 = 0x36;
const HMAC_OPAD: u8 = 0x5c;

/// Linux `sha1_zero_message_hash`.
pub const SHA1_ZERO_MESSAGE_HASH: [u8; SHA1_DIGEST_SIZE] = [
    0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90,
    0xaf, 0xd8, 0x07, 0x09,
];

/// Linux `sha1_block_state`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sha1BlockState {
    h: [u32; 5],
}

/// Linux `sha1_ctx`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sha1Ctx {
    state: Sha1BlockState,
    bytecount: u64,
    buf: [u8; SHA1_BLOCK_SIZE],
}

/// Linux `hmac_sha1_key`.
#[derive(Clone)]
pub struct HmacSha1Key {
    istate: Sha1BlockState,
    ostate: Sha1BlockState,
}

/// Linux `hmac_sha1_ctx`.
#[derive(Clone)]
pub struct HmacSha1Ctx {
    sha_ctx: Sha1Ctx,
    ostate: Sha1BlockState,
}

impl fmt::Debug for HmacSha1Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacSha1Key")
            .field("istate", &"[REDACTED]")
            .field("ostate", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for HmacSha1Ctx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacSha1Ctx")
            .field("sha_ctx", &"[REDACTED]")
            .field("ostate", &"[REDACTED]")
            .finish()
    }
}

impl Drop for Sha1Ctx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for HmacSha1Key {
    fn drop(&mut self) {
        memzero_explicit_u32(&mut self.istate.h);
        memzero_explicit_u32(&mut self.ostate.h);
    }
}

impl Drop for HmacSha1Ctx {
    fn drop(&mut self) {
        self.sha_ctx.zeroize();
        memzero_explicit_u32(&mut self.ostate.h);
    }
}

impl Sha1BlockState {
    const fn iv() -> Self {
        Self {
            h: [SHA1_H0, SHA1_H1, SHA1_H2, SHA1_H3, SHA1_H4],
        }
    }
}

impl Sha1Ctx {
    /// Linux `sha1_init`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Sha1BlockState::iv(),
            bytecount: 0,
            buf: [0; SHA1_BLOCK_SIZE],
        }
    }

    fn zeroize(&mut self) {
        memzero_explicit_u32(&mut self.state.h);
        self.bytecount = 0;
        memzero_explicit(&mut self.buf);
    }
}

impl Default for Sha1Ctx {
    fn default() -> Self {
        Self::new()
    }
}

fn be32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn sha1_block(state: &mut Sha1BlockState, data: &[u8; SHA1_BLOCK_SIZE]) {
    let mut w = [0u32; 16];
    let mut a = state.h[0];
    let mut b = state.h[1];
    let mut c = state.h[2];
    let mut d = state.h[3];
    let mut e = state.h[4];

    for i in 0..80 {
        let word = if i < 16 {
            be32_at(data, i * 4)
        } else {
            (w[(i + 13) & 15] ^ w[(i + 8) & 15] ^ w[(i + 2) & 15] ^ w[i & 15]).rotate_left(1)
        };
        w[i & 15] = word;
        let (f, k) = match i {
            0..=19 => (((c ^ d) & b) ^ d, 0x5a82_7999),
            20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
            40..=59 => ((b & c).wrapping_add(d & (b ^ c)), 0x8f1b_bcdc),
            _ => (b ^ c ^ d, 0xca62_c1d6),
        };
        let temp = e
            .wrapping_add(a.rotate_left(5))
            .wrapping_add(f)
            .wrapping_add(k)
            .wrapping_add(word);
        e = d;
        d = c;
        c = b.rotate_right(2);
        b = a;
        a = temp;
    }

    state.h[0] = state.h[0].wrapping_add(a);
    state.h[1] = state.h[1].wrapping_add(b);
    state.h[2] = state.h[2].wrapping_add(c);
    state.h[3] = state.h[3].wrapping_add(d);
    state.h[4] = state.h[4].wrapping_add(e);
    memzero_explicit_u32(&mut w);
}

fn store_digest(state: &Sha1BlockState, out: &mut [u8; SHA1_DIGEST_SIZE]) {
    for (i, word) in state.h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
}

/// Linux `sha1_update`.
pub fn sha1_update(ctx: &mut Sha1Ctx, data: &[u8]) {
    let mut partial = (ctx.bytecount as usize) % SHA1_BLOCK_SIZE;
    ctx.bytecount = ctx.bytecount.wrapping_add(data.len() as u64);
    let mut offset = 0;
    let mut len = data.len();

    if partial + len >= SHA1_BLOCK_SIZE {
        if partial != 0 {
            let take = SHA1_BLOCK_SIZE - partial;
            ctx.buf[partial..].copy_from_slice(&data[..take]);
            sha1_block(&mut ctx.state, &ctx.buf);
            offset += take;
            len -= take;
        }
        while len >= SHA1_BLOCK_SIZE {
            let mut block = [0u8; SHA1_BLOCK_SIZE];
            block.copy_from_slice(&data[offset..offset + SHA1_BLOCK_SIZE]);
            sha1_block(&mut ctx.state, &block);
            offset += SHA1_BLOCK_SIZE;
            len -= SHA1_BLOCK_SIZE;
        }
        partial = 0;
    }
    if len != 0 {
        ctx.buf[partial..partial + len].copy_from_slice(&data[offset..offset + len]);
    }
}

fn sha1_final_raw(ctx: &mut Sha1Ctx, out: &mut [u8; SHA1_DIGEST_SIZE]) {
    let bitcount = ctx.bytecount << 3;
    let mut partial = (ctx.bytecount as usize) % SHA1_BLOCK_SIZE;
    ctx.buf[partial] = 0x80;
    partial += 1;
    if partial > SHA1_BLOCK_SIZE - 8 {
        ctx.buf[partial..].fill(0);
        sha1_block(&mut ctx.state, &ctx.buf);
        partial = 0;
    }
    ctx.buf[partial..SHA1_BLOCK_SIZE - 8].fill(0);
    ctx.buf[SHA1_BLOCK_SIZE - 8..].copy_from_slice(&bitcount.to_be_bytes());
    sha1_block(&mut ctx.state, &ctx.buf);
    store_digest(&ctx.state, out);
}

/// Linux `sha1_final`. Zeroizes `ctx` after writing the digest.
pub fn sha1_final(ctx: &mut Sha1Ctx, out: &mut [u8; SHA1_DIGEST_SIZE]) {
    sha1_final_raw(ctx, out);
    ctx.zeroize();
}

/// Linux `sha1`.
pub fn sha1(data: &[u8], out: &mut [u8; SHA1_DIGEST_SIZE]) {
    let mut ctx = Sha1Ctx::new();
    sha1_update(&mut ctx, data);
    sha1_final(&mut ctx, out);
}

fn hmac_sha1_prepare_states(raw_key: &[u8]) -> (Sha1BlockState, Sha1BlockState) {
    let mut derived = [0u8; SHA1_BLOCK_SIZE];
    if raw_key.len() > SHA1_BLOCK_SIZE {
        let mut hashed = [0u8; SHA1_DIGEST_SIZE];
        sha1(raw_key, &mut hashed);
        derived[..SHA1_DIGEST_SIZE].copy_from_slice(&hashed);
        memzero_explicit(&mut hashed);
    } else {
        derived[..raw_key.len()].copy_from_slice(raw_key);
    }
    for byte in &mut derived {
        *byte ^= HMAC_IPAD;
    }
    let mut istate = Sha1BlockState::iv();
    sha1_block(&mut istate, &derived);
    for byte in &mut derived {
        *byte ^= HMAC_OPAD ^ HMAC_IPAD;
    }
    let mut ostate = Sha1BlockState::iv();
    sha1_block(&mut ostate, &derived);
    memzero_explicit(&mut derived);
    (istate, ostate)
}

/// Linux `hmac_sha1_preparekey`.
#[must_use]
pub fn hmac_sha1_preparekey(raw_key: &[u8]) -> HmacSha1Key {
    let (istate, ostate) = hmac_sha1_prepare_states(raw_key);
    HmacSha1Key { istate, ostate }
}

/// Linux `hmac_sha1_init`.
#[must_use]
pub fn hmac_sha1_init(key: &HmacSha1Key) -> HmacSha1Ctx {
    HmacSha1Ctx {
        sha_ctx: Sha1Ctx {
            state: key.istate,
            bytecount: SHA1_BLOCK_SIZE as u64,
            buf: [0; SHA1_BLOCK_SIZE],
        },
        ostate: key.ostate,
    }
}

/// Linux `hmac_sha1_init_usingrawkey`.
#[must_use]
pub fn hmac_sha1_init_usingrawkey(raw_key: &[u8]) -> HmacSha1Ctx {
    hmac_sha1_init(&hmac_sha1_preparekey(raw_key))
}

/// Linux `hmac_sha1_update`.
pub fn hmac_sha1_update(ctx: &mut HmacSha1Ctx, data: &[u8]) {
    sha1_update(&mut ctx.sha_ctx, data);
}

/// Linux `hmac_sha1_final`. Zeroizes `ctx` after writing the MAC.
pub fn hmac_sha1_final(ctx: &mut HmacSha1Ctx, out: &mut [u8; SHA1_DIGEST_SIZE]) {
    sha1_final_raw(&mut ctx.sha_ctx, out);
    ctx.sha_ctx.buf = [0; SHA1_BLOCK_SIZE];
    ctx.sha_ctx.buf[..SHA1_DIGEST_SIZE].copy_from_slice(out);
    ctx.sha_ctx.buf[SHA1_DIGEST_SIZE] = 0x80;
    let bitcount = (8 * (SHA1_BLOCK_SIZE + SHA1_DIGEST_SIZE)) as u32;
    ctx.sha_ctx.buf[SHA1_BLOCK_SIZE - 4..].copy_from_slice(&bitcount.to_be_bytes());
    sha1_block(&mut ctx.ostate, &ctx.sha_ctx.buf);
    store_digest(&ctx.ostate, out);
    ctx.sha_ctx.zeroize();
    memzero_explicit_u32(&mut ctx.ostate.h);
}

/// Linux `hmac_sha1`.
pub fn hmac_sha1(key: &HmacSha1Key, data: &[u8], out: &mut [u8; SHA1_DIGEST_SIZE]) {
    let mut ctx = hmac_sha1_init(key);
    hmac_sha1_update(&mut ctx, data);
    hmac_sha1_final(&mut ctx, out);
}

/// Linux `hmac_sha1_usingrawkey`.
pub fn hmac_sha1_usingrawkey(raw_key: &[u8], data: &[u8], out: &mut [u8; SHA1_DIGEST_SIZE]) {
    let mut ctx = hmac_sha1_init_usingrawkey(raw_key);
    hmac_sha1_update(&mut ctx, data);
    hmac_sha1_final(&mut ctx, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_bytes_seeded_from_len(out: &mut [u8]) {
        let mut seed = out.len() as u64;
        for byte in out.iter_mut() {
            seed = seed.wrapping_mul(25_214_903_917).wrapping_add(11) & ((1u64 << 48) - 1);
            *byte = (seed >> 16) as u8;
        }
    }

    const KUNIT_LENS: [usize; 24] = [
        0, 1, 2, 3, 16, 32, 48, 49, 63, 64, 65, 127, 128, 129, 256, 511, 513, 1000, 3333, 4096,
        4128, 4160, 4224, 16384,
    ];

    const KUNIT_DIGESTS: [[u8; SHA1_DIGEST_SIZE]; 24] = [
        [
            0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
            0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
        ],
        [
            0x0a, 0xd0, 0x52, 0xdd, 0x9f, 0x32, 0x40, 0x55, 0x21, 0xe4, 0x3c, 0x6e, 0xbd, 0xc5,
            0x2f, 0x5a, 0x02, 0x54, 0x93, 0xb2,
        ],
        [
            0x13, 0x83, 0x82, 0x03, 0x23, 0xff, 0x46, 0xd6, 0x12, 0x7f, 0xad, 0x05, 0x2b, 0xc3,
            0x4a, 0x42, 0x49, 0x6a, 0xf8, 0x84,
        ],
        [
            0xe4, 0xdf, 0x7b, 0xdc, 0xe8, 0x6e, 0x81, 0x97, 0x1e, 0x0f, 0xe8, 0x8b, 0x76, 0xa8,
            0x59, 0x04, 0xae, 0x92, 0x1a, 0x7c,
        ],
        [
            0x8c, 0x1c, 0x30, 0xd8, 0xbc, 0xc4, 0xc3, 0xf5, 0xf8, 0x83, 0x0d, 0x1e, 0x04, 0x5d,
            0x29, 0xb5, 0x68, 0x89, 0xc1, 0xe9,
        ],
        [
            0x6c, 0x1d, 0x72, 0x31, 0xa5, 0x03, 0x4f, 0xdc, 0xff, 0x2d, 0x06, 0x3e, 0x24, 0x26,
            0x34, 0x8d, 0x60, 0xa4, 0x67, 0x16,
        ],
        [
            0x37, 0x53, 0x33, 0xfa, 0xd0, 0x21, 0xad, 0xe7, 0xa5, 0x43, 0xf1, 0x94, 0x64, 0x11,
            0x47, 0x9c, 0x72, 0xb5, 0x78, 0xb4,
        ],
        [
            0x51, 0x5c, 0xd8, 0x5a, 0xa9, 0xde, 0x7b, 0x2a, 0xa2, 0xff, 0x70, 0x09, 0x56, 0x88,
            0x40, 0x2b, 0x50, 0x93, 0x82, 0x47,
        ],
        [
            0xbc, 0x9c, 0xab, 0x93, 0x06, 0xd5, 0xdb, 0xac, 0x2c, 0x33, 0x15, 0x83, 0x56, 0xf6,
            0x91, 0x20, 0x09, 0xc7, 0xb2, 0x6b,
        ],
        [
            0x26, 0x90, 0x3b, 0x47, 0xe1, 0x92, 0x42, 0xd0, 0x85, 0x63, 0x2e, 0x6b, 0x68, 0xa4,
            0xc4, 0x4c, 0xe6, 0xf4, 0xb0, 0x52,
        ],
        [
            0x55, 0x6f, 0x87, 0xdc, 0x34, 0x3d, 0xe2, 0x4f, 0xc3, 0x81, 0xa4, 0x82, 0x79, 0x84,
            0x64, 0x01, 0x55, 0xa0, 0x1e, 0x36,
        ],
        [
            0xb7, 0xd5, 0x5f, 0xa4, 0xef, 0xbf, 0x4f, 0x96, 0x01, 0xc1, 0x06, 0xe3, 0x75, 0xa8,
            0x90, 0x92, 0x4c, 0x5f, 0xf1, 0x21,
        ],
        [
            0x70, 0x0c, 0xea, 0xa4, 0x93, 0xd0, 0x56, 0xf0, 0x6f, 0xbb, 0x53, 0x42, 0x5b, 0xe3,
            0xf2, 0xb0, 0x30, 0x66, 0x8e, 0x75,
        ],
        [
            0x15, 0x01, 0xbc, 0xb0, 0xee, 0xd8, 0xeb, 0xa8, 0x7d, 0xd9, 0x4d, 0x50, 0x2e, 0x41,
            0x30, 0xba, 0x41, 0xaa, 0x7b, 0x02,
        ],
        [
            0x98, 0x05, 0x52, 0xf5, 0x0f, 0xf0, 0xd3, 0x97, 0x15, 0x8c, 0xa3, 0x9a, 0x2b, 0x4d,
            0x67, 0x57, 0x29, 0xa0, 0xac, 0x61,
        ],
        [
            0x1f, 0x47, 0xf0, 0xcc, 0xd7, 0xda, 0xa5, 0x3b, 0x39, 0xb4, 0x5b, 0xa8, 0x33, 0xd4,
            0xca, 0x2f, 0xdd, 0xf2, 0x39, 0x89,
        ],
        [
            0xb9, 0x75, 0xe6, 0x57, 0x42, 0x7f, 0x8b, 0x0a, 0xcc, 0x53, 0x10, 0x69, 0x45, 0xac,
            0xfd, 0x11, 0xf7, 0x1f, 0x4e, 0x6f,
        ],
        [
            0x63, 0x66, 0xcb, 0x44, 0xc1, 0x2c, 0xa2, 0x06, 0x5d, 0xb9, 0x8e, 0x31, 0xcb, 0x4f,
            0x4e, 0x49, 0xe0, 0xfb, 0x3c, 0x4e,
        ],
        [
            0x35, 0xbc, 0x74, 0xfb, 0x31, 0x9c, 0xd4, 0xdd, 0xe8, 0x87, 0xa7, 0x56, 0x3b, 0x08,
            0xe5, 0x49, 0xe1, 0xe9, 0xc9, 0xa8,
        ],
        [
            0x43, 0x00, 0xea, 0xcd, 0x4e, 0x7c, 0xe9, 0xe4, 0x32, 0xce, 0x25, 0xa8, 0xcd, 0x20,
            0xa8, 0xaa, 0x7b, 0x63, 0x2c, 0x3c,
        ],
        [
            0xd0, 0x67, 0x26, 0x0e, 0x22, 0x72, 0xaa, 0x63, 0xfc, 0x34, 0x55, 0x07, 0xab, 0xc8,
            0x64, 0xb6, 0xc4, 0xea, 0xd5, 0x7c,
        ],
        [
            0x6b, 0xc9, 0x5e, 0xb9, 0x41, 0x19, 0x50, 0x35, 0xf1, 0x39, 0xfe, 0xd9, 0x72, 0x6d,
            0xd0, 0x55, 0xb8, 0x1f, 0x1a, 0x95,
        ],
        [
            0x70, 0x5d, 0x10, 0x2e, 0x4e, 0x44, 0xc9, 0x80, 0x8f, 0xba, 0x13, 0xbc, 0xd0, 0x77,
            0x78, 0xc7, 0x84, 0xe3, 0x24, 0x43,
        ],
        [
            0xa8, 0x82, 0xca, 0x08, 0xb4, 0x84, 0x09, 0x13, 0xc0, 0x9c, 0x26, 0x18, 0xcf, 0x0f,
            0xf3, 0x08, 0xff, 0xa1, 0xe4, 0x5d,
        ],
    ];

    #[test]
    fn sha1_matches_linux_kunit_vectors() {
        let mut data = [0u8; 16384];
        let mut digest = [0u8; SHA1_DIGEST_SIZE];
        for (i, &len) in KUNIT_LENS.iter().enumerate() {
            rand_bytes_seeded_from_len(&mut data[..len]);
            sha1(&data[..len], &mut digest);
            assert_eq!(digest, KUNIT_DIGESTS[i]);
        }
        sha1(&[], &mut digest);
        assert_eq!(digest, SHA1_ZERO_MESSAGE_HASH);

        let mut abc = [0u8; SHA1_DIGEST_SIZE];
        sha1(b"abc", &mut abc);
        assert_eq!(
            abc,
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
            ]
        );
    }

    #[test]
    fn sha1_incremental_matches_oneshot() {
        let mut data = [0u8; 129];
        rand_bytes_seeded_from_len(&mut data);
        let mut oneshot = [0u8; SHA1_DIGEST_SIZE];
        sha1(&data, &mut oneshot);
        let mut ctx = Sha1Ctx::new();
        sha1_update(&mut ctx, &data[..17]);
        sha1_update(&mut ctx, &data[17..80]);
        sha1_update(&mut ctx, &data[80..]);
        let mut streamed = [0u8; SHA1_DIGEST_SIZE];
        sha1_final(&mut ctx, &mut streamed);
        assert_eq!(streamed, oneshot);
        assert_eq!(
            ctx,
            Sha1Ctx {
                state: Sha1BlockState { h: [0; 5] },
                bytecount: 0,
                buf: [0; SHA1_BLOCK_SIZE],
            }
        );
    }

    #[test]
    fn hmac_sha1_matches_fips_and_prepared_key() {
        let key = b"fips test key\0\0\0";
        let data = b"fips test data\0\0";
        let mut mac = [0u8; SHA1_DIGEST_SIZE];
        hmac_sha1_usingrawkey(key, data, &mut mac);
        assert_eq!(
            mac,
            [
                0x29, 0xa9, 0x88, 0xb8, 0x5c, 0xb4, 0xaf, 0x4b, 0x97, 0x2a, 0xee, 0x87, 0x5b, 0x0a,
                0x02, 0x55, 0x99, 0xbf, 0x86, 0x78,
            ]
        );
        let prepared = hmac_sha1_preparekey(key);
        let mut mac2 = [0u8; SHA1_DIGEST_SIZE];
        hmac_sha1(&prepared, data, &mut mac2);
        assert_eq!(mac2, mac);

        let long_key = [0xaau8; 80];
        hmac_sha1_usingrawkey(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            &mut mac,
        );
        assert_eq!(
            mac,
            [
                0xaa, 0x4a, 0xe5, 0xe1, 0x52, 0x72, 0xd0, 0x0e, 0x95, 0x70, 0x56, 0x37, 0xce, 0x8a,
                0x3b, 0x55, 0xed, 0x40, 0x21, 0x12,
            ]
        );
    }
}
