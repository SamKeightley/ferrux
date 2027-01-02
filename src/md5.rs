// SPDX-License-Identifier: GPL-2.0-or-later
//! MD5 and HMAC-MD5 matching Linux `lib/crypto/md5.c`.
//!
//! Digests are 16 bytes. Blocks are 64 bytes. `md5_final` and `hmac_md5_final`
//! zeroize the context.

use core::fmt;

use crate::memneq::{memzero_explicit, memzero_explicit_u32};

/// Linux `MD5_DIGEST_SIZE`.
pub const MD5_DIGEST_SIZE: usize = 16;
/// Linux `MD5_BLOCK_SIZE`.
pub const MD5_BLOCK_SIZE: usize = 64;
/// Linux `MD5_HMAC_BLOCK_SIZE`.
pub const MD5_HMAC_BLOCK_SIZE: usize = 64;

const MD5_H0: u32 = 0x6745_2301;
const MD5_H1: u32 = 0xefcd_ab89;
const MD5_H2: u32 = 0x98ba_dcfe;
const MD5_H3: u32 = 0x1032_5476;
const HMAC_IPAD: u8 = 0x36;
const HMAC_OPAD: u8 = 0x5c;

/// Linux `md5_zero_message_hash`.
pub const MD5_ZERO_MESSAGE_HASH: [u8; MD5_DIGEST_SIZE] = [
    0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8, 0x42, 0x7e,
];

/// Linux `md5_block_state`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Md5BlockState {
    h: [u32; 4],
}

/// Linux `md5_ctx`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Md5Ctx {
    state: Md5BlockState,
    bytecount: u64,
    buf: [u8; MD5_BLOCK_SIZE],
}

/// Linux `hmac_md5_key`.
#[derive(Clone)]
pub struct HmacMd5Key {
    istate: Md5BlockState,
    ostate: Md5BlockState,
}

/// Linux `hmac_md5_ctx`.
#[derive(Clone)]
pub struct HmacMd5Ctx {
    hash_ctx: Md5Ctx,
    ostate: Md5BlockState,
}

impl fmt::Debug for HmacMd5Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacMd5Key")
            .field("istate", &"[REDACTED]")
            .field("ostate", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for HmacMd5Ctx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacMd5Ctx")
            .field("hash_ctx", &"[REDACTED]")
            .field("ostate", &"[REDACTED]")
            .finish()
    }
}

impl Drop for Md5Ctx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for HmacMd5Key {
    fn drop(&mut self) {
        memzero_explicit_u32(&mut self.istate.h);
        memzero_explicit_u32(&mut self.ostate.h);
    }
}

impl Drop for HmacMd5Ctx {
    fn drop(&mut self) {
        self.hash_ctx.zeroize();
        memzero_explicit_u32(&mut self.ostate.h);
    }
}

impl Md5BlockState {
    const fn iv() -> Self {
        Self {
            h: [MD5_H0, MD5_H1, MD5_H2, MD5_H3],
        }
    }
}

impl Md5Ctx {
    /// Linux `md5_init`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Md5BlockState::iv(),
            bytecount: 0,
            buf: [0; MD5_BLOCK_SIZE],
        }
    }

    fn zeroize(&mut self) {
        memzero_explicit_u32(&mut self.state.h);
        self.bytecount = 0;
        memzero_explicit(&mut self.buf);
    }
}

impl Default for Md5Ctx {
    fn default() -> Self {
        Self::new()
    }
}

fn le32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn f1(x: u32, y: u32, z: u32) -> u32 {
    z ^ (x & (y ^ z))
}

fn f2(x: u32, y: u32, z: u32) -> u32 {
    f1(z, x, y)
}

fn f3(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

fn f4(x: u32, y: u32, z: u32) -> u32 {
    y ^ (x | !z)
}

fn md5step(w: &mut u32, f: u32, x: u32, input: u32, s: u32) {
    *w = w.wrapping_add(f).wrapping_add(input);
    *w = w.rotate_left(s).wrapping_add(x);
}

fn md5_block(state: &mut Md5BlockState, data: &[u8; MD5_BLOCK_SIZE]) {
    let mut input = [0u32; 16];
    for (i, word) in input.iter_mut().enumerate() {
        *word = le32_at(data, i * 4);
    }
    let mut a = state.h[0];
    let mut b = state.h[1];
    let mut c = state.h[2];
    let mut d = state.h[3];

    md5step(
        &mut a,
        f1(b, c, d),
        b,
        input[0].wrapping_add(0xd76a_a478),
        7,
    );
    md5step(
        &mut d,
        f1(a, b, c),
        a,
        input[1].wrapping_add(0xe8c7_b756),
        12,
    );
    md5step(
        &mut c,
        f1(d, a, b),
        d,
        input[2].wrapping_add(0x2420_70db),
        17,
    );
    md5step(
        &mut b,
        f1(c, d, a),
        c,
        input[3].wrapping_add(0xc1bd_ceee),
        22,
    );
    md5step(
        &mut a,
        f1(b, c, d),
        b,
        input[4].wrapping_add(0xf57c_0faf),
        7,
    );
    md5step(
        &mut d,
        f1(a, b, c),
        a,
        input[5].wrapping_add(0x4787_c62a),
        12,
    );
    md5step(
        &mut c,
        f1(d, a, b),
        d,
        input[6].wrapping_add(0xa830_4613),
        17,
    );
    md5step(
        &mut b,
        f1(c, d, a),
        c,
        input[7].wrapping_add(0xfd46_9501),
        22,
    );
    md5step(
        &mut a,
        f1(b, c, d),
        b,
        input[8].wrapping_add(0x6980_98d8),
        7,
    );
    md5step(
        &mut d,
        f1(a, b, c),
        a,
        input[9].wrapping_add(0x8b44_f7af),
        12,
    );
    md5step(
        &mut c,
        f1(d, a, b),
        d,
        input[10].wrapping_add(0xffff_5bb1),
        17,
    );
    md5step(
        &mut b,
        f1(c, d, a),
        c,
        input[11].wrapping_add(0x895c_d7be),
        22,
    );
    md5step(
        &mut a,
        f1(b, c, d),
        b,
        input[12].wrapping_add(0x6b90_1122),
        7,
    );
    md5step(
        &mut d,
        f1(a, b, c),
        a,
        input[13].wrapping_add(0xfd98_7193),
        12,
    );
    md5step(
        &mut c,
        f1(d, a, b),
        d,
        input[14].wrapping_add(0xa679_438e),
        17,
    );
    md5step(
        &mut b,
        f1(c, d, a),
        c,
        input[15].wrapping_add(0x49b4_0821),
        22,
    );

    md5step(
        &mut a,
        f2(b, c, d),
        b,
        input[1].wrapping_add(0xf61e_2562),
        5,
    );
    md5step(
        &mut d,
        f2(a, b, c),
        a,
        input[6].wrapping_add(0xc040_b340),
        9,
    );
    md5step(
        &mut c,
        f2(d, a, b),
        d,
        input[11].wrapping_add(0x265e_5a51),
        14,
    );
    md5step(
        &mut b,
        f2(c, d, a),
        c,
        input[0].wrapping_add(0xe9b6_c7aa),
        20,
    );
    md5step(
        &mut a,
        f2(b, c, d),
        b,
        input[5].wrapping_add(0xd62f_105d),
        5,
    );
    md5step(
        &mut d,
        f2(a, b, c),
        a,
        input[10].wrapping_add(0x0244_1453),
        9,
    );
    md5step(
        &mut c,
        f2(d, a, b),
        d,
        input[15].wrapping_add(0xd8a1_e681),
        14,
    );
    md5step(
        &mut b,
        f2(c, d, a),
        c,
        input[4].wrapping_add(0xe7d3_fbc8),
        20,
    );
    md5step(
        &mut a,
        f2(b, c, d),
        b,
        input[9].wrapping_add(0x21e1_cde6),
        5,
    );
    md5step(
        &mut d,
        f2(a, b, c),
        a,
        input[14].wrapping_add(0xc337_07d6),
        9,
    );
    md5step(
        &mut c,
        f2(d, a, b),
        d,
        input[3].wrapping_add(0xf4d5_0d87),
        14,
    );
    md5step(
        &mut b,
        f2(c, d, a),
        c,
        input[8].wrapping_add(0x455a_14ed),
        20,
    );
    md5step(
        &mut a,
        f2(b, c, d),
        b,
        input[13].wrapping_add(0xa9e3_e905),
        5,
    );
    md5step(
        &mut d,
        f2(a, b, c),
        a,
        input[2].wrapping_add(0xfcef_a3f8),
        9,
    );
    md5step(
        &mut c,
        f2(d, a, b),
        d,
        input[7].wrapping_add(0x676f_02d9),
        14,
    );
    md5step(
        &mut b,
        f2(c, d, a),
        c,
        input[12].wrapping_add(0x8d2a_4c8a),
        20,
    );

    md5step(
        &mut a,
        f3(b, c, d),
        b,
        input[5].wrapping_add(0xfffa_3942),
        4,
    );
    md5step(
        &mut d,
        f3(a, b, c),
        a,
        input[8].wrapping_add(0x8771_f681),
        11,
    );
    md5step(
        &mut c,
        f3(d, a, b),
        d,
        input[11].wrapping_add(0x6d9d_6122),
        16,
    );
    md5step(
        &mut b,
        f3(c, d, a),
        c,
        input[14].wrapping_add(0xfde5_380c),
        23,
    );
    md5step(
        &mut a,
        f3(b, c, d),
        b,
        input[1].wrapping_add(0xa4be_ea44),
        4,
    );
    md5step(
        &mut d,
        f3(a, b, c),
        a,
        input[4].wrapping_add(0x4bde_cfa9),
        11,
    );
    md5step(
        &mut c,
        f3(d, a, b),
        d,
        input[7].wrapping_add(0xf6bb_4b60),
        16,
    );
    md5step(
        &mut b,
        f3(c, d, a),
        c,
        input[10].wrapping_add(0xbebf_bc70),
        23,
    );
    md5step(
        &mut a,
        f3(b, c, d),
        b,
        input[13].wrapping_add(0x289b_7ec6),
        4,
    );
    md5step(
        &mut d,
        f3(a, b, c),
        a,
        input[0].wrapping_add(0xeaa1_27fa),
        11,
    );
    md5step(
        &mut c,
        f3(d, a, b),
        d,
        input[3].wrapping_add(0xd4ef_3085),
        16,
    );
    md5step(
        &mut b,
        f3(c, d, a),
        c,
        input[6].wrapping_add(0x0488_1d05),
        23,
    );
    md5step(
        &mut a,
        f3(b, c, d),
        b,
        input[9].wrapping_add(0xd9d4_d039),
        4,
    );
    md5step(
        &mut d,
        f3(a, b, c),
        a,
        input[12].wrapping_add(0xe6db_99e5),
        11,
    );
    md5step(
        &mut c,
        f3(d, a, b),
        d,
        input[15].wrapping_add(0x1fa2_7cf8),
        16,
    );
    md5step(
        &mut b,
        f3(c, d, a),
        c,
        input[2].wrapping_add(0xc4ac_5665),
        23,
    );

    md5step(
        &mut a,
        f4(b, c, d),
        b,
        input[0].wrapping_add(0xf429_2244),
        6,
    );
    md5step(
        &mut d,
        f4(a, b, c),
        a,
        input[7].wrapping_add(0x432a_ff97),
        10,
    );
    md5step(
        &mut c,
        f4(d, a, b),
        d,
        input[14].wrapping_add(0xab94_23a7),
        15,
    );
    md5step(
        &mut b,
        f4(c, d, a),
        c,
        input[5].wrapping_add(0xfc93_a039),
        21,
    );
    md5step(
        &mut a,
        f4(b, c, d),
        b,
        input[12].wrapping_add(0x655b_59c3),
        6,
    );
    md5step(
        &mut d,
        f4(a, b, c),
        a,
        input[3].wrapping_add(0x8f0c_cc92),
        10,
    );
    md5step(
        &mut c,
        f4(d, a, b),
        d,
        input[10].wrapping_add(0xffef_f47d),
        15,
    );
    md5step(
        &mut b,
        f4(c, d, a),
        c,
        input[1].wrapping_add(0x8584_5dd1),
        21,
    );
    md5step(
        &mut a,
        f4(b, c, d),
        b,
        input[8].wrapping_add(0x6fa8_7e4f),
        6,
    );
    md5step(
        &mut d,
        f4(a, b, c),
        a,
        input[15].wrapping_add(0xfe2c_e6e0),
        10,
    );
    md5step(
        &mut c,
        f4(d, a, b),
        d,
        input[6].wrapping_add(0xa301_4314),
        15,
    );
    md5step(
        &mut b,
        f4(c, d, a),
        c,
        input[13].wrapping_add(0x4e08_11a1),
        21,
    );
    md5step(
        &mut a,
        f4(b, c, d),
        b,
        input[4].wrapping_add(0xf753_7e82),
        6,
    );
    md5step(
        &mut d,
        f4(a, b, c),
        a,
        input[11].wrapping_add(0xbd3a_f235),
        10,
    );
    md5step(
        &mut c,
        f4(d, a, b),
        d,
        input[2].wrapping_add(0x2ad7_d2bb),
        15,
    );
    md5step(
        &mut b,
        f4(c, d, a),
        c,
        input[9].wrapping_add(0xeb86_d391),
        21,
    );

    state.h[0] = state.h[0].wrapping_add(a);
    state.h[1] = state.h[1].wrapping_add(b);
    state.h[2] = state.h[2].wrapping_add(c);
    state.h[3] = state.h[3].wrapping_add(d);
}

fn store_digest(state: &Md5BlockState, out: &mut [u8; MD5_DIGEST_SIZE]) {
    for (i, word) in state.h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

/// Linux `md5_update`.
pub fn md5_update(ctx: &mut Md5Ctx, data: &[u8]) {
    let mut partial = (ctx.bytecount as usize) % MD5_BLOCK_SIZE;
    ctx.bytecount = ctx.bytecount.wrapping_add(data.len() as u64);
    let mut offset = 0;
    let mut len = data.len();

    if partial + len >= MD5_BLOCK_SIZE {
        if partial != 0 {
            let take = MD5_BLOCK_SIZE - partial;
            ctx.buf[partial..].copy_from_slice(&data[..take]);
            md5_block(&mut ctx.state, &ctx.buf);
            offset += take;
            len -= take;
        }
        while len >= MD5_BLOCK_SIZE {
            let mut block = [0u8; MD5_BLOCK_SIZE];
            block.copy_from_slice(&data[offset..offset + MD5_BLOCK_SIZE]);
            md5_block(&mut ctx.state, &block);
            offset += MD5_BLOCK_SIZE;
            len -= MD5_BLOCK_SIZE;
        }
        partial = 0;
    }
    if len != 0 {
        ctx.buf[partial..partial + len].copy_from_slice(&data[offset..offset + len]);
    }
}

fn md5_final_raw(ctx: &mut Md5Ctx, out: &mut [u8; MD5_DIGEST_SIZE]) {
    let bitcount = ctx.bytecount << 3;
    let mut partial = (ctx.bytecount as usize) % MD5_BLOCK_SIZE;
    ctx.buf[partial] = 0x80;
    partial += 1;
    if partial > MD5_BLOCK_SIZE - 8 {
        ctx.buf[partial..].fill(0);
        md5_block(&mut ctx.state, &ctx.buf);
        partial = 0;
    }
    ctx.buf[partial..MD5_BLOCK_SIZE - 8].fill(0);
    ctx.buf[MD5_BLOCK_SIZE - 8..].copy_from_slice(&bitcount.to_le_bytes());
    md5_block(&mut ctx.state, &ctx.buf);
    store_digest(&ctx.state, out);
}

/// Linux `md5_final`. Zeroizes `ctx` after writing the digest.
pub fn md5_final(ctx: &mut Md5Ctx, out: &mut [u8; MD5_DIGEST_SIZE]) {
    md5_final_raw(ctx, out);
    ctx.zeroize();
}

/// Linux `md5`.
pub fn md5(data: &[u8], out: &mut [u8; MD5_DIGEST_SIZE]) {
    let mut ctx = Md5Ctx::new();
    md5_update(&mut ctx, data);
    md5_final(&mut ctx, out);
}

fn hmac_md5_prepare_states(raw_key: &[u8]) -> (Md5BlockState, Md5BlockState) {
    let mut derived = [0u8; MD5_BLOCK_SIZE];
    if raw_key.len() > MD5_BLOCK_SIZE {
        let mut hashed = [0u8; MD5_DIGEST_SIZE];
        md5(raw_key, &mut hashed);
        derived[..MD5_DIGEST_SIZE].copy_from_slice(&hashed);
        memzero_explicit(&mut hashed);
    } else {
        derived[..raw_key.len()].copy_from_slice(raw_key);
    }
    for byte in &mut derived {
        *byte ^= HMAC_IPAD;
    }
    let mut istate = Md5BlockState::iv();
    md5_block(&mut istate, &derived);
    for byte in &mut derived {
        *byte ^= HMAC_OPAD ^ HMAC_IPAD;
    }
    let mut ostate = Md5BlockState::iv();
    md5_block(&mut ostate, &derived);
    memzero_explicit(&mut derived);
    (istate, ostate)
}

/// Linux `hmac_md5_preparekey`.
#[must_use]
pub fn hmac_md5_preparekey(raw_key: &[u8]) -> HmacMd5Key {
    let (istate, ostate) = hmac_md5_prepare_states(raw_key);
    HmacMd5Key { istate, ostate }
}

/// Linux `hmac_md5_init`.
#[must_use]
pub fn hmac_md5_init(key: &HmacMd5Key) -> HmacMd5Ctx {
    HmacMd5Ctx {
        hash_ctx: Md5Ctx {
            state: key.istate,
            bytecount: MD5_BLOCK_SIZE as u64,
            buf: [0; MD5_BLOCK_SIZE],
        },
        ostate: key.ostate,
    }
}

/// Linux `hmac_md5_init_usingrawkey`.
#[must_use]
pub fn hmac_md5_init_usingrawkey(raw_key: &[u8]) -> HmacMd5Ctx {
    hmac_md5_init(&hmac_md5_preparekey(raw_key))
}

/// Linux `hmac_md5_update`.
pub fn hmac_md5_update(ctx: &mut HmacMd5Ctx, data: &[u8]) {
    md5_update(&mut ctx.hash_ctx, data);
}

/// Linux `hmac_md5_final`. Zeroizes `ctx` after writing the MAC.
pub fn hmac_md5_final(ctx: &mut HmacMd5Ctx, out: &mut [u8; MD5_DIGEST_SIZE]) {
    md5_final_raw(&mut ctx.hash_ctx, out);
    ctx.hash_ctx.buf = [0; MD5_BLOCK_SIZE];
    ctx.hash_ctx.buf[..MD5_DIGEST_SIZE].copy_from_slice(out);
    ctx.hash_ctx.buf[MD5_DIGEST_SIZE] = 0x80;
    let bitcount = (8 * (MD5_BLOCK_SIZE + MD5_DIGEST_SIZE)) as u64;
    ctx.hash_ctx.buf[MD5_BLOCK_SIZE - 8..].copy_from_slice(&bitcount.to_le_bytes());
    md5_block(&mut ctx.ostate, &ctx.hash_ctx.buf);
    store_digest(&ctx.ostate, out);
    ctx.hash_ctx.zeroize();
    memzero_explicit_u32(&mut ctx.ostate.h);
}

/// Linux `hmac_md5`.
pub fn hmac_md5(key: &HmacMd5Key, data: &[u8], out: &mut [u8; MD5_DIGEST_SIZE]) {
    let mut ctx = hmac_md5_init(key);
    hmac_md5_update(&mut ctx, data);
    hmac_md5_final(&mut ctx, out);
}

/// Linux `hmac_md5_usingrawkey`.
pub fn hmac_md5_usingrawkey(raw_key: &[u8], data: &[u8], out: &mut [u8; MD5_DIGEST_SIZE]) {
    let mut ctx = hmac_md5_init_usingrawkey(raw_key);
    hmac_md5_update(&mut ctx, data);
    hmac_md5_final(&mut ctx, out);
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

    const KUNIT_DIGESTS: [[u8; MD5_DIGEST_SIZE]; 24] = [
        [
            0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
            0x42, 0x7e,
        ],
        [
            0x16, 0x7b, 0x86, 0xf2, 0x1d, 0xf3, 0x76, 0xc9, 0x6f, 0x10, 0xa0, 0x61, 0x5b, 0x14,
            0x20, 0x0b,
        ],
        [
            0x2d, 0x30, 0x96, 0xc7, 0x43, 0x40, 0xed, 0xb2, 0xfb, 0x84, 0x63, 0x9a, 0xec, 0xc7,
            0x3c, 0x3c,
        ],
        [
            0xe5, 0x0f, 0xce, 0xe0, 0xc8, 0xff, 0x4e, 0x08, 0x5e, 0x19, 0xe5, 0xf2, 0x08, 0x11,
            0x19, 0x16,
        ],
        [
            0xe8, 0xca, 0x29, 0x05, 0x2f, 0xd1, 0xf3, 0x99, 0x40, 0x71, 0xf5, 0xc2, 0xf7, 0xf8,
            0x17, 0x3e,
        ],
        [
            0xe3, 0x20, 0xc1, 0xd8, 0x21, 0x14, 0x44, 0x59, 0x1a, 0xf5, 0x91, 0xaf, 0x69, 0xbe,
            0x93, 0x9d,
        ],
        [
            0xfb, 0x06, 0xb0, 0xf0, 0x00, 0x10, 0x4b, 0x68, 0x3d, 0x75, 0xf9, 0x70, 0xde, 0xbb,
            0x32, 0x16,
        ],
        [
            0x52, 0x86, 0x48, 0x8b, 0xae, 0x91, 0x7c, 0x4e, 0xc2, 0x2a, 0x69, 0x07, 0x35, 0xcc,
            0xb2, 0x88,
        ],
        [
            0xfa, 0xd3, 0xf6, 0xe6, 0x7b, 0x1a, 0xc6, 0x05, 0x73, 0x35, 0x02, 0xab, 0xc7, 0xb3,
            0x47, 0xcb,
        ],
        [
            0xc5, 0x59, 0x29, 0xe9, 0x0a, 0x4a, 0x86, 0x43, 0x7c, 0xaf, 0xdf, 0x83, 0xd3, 0xb8,
            0x33, 0x5f,
        ],
        [
            0x80, 0x05, 0x75, 0x39, 0xec, 0x44, 0x8a, 0x81, 0xe7, 0x6e, 0x8d, 0xd1, 0xc6, 0xeb,
            0xc2, 0xf0,
        ],
        [
            0x3f, 0x02, 0xe8, 0xc6, 0xb8, 0x6a, 0x39, 0xc3, 0xa4, 0x1c, 0xd9, 0x8f, 0x4a, 0x71,
            0x40, 0x30,
        ],
        [
            0x89, 0x4f, 0x79, 0x3e, 0xff, 0x0c, 0x22, 0x60, 0xa2, 0xdc, 0x10, 0x5f, 0x23, 0x0a,
            0xe7, 0xc6,
        ],
        [
            0x06, 0x56, 0x61, 0xb8, 0x8a, 0x82, 0x77, 0x1b, 0x2c, 0x35, 0xb8, 0x9f, 0xd6, 0xf7,
            0xbd, 0x5a,
        ],
        [
            0x5d, 0xdf, 0x7d, 0xc8, 0x43, 0x96, 0x3b, 0xdb, 0xc7, 0x0e, 0x44, 0x42, 0x23, 0xf7,
            0xed, 0xdf,
        ],
        [
            0xf6, 0x5f, 0x26, 0x51, 0x8a, 0x5a, 0x46, 0x8f, 0x48, 0x72, 0x90, 0x74, 0x9d, 0x87,
            0xbd, 0xdf,
        ],
        [
            0xd8, 0x2c, 0xc9, 0x76, 0xfa, 0x67, 0x2e, 0xa6, 0xc8, 0x12, 0x4a, 0x64, 0xaa, 0x0b,
            0x3d, 0xbd,
        ],
        [
            0xe2, 0x7e, 0xb4, 0x5f, 0xe1, 0x74, 0x51, 0xfc, 0xe0, 0xc8, 0xd5, 0xe6, 0x8b, 0x40,
            0xd2, 0x0e,
        ],
        [
            0xcd, 0x7d, 0x56, 0xa9, 0x4c, 0x47, 0xea, 0xc2, 0x34, 0x0b, 0x84, 0x05, 0xf9, 0xad,
            0xbb, 0x46,
        ],
        [
            0x63, 0x6e, 0x58, 0xb3, 0x94, 0x6b, 0x83, 0x5f, 0x1f, 0x0e, 0xd3, 0x66, 0x78, 0x71,
            0x98, 0x42,
        ],
        [
            0x9d, 0x68, 0xfc, 0x26, 0x8b, 0x4c, 0xa8, 0xe7, 0x30, 0x0b, 0x19, 0x52, 0x6e, 0xa5,
            0x65, 0x1c,
        ],
        [
            0x1c, 0xaa, 0x7d, 0xee, 0x91, 0x01, 0xe2, 0x5a, 0xec, 0xe9, 0xde, 0x57, 0x0a, 0xb6,
            0x4c, 0x2f,
        ],
        [
            0x1b, 0x31, 0xe3, 0x14, 0x07, 0x16, 0x17, 0xc6, 0x98, 0x79, 0x88, 0x23, 0xb6, 0x3b,
            0x25, 0xc4,
        ],
        [
            0xc6, 0x3d, 0x56, 0x90, 0xf0, 0xf6, 0xe6, 0x50, 0xf4, 0x76, 0x78, 0x67, 0xa3, 0xdd,
            0x62, 0x7b,
        ],
    ];

    #[test]
    fn md5_matches_linux_kunit_vectors() {
        let mut data = [0u8; 16384];
        let mut digest = [0u8; MD5_DIGEST_SIZE];
        for (i, &len) in KUNIT_LENS.iter().enumerate() {
            rand_bytes_seeded_from_len(&mut data[..len]);
            md5(&data[..len], &mut digest);
            assert_eq!(digest, KUNIT_DIGESTS[i]);
        }
        md5(&[], &mut digest);
        assert_eq!(digest, MD5_ZERO_MESSAGE_HASH);

        let mut abc = [0u8; MD5_DIGEST_SIZE];
        md5(b"abc", &mut abc);
        assert_eq!(
            abc,
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72,
            ]
        );
    }

    #[test]
    fn md5_incremental_matches_oneshot() {
        let mut data = [0u8; 129];
        rand_bytes_seeded_from_len(&mut data);
        let mut oneshot = [0u8; MD5_DIGEST_SIZE];
        md5(&data, &mut oneshot);
        let mut ctx = Md5Ctx::new();
        md5_update(&mut ctx, &data[..17]);
        md5_update(&mut ctx, &data[17..80]);
        md5_update(&mut ctx, &data[80..]);
        let mut streamed = [0u8; MD5_DIGEST_SIZE];
        md5_final(&mut ctx, &mut streamed);
        assert_eq!(streamed, oneshot);
        assert_eq!(
            ctx,
            Md5Ctx {
                state: Md5BlockState { h: [0; 4] },
                bytecount: 0,
                buf: [0; MD5_BLOCK_SIZE],
            }
        );
    }

    #[test]
    fn hmac_md5_matches_rfc2202_and_prepared_key() {
        let key = [0x0bu8; 16];
        let mut mac = [0u8; MD5_DIGEST_SIZE];
        hmac_md5_usingrawkey(&key, b"Hi There", &mut mac);
        assert_eq!(
            mac,
            [
                0x92, 0x94, 0x72, 0x7a, 0x36, 0x38, 0xbb, 0x1c, 0x13, 0xf4, 0x8e, 0xf8, 0x15, 0x8b,
                0xfc, 0x9d,
            ]
        );
        let prepared = hmac_md5_preparekey(&key);
        let mut mac2 = [0u8; MD5_DIGEST_SIZE];
        hmac_md5(&prepared, b"Hi There", &mut mac2);
        assert_eq!(mac2, mac);

        hmac_md5_usingrawkey(b"Jefe", b"what do ya want for nothing?", &mut mac);
        assert_eq!(
            mac,
            [
                0x75, 0x0c, 0x78, 0x3e, 0x6a, 0xb0, 0xb5, 0x03, 0xea, 0xa8, 0x6e, 0x31, 0x0a, 0x5d,
                0xb7, 0x38,
            ]
        );

        let long_key = [0xaau8; 80];
        hmac_md5_usingrawkey(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            &mut mac,
        );
        assert_eq!(
            mac,
            [
                0x6b, 0x1a, 0xb7, 0xfe, 0x4b, 0xd7, 0xbf, 0x8f, 0x0b, 0x62, 0xe6, 0xce, 0x61, 0xb9,
                0xd0, 0xcd,
            ]
        );
    }
}
