// SPDX-License-Identifier: GPL-2.0-or-later
//! SHA-224, SHA-256, HMAC-SHA224, and HMAC-SHA256 matching Linux `lib/crypto/sha256.c`.
//!
//! SHA-224 and SHA-256 share a 64-byte block. Finalization zeroizes the context.

use core::fmt;

use crate::memneq::{memzero_explicit, memzero_explicit_u32};

/// Linux `SHA224_DIGEST_SIZE`.
pub const SHA224_DIGEST_SIZE: usize = 28;
/// Linux `SHA256_DIGEST_SIZE`.
pub const SHA256_DIGEST_SIZE: usize = 32;
/// Linux `SHA256_BLOCK_SIZE`.
pub const SHA256_BLOCK_SIZE: usize = 64;

const HMAC_IPAD: u8 = 0x36;
const HMAC_OPAD: u8 = 0x5c;

const SHA224_IV: [u32; 8] = [
    0xc105_9ed8,
    0x367c_d507,
    0x3070_dd17,
    0xf70e_5939,
    0xffc0_0b31,
    0x6858_1511,
    0x64f9_8fa7,
    0xbefa_4fa4,
];
const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Linux `sha224_zero_message_hash`.
pub const SHA224_ZERO_MESSAGE_HASH: [u8; SHA224_DIGEST_SIZE] = [
    0xd1, 0x4a, 0x02, 0x8c, 0x2a, 0x3a, 0x2b, 0xc9, 0x47, 0x61, 0x02, 0xbb, 0x28, 0x82, 0x34, 0xc4,
    0x15, 0xa2, 0xb0, 0x1f, 0x82, 0x8e, 0xa6, 0x2a, 0xc5, 0xb3, 0xe4, 0x2f,
];
/// Linux `sha256_zero_message_hash`.
pub const SHA256_ZERO_MESSAGE_HASH: [u8; SHA256_DIGEST_SIZE] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// Linux `sha256_block_state`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sha256BlockState {
    h: [u32; 8],
}

/// Shared SHA-224/SHA-256 context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sha256Ctx {
    state: Sha256BlockState,
    bytecount: u64,
    buf: [u8; SHA256_BLOCK_SIZE],
}

/// Linux `sha224_ctx`.
pub type Sha224Ctx = Sha256Ctx;

/// Linux `hmac_sha256_key`.
#[derive(Clone)]
pub struct HmacSha256Key {
    istate: Sha256BlockState,
    ostate: Sha256BlockState,
}

/// Linux `hmac_sha224_key`.
pub type HmacSha224Key = HmacSha256Key;

/// Linux `hmac_sha256_ctx`.
#[derive(Clone)]
pub struct HmacSha256Ctx {
    sha_ctx: Sha256Ctx,
    ostate: Sha256BlockState,
}

/// Linux `hmac_sha224_ctx`.
pub type HmacSha224Ctx = HmacSha256Ctx;

impl fmt::Debug for HmacSha256Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacSha256Key")
            .field("istate", &"[REDACTED]")
            .field("ostate", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for HmacSha256Ctx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacSha256Ctx")
            .field("sha_ctx", &"[REDACTED]")
            .field("ostate", &"[REDACTED]")
            .finish()
    }
}

impl Drop for Sha256Ctx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for HmacSha256Key {
    fn drop(&mut self) {
        memzero_explicit_u32(&mut self.istate.h);
        memzero_explicit_u32(&mut self.ostate.h);
    }
}

impl Drop for HmacSha256Ctx {
    fn drop(&mut self) {
        self.sha_ctx.zeroize();
        memzero_explicit_u32(&mut self.ostate.h);
    }
}

impl Sha256Ctx {
    fn from_iv(iv: [u32; 8]) -> Self {
        Self {
            state: Sha256BlockState { h: iv },
            bytecount: 0,
            buf: [0; SHA256_BLOCK_SIZE],
        }
    }

    fn zeroize(&mut self) {
        memzero_explicit_u32(&mut self.state.h);
        self.bytecount = 0;
        memzero_explicit(&mut self.buf);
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

fn ch(x: u32, y: u32, z: u32) -> u32 {
    z ^ (x & (y ^ z))
}

fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (z & (x | y))
}

fn e0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

fn e1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

fn s0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

fn s1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

fn sha256_block(state: &mut Sha256BlockState, input: &[u8; SHA256_BLOCK_SIZE]) {
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().take(16).enumerate() {
        *word = be32_at(input, i * 4);
    }
    for i in 16..64 {
        w[i] = s1(w[i - 2])
            .wrapping_add(w[i - 7])
            .wrapping_add(s0(w[i - 15]))
            .wrapping_add(w[i - 16]);
    }

    let mut a = state.h[0];
    let mut b = state.h[1];
    let mut c = state.h[2];
    let mut d = state.h[3];
    let mut e = state.h[4];
    let mut f = state.h[5];
    let mut g = state.h[6];
    let mut h = state.h[7];

    for i in 0..64 {
        let t1 = h
            .wrapping_add(e1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let t2 = e0(a).wrapping_add(maj(a, b, c));
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    state.h[0] = state.h[0].wrapping_add(a);
    state.h[1] = state.h[1].wrapping_add(b);
    state.h[2] = state.h[2].wrapping_add(c);
    state.h[3] = state.h[3].wrapping_add(d);
    state.h[4] = state.h[4].wrapping_add(e);
    state.h[5] = state.h[5].wrapping_add(f);
    state.h[6] = state.h[6].wrapping_add(g);
    state.h[7] = state.h[7].wrapping_add(h);
    memzero_explicit_u32(&mut w);
}

fn store_digest(state: &Sha256BlockState, out: &mut [u8]) {
    for (i, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        chunk.copy_from_slice(&state.h[i].to_be_bytes());
    }
}

/// Linux `sha256_init`.
#[must_use]
pub fn sha256_init() -> Sha256Ctx {
    Sha256Ctx::from_iv(SHA256_IV)
}

/// Linux `sha224_init`.
#[must_use]
pub fn sha224_init() -> Sha224Ctx {
    Sha256Ctx::from_iv(SHA224_IV)
}

/// Linux `__sha256_update`.
pub fn sha256_update(ctx: &mut Sha256Ctx, data: &[u8]) {
    let mut partial = (ctx.bytecount as usize) % SHA256_BLOCK_SIZE;
    ctx.bytecount = ctx.bytecount.wrapping_add(data.len() as u64);
    let mut offset = 0;
    let mut len = data.len();

    if partial + len >= SHA256_BLOCK_SIZE {
        if partial != 0 {
            let take = SHA256_BLOCK_SIZE - partial;
            ctx.buf[partial..].copy_from_slice(&data[..take]);
            sha256_block(&mut ctx.state, &ctx.buf);
            offset += take;
            len -= take;
        }
        while len >= SHA256_BLOCK_SIZE {
            let mut block = [0u8; SHA256_BLOCK_SIZE];
            block.copy_from_slice(&data[offset..offset + SHA256_BLOCK_SIZE]);
            sha256_block(&mut ctx.state, &block);
            offset += SHA256_BLOCK_SIZE;
            len -= SHA256_BLOCK_SIZE;
        }
        partial = 0;
    }
    if len != 0 {
        ctx.buf[partial..partial + len].copy_from_slice(&data[offset..offset + len]);
    }
}

/// Linux `sha224_update`.
pub fn sha224_update(ctx: &mut Sha224Ctx, data: &[u8]) {
    sha256_update(ctx, data);
}

fn sha256_final_raw(ctx: &mut Sha256Ctx, out: &mut [u8]) {
    let bitcount = ctx.bytecount << 3;
    let mut partial = (ctx.bytecount as usize) % SHA256_BLOCK_SIZE;
    ctx.buf[partial] = 0x80;
    partial += 1;
    if partial > SHA256_BLOCK_SIZE - 8 {
        ctx.buf[partial..].fill(0);
        sha256_block(&mut ctx.state, &ctx.buf);
        partial = 0;
    }
    ctx.buf[partial..SHA256_BLOCK_SIZE - 8].fill(0);
    ctx.buf[SHA256_BLOCK_SIZE - 8..].copy_from_slice(&bitcount.to_be_bytes());
    sha256_block(&mut ctx.state, &ctx.buf);
    store_digest(&ctx.state, out);
}

/// Linux `sha256_final`. Zeroizes `ctx`.
pub fn sha256_final(ctx: &mut Sha256Ctx, out: &mut [u8; SHA256_DIGEST_SIZE]) {
    sha256_final_raw(ctx, out);
    ctx.zeroize();
}

/// Linux `sha224_final`. Zeroizes `ctx`.
pub fn sha224_final(ctx: &mut Sha224Ctx, out: &mut [u8; SHA224_DIGEST_SIZE]) {
    sha256_final_raw(ctx, out);
    ctx.zeroize();
}

/// Linux `sha256`.
pub fn sha256(data: &[u8], out: &mut [u8; SHA256_DIGEST_SIZE]) {
    let mut ctx = sha256_init();
    sha256_update(&mut ctx, data);
    sha256_final(&mut ctx, out);
}

/// Linux `sha224`.
pub fn sha224(data: &[u8], out: &mut [u8; SHA224_DIGEST_SIZE]) {
    let mut ctx = sha224_init();
    sha224_update(&mut ctx, data);
    sha224_final(&mut ctx, out);
}

/// Linux `sha256_finup_2x`. Sequential fallback used by this port.
pub fn sha256_finup_2x(
    ctx: Option<&Sha256Ctx>,
    data1: &[u8],
    data2: &[u8],
    out1: &mut [u8; SHA256_DIGEST_SIZE],
    out2: &mut [u8; SHA256_DIGEST_SIZE],
) {
    let base = ctx.cloned().unwrap_or_else(sha256_init);
    let mut ctx1 = base.clone();
    sha256_update(&mut ctx1, data1);
    sha256_final_raw(&mut ctx1, out1);
    let mut ctx2 = base;
    sha256_update(&mut ctx2, data2);
    sha256_final_raw(&mut ctx2, out2);
}

/// Linux `sha256_finup_2x_is_optimized`.
#[must_use]
pub fn sha256_finup_2x_is_optimized() -> bool {
    false
}

fn hmac_prepare_states(raw_key: &[u8], iv: [u32; 8], use_sha224: bool) -> HmacSha256Key {
    let mut derived = [0u8; SHA256_BLOCK_SIZE];
    if raw_key.len() > SHA256_BLOCK_SIZE {
        if use_sha224 {
            let mut hashed = [0u8; SHA224_DIGEST_SIZE];
            sha224(raw_key, &mut hashed);
            derived[..SHA224_DIGEST_SIZE].copy_from_slice(&hashed);
            memzero_explicit(&mut hashed);
        } else {
            let mut hashed = [0u8; SHA256_DIGEST_SIZE];
            sha256(raw_key, &mut hashed);
            derived[..SHA256_DIGEST_SIZE].copy_from_slice(&hashed);
            memzero_explicit(&mut hashed);
        }
    } else {
        derived[..raw_key.len()].copy_from_slice(raw_key);
    }
    for byte in &mut derived {
        *byte ^= HMAC_IPAD;
    }
    let mut istate = Sha256BlockState { h: iv };
    sha256_block(&mut istate, &derived);
    for byte in &mut derived {
        *byte ^= HMAC_OPAD ^ HMAC_IPAD;
    }
    let mut ostate = Sha256BlockState { h: iv };
    sha256_block(&mut ostate, &derived);
    memzero_explicit(&mut derived);
    HmacSha256Key { istate, ostate }
}

/// Linux `hmac_sha256_preparekey`.
#[must_use]
pub fn hmac_sha256_preparekey(raw_key: &[u8]) -> HmacSha256Key {
    hmac_prepare_states(raw_key, SHA256_IV, false)
}

/// Linux `hmac_sha224_preparekey`.
#[must_use]
pub fn hmac_sha224_preparekey(raw_key: &[u8]) -> HmacSha224Key {
    hmac_prepare_states(raw_key, SHA224_IV, true)
}

/// Linux `hmac_sha256_init`.
#[must_use]
pub fn hmac_sha256_init(key: &HmacSha256Key) -> HmacSha256Ctx {
    HmacSha256Ctx {
        sha_ctx: Sha256Ctx {
            state: key.istate,
            bytecount: SHA256_BLOCK_SIZE as u64,
            buf: [0; SHA256_BLOCK_SIZE],
        },
        ostate: key.ostate,
    }
}

/// Linux `hmac_sha224_init`.
#[must_use]
pub fn hmac_sha224_init(key: &HmacSha224Key) -> HmacSha224Ctx {
    hmac_sha256_init(key)
}

/// Linux `hmac_sha256_update`.
pub fn hmac_sha256_update(ctx: &mut HmacSha256Ctx, data: &[u8]) {
    sha256_update(&mut ctx.sha_ctx, data);
}

/// Linux `hmac_sha224_update`.
pub fn hmac_sha224_update(ctx: &mut HmacSha224Ctx, data: &[u8]) {
    sha256_update(&mut ctx.sha_ctx, data);
}

fn hmac_final_raw(ctx: &mut HmacSha256Ctx, out: &mut [u8]) {
    let digest_size = out.len();
    sha256_final_raw(&mut ctx.sha_ctx, out);
    ctx.sha_ctx.buf = [0; SHA256_BLOCK_SIZE];
    ctx.sha_ctx.buf[..digest_size].copy_from_slice(out);
    ctx.sha_ctx.buf[digest_size] = 0x80;
    let bitcount = (8 * (SHA256_BLOCK_SIZE + digest_size)) as u32;
    ctx.sha_ctx.buf[SHA256_BLOCK_SIZE - 4..].copy_from_slice(&bitcount.to_be_bytes());
    sha256_block(&mut ctx.ostate, &ctx.sha_ctx.buf);
    store_digest(&ctx.ostate, out);
    ctx.sha_ctx.zeroize();
    memzero_explicit_u32(&mut ctx.ostate.h);
}

/// Linux `hmac_sha256_final`. Zeroizes `ctx`.
pub fn hmac_sha256_final(ctx: &mut HmacSha256Ctx, out: &mut [u8; SHA256_DIGEST_SIZE]) {
    hmac_final_raw(ctx, out);
}

/// Linux `hmac_sha224_final`. Zeroizes `ctx`.
pub fn hmac_sha224_final(ctx: &mut HmacSha224Ctx, out: &mut [u8; SHA224_DIGEST_SIZE]) {
    hmac_final_raw(ctx, out);
}

/// Linux `hmac_sha256`.
pub fn hmac_sha256(key: &HmacSha256Key, data: &[u8], out: &mut [u8; SHA256_DIGEST_SIZE]) {
    let mut ctx = hmac_sha256_init(key);
    hmac_sha256_update(&mut ctx, data);
    hmac_sha256_final(&mut ctx, out);
}

/// Linux `hmac_sha224`.
pub fn hmac_sha224(key: &HmacSha224Key, data: &[u8], out: &mut [u8; SHA224_DIGEST_SIZE]) {
    let mut ctx = hmac_sha224_init(key);
    hmac_sha224_update(&mut ctx, data);
    hmac_sha224_final(&mut ctx, out);
}

/// Linux `hmac_sha256_usingrawkey`.
pub fn hmac_sha256_usingrawkey(raw_key: &[u8], data: &[u8], out: &mut [u8; SHA256_DIGEST_SIZE]) {
    hmac_sha256(&hmac_sha256_preparekey(raw_key), data, out);
}

/// Linux `hmac_sha224_usingrawkey`.
pub fn hmac_sha224_usingrawkey(raw_key: &[u8], data: &[u8], out: &mut [u8; SHA224_DIGEST_SIZE]) {
    hmac_sha224(&hmac_sha224_preparekey(raw_key), data, out);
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

    const KUNIT_DIGESTS: [[u8; SHA256_DIGEST_SIZE]; 24] = [
        SHA256_ZERO_MESSAGE_HASH,
        [
            0x45, 0xf8, 0x3d, 0x17, 0xe1, 0x0b, 0x34, 0xfc, 0xa0, 0x1e, 0xb8, 0xf4, 0x45, 0x4d,
            0xac, 0x34, 0xa7, 0x77, 0xd9, 0x40, 0x4a, 0x46, 0x4e, 0x73, 0x2c, 0xf4, 0xab, 0xf2,
            0xc0, 0xda, 0x94, 0xc4,
        ],
        [
            0xf9, 0xd3, 0x52, 0x2f, 0xd5, 0xe0, 0x99, 0x15, 0x1c, 0xd6, 0xa9, 0x24, 0x4f, 0x40,
            0xba, 0x25, 0x33, 0x43, 0x3e, 0xe1, 0x78, 0x6a, 0xfe, 0x7d, 0x07, 0xe2, 0x29, 0x7b,
            0x6d, 0xc5, 0x73, 0xf5,
        ],
        [
            0x71, 0xf7, 0xa1, 0xef, 0x69, 0x86, 0x0e, 0xe4, 0x87, 0x25, 0x58, 0x4c, 0x07, 0x2c,
            0xfc, 0x60, 0xc5, 0xf6, 0xe2, 0x44, 0xaa, 0xfb, 0x41, 0xc7, 0x2b, 0xc5, 0x01, 0x8c,
            0x39, 0x98, 0x30, 0x37,
        ],
        [
            0x09, 0x95, 0x9a, 0xfa, 0x25, 0x18, 0x86, 0x06, 0xfe, 0x65, 0xc9, 0x2f, 0x91, 0x15,
            0x74, 0x06, 0x6c, 0xbf, 0xef, 0x7b, 0x0b, 0xc7, 0x2c, 0x05, 0xdd, 0x17, 0x5d, 0x6f,
            0x8a, 0xa5, 0xde, 0x3c,
        ],
        [
            0xe5, 0x52, 0x3c, 0x85, 0xea, 0x1b, 0xe1, 0x6c, 0xe0, 0xdb, 0xc3, 0xef, 0xf0, 0xca,
            0xc2, 0xe1, 0xb9, 0x36, 0xa1, 0x28, 0xb6, 0x9e, 0xf5, 0x6e, 0x70, 0xf7, 0xf9, 0xa7,
            0x1c, 0xd3, 0x22, 0xd0,
        ],
        [
            0x5f, 0x84, 0xd4, 0xd7, 0x2e, 0x80, 0x09, 0xef, 0x1c, 0x77, 0x7c, 0x25, 0x59, 0x63,
            0x88, 0x64, 0xfd, 0x56, 0xea, 0x23, 0xf4, 0x4f, 0x2e, 0x49, 0xcd, 0xb4, 0xaa, 0xc7,
            0x5c, 0x8b, 0x75, 0x84,
        ],
        [
            0x22, 0x6e, 0xca, 0xda, 0x00, 0x2d, 0x90, 0x96, 0x24, 0xf8, 0x55, 0x17, 0x11, 0xda,
            0x42, 0x1c, 0x78, 0x4e, 0xbf, 0xd9, 0xc5, 0xcf, 0xf3, 0xe3, 0xaf, 0xd3, 0x60, 0xcd,
            0xaa, 0xe2, 0xc7, 0x22,
        ],
        [
            0x97, 0xe2, 0x74, 0xdc, 0x6b, 0xa4, 0xaf, 0x32, 0x3b, 0x50, 0x6d, 0x80, 0xb5, 0xd3,
            0x0c, 0x36, 0xea, 0x3f, 0x5d, 0x36, 0xa7, 0x49, 0x51, 0xf3, 0xbd, 0x69, 0x68, 0x60,
            0x9b, 0xde, 0x73, 0xf5,
        ],
        [
            0x13, 0x74, 0xb1, 0x72, 0xd6, 0x53, 0x48, 0x28, 0x42, 0xd8, 0xba, 0x64, 0x20, 0x60,
            0xb6, 0x4c, 0xc3, 0xac, 0x5d, 0x93, 0x8c, 0xb9, 0xd4, 0xcc, 0xb4, 0x9f, 0x31, 0x1f,
            0xeb, 0x68, 0x35, 0x58,
        ],
        [
            0xda, 0xbe, 0xd7, 0xbc, 0x6e, 0xe6, 0x5a, 0x57, 0xeb, 0x9a, 0x93, 0xaa, 0x66, 0xd0,
            0xe0, 0xc4, 0x29, 0x7f, 0xe9, 0x3b, 0x8e, 0xdf, 0x81, 0x82, 0x8d, 0x15, 0x11, 0x59,
            0x4e, 0x13, 0xa5, 0x58,
        ],
        [
            0x8c, 0x1a, 0xba, 0x40, 0x66, 0x94, 0x19, 0xf4, 0x2e, 0xa2, 0xae, 0x94, 0x53, 0x18,
            0xb6, 0xfd, 0xa0, 0x12, 0xc5, 0xef, 0xd5, 0xd6, 0x1b, 0xa1, 0x37, 0xea, 0x19, 0x44,
            0x35, 0x54, 0x85, 0x74,
        ],
        [
            0xfd, 0x07, 0xd8, 0x77, 0x7d, 0x8b, 0x4f, 0xee, 0x60, 0x60, 0x26, 0xef, 0x2a, 0x86,
            0xfb, 0x67, 0xeb, 0x31, 0x27, 0x03, 0x99, 0x3c, 0xde, 0xe5, 0x84, 0x72, 0x71, 0x4c,
            0x33, 0x7b, 0x87, 0x13,
        ],
        [
            0x97, 0xc5, 0x58, 0x38, 0x20, 0xc7, 0xde, 0xfa, 0xdd, 0x9b, 0x10, 0xc6, 0xc2, 0x2f,
            0x94, 0xb5, 0xc0, 0x33, 0xc0, 0x20, 0x1c, 0x2f, 0xb4, 0x28, 0x5e, 0x36, 0xfa, 0x8c,
            0x24, 0x1c, 0x18, 0x27,
        ],
        [
            0x62, 0x17, 0x84, 0x26, 0x98, 0x30, 0x57, 0xca, 0x4f, 0x32, 0xd9, 0x09, 0x09, 0x34,
            0xe2, 0xcb, 0x92, 0x45, 0xd5, 0xeb, 0x8b, 0x9b, 0x3c, 0xd8, 0xaa, 0xc7, 0xd2, 0x2b,
            0x04, 0xab, 0xb3, 0x35,
        ],
        [
            0x7f, 0xe1, 0x09, 0x78, 0x5d, 0x61, 0xfa, 0x5e, 0x9b, 0x8c, 0xb1, 0xa9, 0x09, 0x69,
            0xb4, 0x24, 0x54, 0xf2, 0x1c, 0xc9, 0x5f, 0xfb, 0x59, 0x9d, 0x36, 0x1b, 0x37, 0x44,
            0xfc, 0x64, 0x79, 0xb6,
        ],
        [
            0xd2, 0x3b, 0x3a, 0xe7, 0x13, 0x4f, 0xbd, 0x29, 0x6b, 0xd2, 0x79, 0x26, 0x6c, 0xd2,
            0x22, 0x43, 0x25, 0x34, 0x9b, 0x9b, 0x22, 0xb0, 0x9f, 0x61, 0x1d, 0xf4, 0xe2, 0x65,
            0x68, 0x95, 0x02, 0x6c,
        ],
        [
            0x0c, 0x34, 0x53, 0x3f, 0x0f, 0x8a, 0x39, 0x8d, 0x63, 0xe4, 0x83, 0x6e, 0x11, 0x7d,
            0x14, 0x8e, 0x5b, 0xf0, 0x4d, 0xca, 0x23, 0x24, 0xb5, 0xd2, 0x13, 0x3f, 0xd9, 0xde,
            0x84, 0x74, 0x26, 0x59,
        ],
        [
            0xa8, 0xb8, 0x83, 0x01, 0x1b, 0x38, 0x7a, 0xca, 0x59, 0xe9, 0x5b, 0x37, 0x6a, 0xab,
            0xb4, 0x85, 0x94, 0x73, 0x26, 0x04, 0xef, 0xed, 0xf4, 0x0d, 0xd6, 0x09, 0x21, 0x09,
            0x96, 0x78, 0xe3, 0xcf,
        ],
        [
            0x0b, 0x12, 0x66, 0x96, 0x78, 0x4f, 0x2c, 0x35, 0xa4, 0xed, 0xbc, 0xb8, 0x30, 0xa6,
            0x37, 0x9b, 0x94, 0x13, 0xae, 0x86, 0xf0, 0x20, 0xfb, 0x49, 0x8f, 0x5d, 0x20, 0x70,
            0x60, 0x2b, 0x02, 0x70,
        ],
        [
            0xe4, 0xbd, 0xe4, 0x3b, 0x85, 0xf4, 0x6f, 0x11, 0xad, 0xc4, 0x79, 0xcc, 0x8e, 0x6d,
            0x8b, 0x15, 0xbb, 0xf9, 0xd3, 0x65, 0xe1, 0xf8, 0x8d, 0x22, 0x65, 0x66, 0x66, 0xb3,
            0xf5, 0xd0, 0x9c, 0xaf,
        ],
        [
            0x90, 0x5f, 0xe0, 0xfc, 0xb1, 0xdc, 0x38, 0x1b, 0xe5, 0x37, 0x3f, 0xd2, 0xcc, 0x48,
            0xc4, 0xbc, 0xb4, 0xfd, 0xf7, 0x71, 0x5f, 0x6b, 0xf4, 0xc4, 0xa6, 0x08, 0x7e, 0xfc,
            0x4e, 0x96, 0xf7, 0xc2,
        ],
        [
            0x1f, 0x34, 0x0a, 0x3b, 0xdb, 0xf7, 0x7a, 0xdb, 0x3d, 0x89, 0x85, 0x0c, 0xd2, 0xf0,
            0x0c, 0xbd, 0x25, 0x39, 0x14, 0x06, 0x28, 0x0f, 0x6b, 0x5f, 0xe3, 0x1f, 0x2a, 0xb6,
            0xca, 0x56, 0x41, 0xa1,
        ],
        [
            0x7b, 0x01, 0x2d, 0x84, 0x70, 0xee, 0xe0, 0x77, 0x3c, 0x17, 0x63, 0xfe, 0x40, 0xd7,
            0xfd, 0xa1, 0x75, 0x90, 0xb8, 0x3e, 0x50, 0xcd, 0x06, 0xb7, 0xb9, 0xb9, 0x2b, 0x91,
            0x4f, 0xba, 0xe4, 0x4c,
        ],
    ];

    #[test]
    fn sha256_matches_linux_kunit_vectors() {
        let mut data = [0u8; 16384];
        let mut digest = [0u8; SHA256_DIGEST_SIZE];
        for (i, &len) in KUNIT_LENS.iter().enumerate() {
            rand_bytes_seeded_from_len(&mut data[..len]);
            sha256(&data[..len], &mut digest);
            assert_eq!(digest, KUNIT_DIGESTS[i]);
        }
        let mut abc = [0u8; SHA256_DIGEST_SIZE];
        sha256(b"abc", &mut abc);
        assert_eq!(
            abc,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn sha224_matches_nist_and_zero_hash() {
        let mut digest = [0u8; SHA224_DIGEST_SIZE];
        sha224(&[], &mut digest);
        assert_eq!(digest, SHA224_ZERO_MESSAGE_HASH);
        sha224(b"abc", &mut digest);
        assert_eq!(
            digest,
            [
                0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22, 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2,
                0x55, 0xb3, 0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7, 0xe3, 0x6c, 0x9d, 0xa7,
            ]
        );
    }

    #[test]
    fn sha256_incremental_and_finup_2x() {
        let mut data = [0u8; 129];
        rand_bytes_seeded_from_len(&mut data);
        let mut oneshot = [0u8; SHA256_DIGEST_SIZE];
        sha256(&data, &mut oneshot);
        let mut ctx = sha256_init();
        sha256_update(&mut ctx, &data[..17]);
        sha256_update(&mut ctx, &data[17..80]);
        sha256_update(&mut ctx, &data[80..]);
        let mut streamed = [0u8; SHA256_DIGEST_SIZE];
        sha256_final(&mut ctx, &mut streamed);
        assert_eq!(streamed, oneshot);

        let mut out1 = [0u8; SHA256_DIGEST_SIZE];
        let mut out2 = [0u8; SHA256_DIGEST_SIZE];
        sha256_finup_2x(None, b"abc", b"", &mut out1, &mut out2);
        assert_eq!(out2, SHA256_ZERO_MESSAGE_HASH);
        let mut abc = [0u8; SHA256_DIGEST_SIZE];
        sha256(b"abc", &mut abc);
        assert_eq!(out1, abc);
        assert!(!sha256_finup_2x_is_optimized());
    }

    #[test]
    fn hmac_sha256_matches_fips_and_long_key() {
        let key = b"fips test key\0\0\0";
        let data = b"fips test data\0\0";
        let mut mac = [0u8; SHA256_DIGEST_SIZE];
        hmac_sha256_usingrawkey(key, data, &mut mac);
        assert_eq!(
            mac,
            [
                0x59, 0x25, 0x85, 0xcc, 0x40, 0xe9, 0x64, 0x2f, 0xe9, 0xbf, 0x82, 0xb7, 0xd3, 0x15,
                0x3d, 0x43, 0x22, 0x0b, 0x4c, 0x00, 0x90, 0x14, 0x25, 0xcf, 0x9e, 0x13, 0x2b, 0xc2,
                0x30, 0xe6, 0xe8, 0x93,
            ]
        );
        let prepared = hmac_sha256_preparekey(key);
        let mut mac2 = [0u8; SHA256_DIGEST_SIZE];
        hmac_sha256(&prepared, data, &mut mac2);
        assert_eq!(mac2, mac);

        let long_key = [0xaau8; 131];
        hmac_sha256_usingrawkey(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            &mut mac,
        );
        assert_eq!(
            mac,
            [
                0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
                0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
                0x0e, 0xe3, 0x7f, 0x54,
            ]
        );

        let mut mac224 = [0u8; SHA224_DIGEST_SIZE];
        hmac_sha224_usingrawkey(key, data, &mut mac224);
        assert_ne!(mac224, [0; SHA224_DIGEST_SIZE]);
    }
}
