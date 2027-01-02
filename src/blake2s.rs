// SPDX-License-Identifier: GPL-2.0 OR MIT
//! BLAKE2s matching Linux `lib/crypto/blake2s.c`.
//!
//! Output length is 1..=32 bytes. A keyed hash takes a key of 1..=32 bytes.
//! `blake2s_final` zeroizes the context.

use core::fmt;

use crate::memneq::{memzero_explicit, memzero_explicit_u32};

/// Linux `BLAKE2S_BLOCK_SIZE`.
pub const BLAKE2S_BLOCK_SIZE: usize = 64;
/// Linux `BLAKE2S_HASH_SIZE`.
pub const BLAKE2S_HASH_SIZE: usize = 32;
/// Linux `BLAKE2S_KEY_SIZE`.
pub const BLAKE2S_KEY_SIZE: usize = 32;
/// Linux `BLAKE2S_128_HASH_SIZE`.
pub const BLAKE2S_128_HASH_SIZE: usize = 16;
/// Linux `BLAKE2S_160_HASH_SIZE`.
pub const BLAKE2S_160_HASH_SIZE: usize = 20;
/// Linux `BLAKE2S_224_HASH_SIZE`.
pub const BLAKE2S_224_HASH_SIZE: usize = 28;
/// Linux `BLAKE2S_256_HASH_SIZE`.
pub const BLAKE2S_256_HASH_SIZE: usize = 32;

const BLAKE2S_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Linux `blake2s_ctx`.
#[derive(Clone)]
pub struct Blake2sCtx {
    h: [u32; 8],
    t: [u32; 2],
    f: [u32; 2],
    buf: [u8; BLAKE2S_BLOCK_SIZE],
    buflen: usize,
    outlen: usize,
}

impl fmt::Debug for Blake2sCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Blake2sCtx")
            .field("h", &"[REDACTED]")
            .field("t", &self.t)
            .field("f", &self.f)
            .field("buf", &"[REDACTED]")
            .field("buflen", &self.buflen)
            .field("outlen", &self.outlen)
            .finish()
    }
}

impl Drop for Blake2sCtx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Blake2sCtx {
    fn zeroize(&mut self) {
        memzero_explicit_u32(&mut self.h);
        memzero_explicit_u32(&mut self.t);
        memzero_explicit_u32(&mut self.f);
        memzero_explicit(&mut self.buf);
        self.buflen = 0;
        self.outlen = 0;
    }
}

fn load_le32(block: &[u8], i: usize) -> u32 {
    let o = i * 4;
    u32::from_le_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]])
}

fn g(v: &mut [u32; 16], m: &[u32; 16], r: usize, i: usize, idx: [usize; 4]) {
    let [a, b, c, d] = idx;
    v[a] = v[a]
        .wrapping_add(v[b])
        .wrapping_add(m[BLAKE2S_SIGMA[r][2 * i]]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a]
        .wrapping_add(v[b])
        .wrapping_add(m[BLAKE2S_SIGMA[r][2 * i + 1]]);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

fn increment_counter(ctx: &mut Blake2sCtx, inc: u32) {
    ctx.t[0] = ctx.t[0].wrapping_add(inc);
    ctx.t[1] = ctx.t[1].wrapping_add(u32::from(ctx.t[0] < inc));
}

fn compress(ctx: &mut Blake2sCtx, data: &[u8], nblocks: usize, inc: u32) {
    let mut offset = 0;
    for _ in 0..nblocks {
        increment_counter(ctx, inc);
        let block = &data[offset..offset + BLAKE2S_BLOCK_SIZE];
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = load_le32(block, i);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&ctx.h);
        v[8] = BLAKE2S_IV[0];
        v[9] = BLAKE2S_IV[1];
        v[10] = BLAKE2S_IV[2];
        v[11] = BLAKE2S_IV[3];
        v[12] = BLAKE2S_IV[4] ^ ctx.t[0];
        v[13] = BLAKE2S_IV[5] ^ ctx.t[1];
        v[14] = BLAKE2S_IV[6] ^ ctx.f[0];
        v[15] = BLAKE2S_IV[7] ^ ctx.f[1];

        for r in 0..10 {
            g(&mut v, &m, r, 0, [0, 4, 8, 12]);
            g(&mut v, &m, r, 1, [1, 5, 9, 13]);
            g(&mut v, &m, r, 2, [2, 6, 10, 14]);
            g(&mut v, &m, r, 3, [3, 7, 11, 15]);
            g(&mut v, &m, r, 4, [0, 5, 10, 15]);
            g(&mut v, &m, r, 5, [1, 6, 11, 12]);
            g(&mut v, &m, r, 6, [2, 7, 8, 13]);
            g(&mut v, &m, r, 7, [3, 4, 9, 14]);
        }

        for i in 0..8 {
            ctx.h[i] ^= v[i] ^ v[i + 8];
        }
        offset += BLAKE2S_BLOCK_SIZE;
    }
}

fn blake2s_init_inner(outlen: usize, key: Option<&[u8]>) -> Blake2sCtx {
    let keylen = key.map_or(0, <[u8]>::len);
    let mut ctx = Blake2sCtx {
        h: BLAKE2S_IV,
        t: [0; 2],
        f: [0; 2],
        buf: [0; BLAKE2S_BLOCK_SIZE],
        buflen: 0,
        outlen,
    };
    ctx.h[0] ^= 0x0101_0000 | ((keylen as u32) << 8) | outlen as u32;
    if let Some(key) = key
        && !key.is_empty()
    {
        ctx.buf[..key.len()].copy_from_slice(key);
        ctx.buflen = BLAKE2S_BLOCK_SIZE;
    }
    ctx
}

/// Linux `blake2s_init`.
#[must_use]
pub fn blake2s_init(outlen: usize) -> Blake2sCtx {
    blake2s_init_inner(outlen, None)
}

/// Linux `blake2s_init_key`.
#[must_use]
pub fn blake2s_init_key(outlen: usize, key: &[u8]) -> Blake2sCtx {
    blake2s_init_inner(outlen, Some(key))
}

/// Linux `blake2s_update`.
pub fn blake2s_update(ctx: &mut Blake2sCtx, mut input: &[u8]) {
    if input.is_empty() {
        return;
    }
    let fill = BLAKE2S_BLOCK_SIZE - ctx.buflen;
    if input.len() > fill {
        ctx.buf[ctx.buflen..].copy_from_slice(&input[..fill]);
        let buf = ctx.buf;
        compress(ctx, &buf, 1, BLAKE2S_BLOCK_SIZE as u32);
        ctx.buflen = 0;
        input = &input[fill..];
    }
    if input.len() > BLAKE2S_BLOCK_SIZE {
        let nblocks = input.len().div_ceil(BLAKE2S_BLOCK_SIZE);
        compress(ctx, input, nblocks - 1, BLAKE2S_BLOCK_SIZE as u32);
        let consumed = BLAKE2S_BLOCK_SIZE * (nblocks - 1);
        input = &input[consumed..];
    }
    ctx.buf[ctx.buflen..ctx.buflen + input.len()].copy_from_slice(input);
    ctx.buflen += input.len();
}

/// Linux `blake2s_final`. Zeroizes `ctx`.
pub fn blake2s_final(ctx: &mut Blake2sCtx, out: &mut [u8]) {
    ctx.f[0] = u32::MAX;
    ctx.buf[ctx.buflen..].fill(0);
    let buf = ctx.buf;
    compress(ctx, &buf, 1, ctx.buflen as u32);
    let mut digest = [0u8; BLAKE2S_HASH_SIZE];
    for (i, word) in ctx.h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out[..ctx.outlen].copy_from_slice(&digest[..ctx.outlen]);
    ctx.zeroize();
}

/// Linux `blake2s`. Pass `None` for an unkeyed hash.
pub fn blake2s(key: Option<&[u8]>, input: &[u8], out: &mut [u8]) {
    let mut ctx = match key {
        Some(key) if !key.is_empty() => blake2s_init_key(out.len(), key),
        _ => blake2s_init(out.len()),
    };
    blake2s_update(&mut ctx, input);
    blake2s_final(&mut ctx, out);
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

    const KUNIT_DIGESTS: [[u8; BLAKE2S_HASH_SIZE]; 24] = [
        [
            0x69, 0x21, 0x7a, 0x30, 0x79, 0x90, 0x80, 0x94, 0xe1, 0x11, 0x21, 0xd0, 0x42, 0x35,
            0x4a, 0x7c, 0x1f, 0x55, 0xb6, 0x48, 0x2c, 0xa1, 0xa5, 0x1e, 0x1b, 0x25, 0x0d, 0xfd,
            0x1e, 0xd0, 0xee, 0xf9,
        ],
        [
            0x7c, 0xab, 0x53, 0xe2, 0x48, 0x87, 0xdf, 0x64, 0x98, 0x6a, 0xc1, 0x7e, 0xf0, 0x01,
            0x4d, 0xc9, 0x07, 0x4f, 0xb8, 0x2f, 0x46, 0xd7, 0xee, 0xa9, 0xad, 0xe5, 0xf8, 0x21,
            0xac, 0xfe, 0x17, 0x58,
        ],
        [
            0x5e, 0x63, 0x2c, 0xd0, 0xf8, 0x7b, 0xf5, 0xae, 0x61, 0x97, 0x94, 0x57, 0xc8, 0x76,
            0x22, 0xd9, 0x8b, 0x04, 0x5e, 0xf1, 0x5d, 0xd0, 0xfc, 0xd9, 0x0c, 0x19, 0x2e, 0xe2,
            0xc5, 0xd9, 0x73, 0x51,
        ],
        [
            0x33, 0x65, 0xa6, 0x37, 0xbf, 0xf8, 0x4f, 0x15, 0x4c, 0xac, 0x9e, 0xa4, 0x3b, 0x02,
            0x07, 0x0c, 0x80, 0x86, 0x0d, 0x6c, 0xe4, 0xaf, 0x1c, 0xbc, 0x0b, 0x9c, 0x0a, 0x98,
            0xc2, 0x99, 0x71, 0xcd,
        ],
        [
            0x59, 0xd2, 0x10, 0xd3, 0x75, 0xac, 0x48, 0x32, 0xb1, 0xea, 0xee, 0xcf, 0x0a, 0xd2,
            0x8b, 0x15, 0x5d, 0x72, 0x71, 0x4c, 0xa7, 0x29, 0xb0, 0x7a, 0x44, 0x48, 0x8a, 0x54,
            0x54, 0x54, 0x41, 0xf5,
        ],
        [
            0xdc, 0xfc, 0x46, 0x81, 0xc6, 0x1b, 0x2b, 0x47, 0x8b, 0xed, 0xe0, 0x73, 0x34, 0x38,
            0x53, 0x92, 0x97, 0x2f, 0xfb, 0x51, 0xab, 0x4f, 0x2d, 0x9d, 0x69, 0x04, 0xa9, 0x5d,
            0x33, 0xef, 0xcb, 0x1c,
        ],
        [
            0xd6, 0x2a, 0x7f, 0x96, 0x04, 0x4d, 0x16, 0xc8, 0x49, 0xe0, 0x37, 0x33, 0xe3, 0x7b,
            0x34, 0x56, 0x99, 0xc5, 0x78, 0x57, 0x06, 0x02, 0xb4, 0xea, 0x80, 0xc4, 0xf8, 0x8f,
            0x8d, 0x2b, 0xe4, 0x05,
        ],
        [
            0x8b, 0x58, 0x62, 0xb5, 0x85, 0xf6, 0x83, 0x36, 0xf5, 0x34, 0xb8, 0xd4, 0xbc, 0x5c,
            0x8b, 0x38, 0xfd, 0x15, 0xcd, 0x44, 0x83, 0x25, 0x71, 0xe1, 0xd5, 0xe8, 0xa1, 0xa4,
            0x36, 0x98, 0x7e, 0x68,
        ],
        [
            0x7e, 0xeb, 0x06, 0x87, 0xdf, 0x1a, 0xdc, 0xe5, 0xfb, 0x64, 0xd4, 0xd1, 0x5d, 0x9e,
            0x75, 0xc0, 0xb9, 0xad, 0x55, 0x6c, 0xe6, 0xba, 0x4d, 0x98, 0x2f, 0xbf, 0x72, 0xad,
            0x61, 0x37, 0xf6, 0x11,
        ],
        [
            0x72, 0xdb, 0x43, 0x16, 0x57, 0x8e, 0x3a, 0x96, 0xf3, 0x98, 0x19, 0x24, 0x17, 0x3b,
            0xe8, 0xad, 0xa1, 0x9b, 0xa4, 0x1b, 0x74, 0x85, 0x2e, 0x24, 0x70, 0xea, 0x31, 0x5a,
            0x1c, 0xbe, 0x43, 0xb5,
        ],
        [
            0x32, 0x48, 0xb0, 0xf0, 0x3f, 0xbb, 0xd2, 0xa3, 0xfd, 0xf6, 0x28, 0x4a, 0x2a, 0xc5,
            0xbe, 0x4b, 0x73, 0x50, 0x63, 0xd6, 0x16, 0x00, 0xef, 0xed, 0xfe, 0x97, 0x41, 0x29,
            0xb2, 0x84, 0xc4, 0xa3,
        ],
        [
            0x17, 0xda, 0x6b, 0x96, 0x6a, 0xa6, 0xa4, 0xa6, 0xa6, 0xf3, 0x9d, 0x18, 0x19, 0x8d,
            0x98, 0x7c, 0x66, 0x38, 0xe8, 0x99, 0xe7, 0x0a, 0x50, 0x92, 0xaf, 0x11, 0x80, 0x05,
            0x66, 0xed, 0xab, 0x74,
        ],
        [
            0x13, 0xd5, 0x8b, 0x22, 0xae, 0x90, 0x7b, 0x67, 0x87, 0x4e, 0x3c, 0x35, 0x4e, 0x01,
            0xf0, 0xb1, 0xd3, 0xd1, 0x67, 0xbb, 0x43, 0xdb, 0x7c, 0x75, 0xa4, 0xc7, 0x64, 0x83,
            0x1e, 0x9b, 0x98, 0xad,
        ],
        [
            0x6f, 0xe0, 0x5d, 0x9d, 0xd5, 0x78, 0x29, 0xfb, 0xd0, 0x77, 0xd1, 0x8a, 0xf0, 0x80,
            0xcb, 0x81, 0x71, 0x9e, 0x4d, 0x49, 0xde, 0x74, 0x2a, 0x37, 0xc0, 0xd5, 0xf0, 0xfa,
            0x50, 0xe6, 0x23, 0xfe,
        ],
        [
            0x89, 0xac, 0xf6, 0xe7, 0x5e, 0xba, 0x53, 0xf4, 0x92, 0x32, 0xd5, 0x64, 0xfb, 0xc4,
            0x08, 0xac, 0x2c, 0x19, 0x6e, 0x63, 0x13, 0x75, 0xd0, 0x60, 0x54, 0x35, 0x82, 0xc4,
            0x6d, 0x03, 0x1a, 0x05,
        ],
        [
            0x1c, 0xaf, 0x94, 0x7d, 0x9c, 0xce, 0x57, 0x64, 0xf8, 0xa8, 0x25, 0x45, 0x32, 0x86,
            0x2b, 0x04, 0xb3, 0x2e, 0x67, 0xca, 0x73, 0x04, 0x2f, 0xab, 0xcc, 0xda, 0x9e, 0x42,
            0xa1, 0xaf, 0x83, 0x5a,
        ],
        [
            0x21, 0xdf, 0xdc, 0x29, 0xd9, 0xfc, 0x7b, 0xe7, 0x3a, 0xc4, 0xe1, 0x61, 0xc5, 0xb5,
            0xe1, 0xee, 0x7a, 0x9d, 0x0c, 0x66, 0x36, 0x63, 0xe4, 0x12, 0x62, 0xe2, 0xf5, 0x68,
            0x72, 0xfc, 0x1e, 0x18,
        ],
        [
            0x6e, 0xc7, 0x2e, 0xac, 0xd0, 0xbb, 0x22, 0xe0, 0xc2, 0x40, 0xb2, 0xfe, 0x8c, 0xaf,
            0x9e, 0xcf, 0x32, 0x06, 0xc6, 0x45, 0x29, 0xbd, 0xe0, 0x7f, 0x53, 0x32, 0xc3, 0x2b,
            0x2f, 0x68, 0x12, 0xcd,
        ],
        [
            0x76, 0xba, 0x52, 0xb5, 0x09, 0xf5, 0x19, 0x09, 0x70, 0x1c, 0x09, 0x28, 0xb4, 0xaa,
            0x98, 0x6a, 0x79, 0xe7, 0x5e, 0xcd, 0xe8, 0xa4, 0x73, 0x69, 0x1f, 0xf8, 0x05, 0x0a,
            0xb4, 0xfe, 0xf9, 0x63,
        ],
        [
            0xf7, 0xad, 0xf9, 0xc8, 0x0e, 0x04, 0x2f, 0xdf, 0xbe, 0x39, 0x79, 0x07, 0x0d, 0xd8,
            0x1b, 0x06, 0x42, 0x3a, 0x43, 0x93, 0xf6, 0x7c, 0xc4, 0xe5, 0xc2, 0xd5, 0xd0, 0xa6,
            0x35, 0x6c, 0xbd, 0x17,
        ],
        [
            0x38, 0xd7, 0xab, 0x7e, 0x08, 0xdc, 0x1e, 0xab, 0x55, 0xbb, 0x3b, 0x7b, 0x6a, 0x17,
            0xcc, 0x79, 0xa7, 0x02, 0x62, 0x66, 0x9b, 0xca, 0xee, 0xc0, 0x3d, 0x75, 0x34, 0x2e,
            0x55, 0x82, 0x26, 0x3c,
        ],
        [
            0xf7, 0xeb, 0x2f, 0x24, 0x98, 0x54, 0x04, 0x5a, 0x19, 0xe4, 0x12, 0x9d, 0x97, 0xbc,
            0x87, 0xa5, 0x0b, 0x85, 0x29, 0xa1, 0x36, 0x89, 0xc9, 0xba, 0xa0, 0xe0, 0xac, 0x99,
            0x7d, 0xa4, 0x51, 0x9f,
        ],
        [
            0x8f, 0xe8, 0xa7, 0x79, 0x02, 0xbb, 0x4a, 0x56, 0x66, 0x91, 0xef, 0x22, 0xd1, 0x09,
            0x26, 0x6c, 0xa9, 0x13, 0xd7, 0x44, 0xc7, 0x19, 0x9c, 0x0b, 0xfb, 0x4f, 0xca, 0x72,
            0x8f, 0x34, 0xf7, 0x82,
        ],
        [
            0xaa, 0x21, 0xbb, 0x25, 0x4b, 0x66, 0x6e, 0x29, 0x71, 0xc1, 0x44, 0x67, 0x19, 0xed,
            0xe6, 0xe6, 0x61, 0x13, 0xf4, 0xb7, 0x02, 0x94, 0x81, 0x0f, 0xa7, 0x4d, 0xbb, 0x2c,
            0xb8, 0xeb, 0x41, 0x0e,
        ],
    ];

    #[test]
    fn blake2s_matches_linux_kunit_vectors() {
        let mut data = [0u8; 16384];
        let mut digest = [0u8; BLAKE2S_HASH_SIZE];
        for (i, &len) in KUNIT_LENS.iter().enumerate() {
            rand_bytes_seeded_from_len(&mut data[..len]);
            blake2s(None, &data[..len], &mut digest);
            assert_eq!(digest, KUNIT_DIGESTS[i]);
        }
    }

    #[test]
    fn blake2s_keyed_all_lengths_match_linux_kunit() {
        let mut data = [0u8; 100];
        let mut key = [0u8; BLAKE2S_KEY_SIZE];
        let mut hash = [0u8; BLAKE2S_HASH_SIZE];
        rand_bytes_seeded_from_len(&mut data);
        let mut main_ctx = blake2s_init(BLAKE2S_HASH_SIZE);
        for key_len in 0..=BLAKE2S_KEY_SIZE {
            rand_bytes_seeded_from_len(&mut key[..key_len]);
            for out_len in 1..=BLAKE2S_HASH_SIZE {
                let key = if key_len == 0 {
                    None
                } else {
                    Some(&key[..key_len])
                };
                blake2s(key, &data, &mut hash[..out_len]);
                blake2s_update(&mut main_ctx, &hash[..out_len]);
            }
        }
        let mut main_hash = [0u8; BLAKE2S_HASH_SIZE];
        blake2s_final(&mut main_ctx, &mut main_hash);
        assert_eq!(
            main_hash,
            [
                0xa6, 0xad, 0xcd, 0xb8, 0xd9, 0xdd, 0xc7, 0x70, 0x07, 0x09, 0x7f, 0x9f, 0x41, 0xa9,
                0x70, 0xa4, 0x1c, 0xca, 0x61, 0xbb, 0x58, 0xb5, 0xb2, 0x1d, 0xd1, 0x71, 0x16, 0xb0,
                0x49, 0x4f, 0x9e, 0x1b,
            ]
        );
    }

    #[test]
    fn blake2s_incremental_matches_oneshot() {
        let mut data = [0u8; 200];
        rand_bytes_seeded_from_len(&mut data);
        let mut oneshot = [0u8; BLAKE2S_HASH_SIZE];
        blake2s(None, &data, &mut oneshot);
        let mut ctx = blake2s_init(BLAKE2S_HASH_SIZE);
        blake2s_update(&mut ctx, &data[..17]);
        blake2s_update(&mut ctx, &data[17..80]);
        blake2s_update(&mut ctx, &data[80..]);
        let mut streamed = [0u8; BLAKE2S_HASH_SIZE];
        blake2s_final(&mut ctx, &mut streamed);
        assert_eq!(streamed, oneshot);

        let key = [0x11u8; 16];
        let mut keyed = [0u8; BLAKE2S_HASH_SIZE];
        blake2s(Some(&key), &data, &mut keyed);
        let mut ctx = blake2s_init_key(BLAKE2S_HASH_SIZE, &key);
        blake2s_update(&mut ctx, &data);
        let mut keyed_inc = [0u8; BLAKE2S_HASH_SIZE];
        blake2s_final(&mut ctx, &mut keyed_inc);
        assert_eq!(keyed_inc, keyed);
    }
}
