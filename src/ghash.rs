// SPDX-License-Identifier: GPL-2.0-or-later
//! GHASH and POLYVAL matching Linux `lib/crypto/gf128hash.c`.
//!
//! Both hashes operate in GF(2^128). GHASH uses the NIST bit order. POLYVAL
//! uses little-endian natural bit order. Blocks are 16 bytes.

use core::fmt;

use crate::memneq::memzero_explicit;

/// Linux `GHASH_BLOCK_SIZE`.
pub const GHASH_BLOCK_SIZE: usize = 16;
/// Linux `GHASH_DIGEST_SIZE`.
pub const GHASH_DIGEST_SIZE: usize = 16;
/// Linux `POLYVAL_BLOCK_SIZE`.
pub const POLYVAL_BLOCK_SIZE: usize = 16;
/// Linux `POLYVAL_DIGEST_SIZE`.
pub const POLYVAL_DIGEST_SIZE: usize = 16;

/// Linux `polyval_elem`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PolyvalElem {
    /// POLYVAL-format bytes.
    pub bytes: [u8; POLYVAL_BLOCK_SIZE],
}

/// Linux `ghash_key`.
#[derive(Clone, Default)]
pub struct GhashKey {
    h: PolyvalElem,
}

/// Linux `polyval_key`.
#[derive(Clone, Default)]
pub struct PolyvalKey {
    h: PolyvalElem,
}

/// Linux `ghash_ctx`.
#[derive(Clone)]
pub struct GhashCtx {
    key: GhashKey,
    acc: PolyvalElem,
    partial: usize,
}

/// Linux `polyval_ctx`.
#[derive(Clone)]
pub struct PolyvalCtx {
    key: PolyvalKey,
    acc: PolyvalElem,
    partial: usize,
}

impl fmt::Debug for GhashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GhashKey")
            .field("h", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for PolyvalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolyvalKey")
            .field("h", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for GhashCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GhashCtx")
            .field("key", &"[REDACTED]")
            .field("acc", &"[REDACTED]")
            .field("partial", &self.partial)
            .finish()
    }
}

impl fmt::Debug for PolyvalCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolyvalCtx")
            .field("key", &"[REDACTED]")
            .field("acc", &"[REDACTED]")
            .field("partial", &self.partial)
            .finish()
    }
}

impl GhashKey {
    /// Explicitly zeroize the GHASH key.
    pub fn zeroize(&mut self) {
        memzero_explicit(&mut self.h.bytes);
    }
}

impl PolyvalKey {
    /// Explicitly zeroize the POLYVAL key.
    pub fn zeroize(&mut self) {
        memzero_explicit(&mut self.h.bytes);
    }
}

impl Drop for GhashKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for PolyvalKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for GhashCtx {
    fn drop(&mut self) {
        self.key.zeroize();
        memzero_explicit(&mut self.acc.bytes);
        self.partial = 0;
    }
}

impl Drop for PolyvalCtx {
    fn drop(&mut self) {
        self.key.zeroize();
        memzero_explicit(&mut self.acc.bytes);
        self.partial = 0;
    }
}

fn le64_at(data: &[u8], offset: usize) -> u64 {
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

fn be64_at(data: &[u8], offset: usize) -> u64 {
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

fn elem_lo(elem: &PolyvalElem) -> u64 {
    le64_at(&elem.bytes, 0)
}

fn elem_hi(elem: &PolyvalElem) -> u64 {
    le64_at(&elem.bytes, 8)
}

fn set_elem(elem: &mut PolyvalElem, lo: u64, hi: u64) {
    elem.bytes[..8].copy_from_slice(&lo.to_le_bytes());
    elem.bytes[8..].copy_from_slice(&hi.to_le_bytes());
}

fn clmul64(a: u64, b: u64) -> (u64, u64) {
    let a0 = a & 0x1111_1111_1111_1110;
    let a1 = a & 0x2222_2222_2222_2220;
    let a2 = a & 0x4444_4444_4444_4440;
    let a3 = a & 0x8888_8888_8888_8880;
    let b0 = b & 0x1111_1111_1111_1111;
    let b1 = b & 0x2222_2222_2222_2222;
    let b2 = b & 0x4444_4444_4444_4444;
    let b3 = b & 0x8888_8888_8888_8888;

    let c0 = (u128::from(a0) * u128::from(b0))
        ^ (u128::from(a1) * u128::from(b3))
        ^ (u128::from(a2) * u128::from(b2))
        ^ (u128::from(a3) * u128::from(b1));
    let c1 = (u128::from(a0) * u128::from(b1))
        ^ (u128::from(a1) * u128::from(b0))
        ^ (u128::from(a2) * u128::from(b3))
        ^ (u128::from(a3) * u128::from(b2));
    let c2 = (u128::from(a0) * u128::from(b2))
        ^ (u128::from(a1) * u128::from(b1))
        ^ (u128::from(a2) * u128::from(b0))
        ^ (u128::from(a3) * u128::from(b3));
    let c3 = (u128::from(a0) * u128::from(b3))
        ^ (u128::from(a1) * u128::from(b2))
        ^ (u128::from(a2) * u128::from(b1))
        ^ (u128::from(a3) * u128::from(b0));

    let e0 = b & 0u64.wrapping_sub(a & 1);
    let e1 = b & 0u64.wrapping_sub((a >> 1) & 1);
    let e2 = b & 0u64.wrapping_sub((a >> 2) & 1);
    let e3 = b & 0u64.wrapping_sub((a >> 3) & 1);
    let extra_lo = e0 ^ (e1 << 1) ^ (e2 << 2) ^ (e3 << 3);
    let extra_hi = (e1 >> 63) ^ (e2 >> 62) ^ (e3 >> 61);

    let out_lo = ((c0 as u64) & 0x1111_1111_1111_1111)
        ^ ((c1 as u64) & 0x2222_2222_2222_2222)
        ^ ((c2 as u64) & 0x4444_4444_4444_4444)
        ^ ((c3 as u64) & 0x8888_8888_8888_8888)
        ^ extra_lo;
    let out_hi = (((c0 >> 64) as u64) & 0x1111_1111_1111_1111)
        ^ (((c1 >> 64) as u64) & 0x2222_2222_2222_2222)
        ^ (((c2 >> 64) as u64) & 0x4444_4444_4444_4444)
        ^ (((c3 >> 64) as u64) & 0x8888_8888_8888_8888)
        ^ extra_hi;
    (out_lo, out_hi)
}

/// Linux `polyval_mul_generic`: `a = a * b * x^-128`.
pub fn polyval_mul(a: &mut PolyvalElem, b: &PolyvalElem) {
    let (c0, mut c1) = clmul64(elem_lo(a), elem_lo(b));
    let (mut c2, mut c3) = clmul64(elem_hi(a), elem_hi(b));
    let (mut mi0, mut mi1) = clmul64(elem_lo(a) ^ elem_hi(a), elem_lo(b) ^ elem_hi(b));
    mi0 ^= c0 ^ c2;
    mi1 ^= c1 ^ c3;
    c1 ^= mi0;
    c2 ^= mi1;

    c1 ^= (c0 << 63) ^ (c0 << 62) ^ (c0 << 57);
    c2 ^= c0 ^ (c0 >> 1) ^ (c0 >> 2) ^ (c0 >> 7);
    c2 ^= (c1 << 63) ^ (c1 << 62) ^ (c1 << 57);
    c3 ^= c1 ^ (c1 >> 1) ^ (c1 >> 2) ^ (c1 >> 7);
    set_elem(a, c2, c3);
}

fn ghash_key_to_polyval(input: &[u8; GHASH_BLOCK_SIZE]) -> PolyvalElem {
    let hi = be64_at(input, 0);
    let lo = be64_at(input, 8);
    let mask = ((hi as i64) >> 63) as u64;
    let hi = (hi << 1) ^ (lo >> 63) ^ (mask & (0xc2u64 << 56));
    let lo = (lo << 1) ^ (mask & 1);
    let mut out = PolyvalElem::default();
    set_elem(&mut out, lo, hi);
    out
}

fn polyval_acc_to_ghash(acc: &PolyvalElem, out: &mut [u8; GHASH_BLOCK_SIZE]) {
    out[..8].copy_from_slice(&elem_hi(acc).to_be_bytes());
    out[8..].copy_from_slice(&elem_lo(acc).to_be_bytes());
}

/// Linux `ghash_preparekey`.
pub fn ghash_preparekey(key: &mut GhashKey, raw_key: &[u8; GHASH_BLOCK_SIZE]) {
    key.h = ghash_key_to_polyval(raw_key);
}

/// Linux `polyval_preparekey`.
pub fn polyval_preparekey(key: &mut PolyvalKey, raw_key: &[u8; POLYVAL_BLOCK_SIZE]) {
    key.h.bytes.copy_from_slice(raw_key);
}

/// Linux `ghash_init`.
#[must_use]
pub fn ghash_init(key: &GhashKey) -> GhashCtx {
    GhashCtx {
        key: key.clone(),
        acc: PolyvalElem::default(),
        partial: 0,
    }
}

/// Linux `polyval_init`.
#[must_use]
pub fn polyval_init(key: &PolyvalKey) -> PolyvalCtx {
    PolyvalCtx {
        key: key.clone(),
        acc: PolyvalElem::default(),
        partial: 0,
    }
}

fn ghash_blocks(ctx: &mut GhashCtx, data: &[u8], nblocks: usize) {
    let mut offset = 0;
    for _ in 0..nblocks {
        let lo = elem_lo(&ctx.acc) ^ be64_at(data, offset + 8);
        let hi = elem_hi(&ctx.acc) ^ be64_at(data, offset);
        set_elem(&mut ctx.acc, lo, hi);
        polyval_mul(&mut ctx.acc, &ctx.key.h);
        offset += GHASH_BLOCK_SIZE;
    }
}

fn polyval_blocks(ctx: &mut PolyvalCtx, data: &[u8], nblocks: usize) {
    let mut offset = 0;
    for _ in 0..nblocks {
        let lo = elem_lo(&ctx.acc) ^ le64_at(data, offset);
        let hi = elem_hi(&ctx.acc) ^ le64_at(data, offset + 8);
        set_elem(&mut ctx.acc, lo, hi);
        polyval_mul(&mut ctx.acc, &ctx.key.h);
        offset += POLYVAL_BLOCK_SIZE;
    }
}

/// Linux `ghash_update`.
pub fn ghash_update(ctx: &mut GhashCtx, data: &[u8]) {
    let mut data = data;
    if ctx.partial != 0 {
        let n = data.len().min(GHASH_BLOCK_SIZE - ctx.partial);
        for _ in 0..n {
            ctx.acc.bytes[GHASH_BLOCK_SIZE - 1 - ctx.partial] ^= data[0];
            ctx.partial += 1;
            data = &data[1..];
        }
        if ctx.partial < GHASH_BLOCK_SIZE {
            return;
        }
        polyval_mul(&mut ctx.acc, &ctx.key.h);
        ctx.partial = 0;
    }
    if data.len() >= GHASH_BLOCK_SIZE {
        let nblocks = data.len() / GHASH_BLOCK_SIZE;
        ghash_blocks(ctx, data, nblocks);
        data = &data[nblocks * GHASH_BLOCK_SIZE..];
    }
    for (i, byte) in data.iter().enumerate() {
        ctx.acc.bytes[GHASH_BLOCK_SIZE - 1 - i] ^= *byte;
    }
    ctx.partial = data.len();
}

/// Linux `polyval_update`.
pub fn polyval_update(ctx: &mut PolyvalCtx, data: &[u8]) {
    let mut data = data;
    if ctx.partial != 0 {
        let n = data.len().min(POLYVAL_BLOCK_SIZE - ctx.partial);
        for byte in data.iter().take(n) {
            ctx.acc.bytes[ctx.partial] ^= *byte;
            ctx.partial += 1;
        }
        data = &data[n..];
        if ctx.partial < POLYVAL_BLOCK_SIZE {
            return;
        }
        polyval_mul(&mut ctx.acc, &ctx.key.h);
        ctx.partial = 0;
    }
    if data.len() >= POLYVAL_BLOCK_SIZE {
        let nblocks = data.len() / POLYVAL_BLOCK_SIZE;
        polyval_blocks(ctx, data, nblocks);
        data = &data[nblocks * POLYVAL_BLOCK_SIZE..];
    }
    for (i, byte) in data.iter().enumerate() {
        ctx.acc.bytes[i] ^= *byte;
    }
    ctx.partial = data.len();
}

/// Linux `ghash_final`. Zeroizes `ctx`.
pub fn ghash_final(ctx: &mut GhashCtx, out: &mut [u8; GHASH_DIGEST_SIZE]) {
    if ctx.partial != 0 {
        polyval_mul(&mut ctx.acc, &ctx.key.h);
    }
    polyval_acc_to_ghash(&ctx.acc, out);
    ctx.key.zeroize();
    memzero_explicit(&mut ctx.acc.bytes);
    ctx.partial = 0;
}

/// Linux `polyval_final`. Zeroizes `ctx`.
pub fn polyval_final(ctx: &mut PolyvalCtx, out: &mut [u8; POLYVAL_DIGEST_SIZE]) {
    if ctx.partial != 0 {
        polyval_mul(&mut ctx.acc, &ctx.key.h);
    }
    out.copy_from_slice(&ctx.acc.bytes);
    ctx.key.zeroize();
    memzero_explicit(&mut ctx.acc.bytes);
    ctx.partial = 0;
}

/// Linux `ghash`.
pub fn ghash(key: &GhashKey, data: &[u8], out: &mut [u8; GHASH_DIGEST_SIZE]) {
    let mut ctx = ghash_init(key);
    ghash_update(&mut ctx, data);
    ghash_final(&mut ctx, out);
}

/// Linux `polyval`.
pub fn polyval(key: &PolyvalKey, data: &[u8], out: &mut [u8; POLYVAL_DIGEST_SIZE]) {
    let mut ctx = polyval_init(key);
    polyval_update(&mut ctx, data);
    polyval_final(&mut ctx, out);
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

    #[test]
    fn ghash_matches_linux_kunit_vectors() {
        let mut raw_key = [0u8; GHASH_BLOCK_SIZE];
        rand_bytes_seeded_from_len(&mut raw_key);
        let mut key = GhashKey::default();
        ghash_preparekey(&mut key, &raw_key);

        let cases: [(usize, [u8; 16]); 6] = [
            (0, [0; 16]),
            (
                1,
                [
                    0x13, 0x91, 0xa1, 0x11, 0x08, 0xc3, 0x7e, 0xeb, 0x21, 0x42, 0x4a, 0xd6, 0x45,
                    0x0f, 0x41, 0xa7,
                ],
            ),
            (
                16,
                [
                    0xaa, 0xe0, 0xdc, 0x7f, 0xcf, 0x8b, 0xe6, 0x0c, 0x2e, 0x93, 0x89, 0x7d, 0x68,
                    0x4e, 0xc2, 0x63,
                ],
            ),
            (
                64,
                [
                    0xe7, 0xca, 0xbe, 0xe7, 0x66, 0xc8, 0x85, 0xad, 0xbc, 0xaf, 0x58, 0x21, 0xd7,
                    0x67, 0x82, 0x15,
                ],
            ),
            (
                65,
                [
                    0x9f, 0x48, 0x10, 0xd9, 0xa2, 0x6b, 0x9d, 0xe0, 0xb1, 0x87, 0xe1, 0x39, 0xc3,
                    0xd7, 0xee, 0x09,
                ],
            ),
            (
                4096,
                [
                    0x4d, 0x65, 0xe6, 0x9c, 0xeb, 0x6a, 0x46, 0x8d, 0xe9, 0x32, 0x96, 0x72, 0xb3,
                    0x0d, 0x08, 0xa9,
                ],
            ),
        ];

        let mut data = [0u8; 4096];
        let mut digest = [0u8; 16];
        for (len, expected) in cases {
            rand_bytes_seeded_from_len(&mut data[..len]);
            ghash(&key, &data[..len], &mut digest);
            assert_eq!(digest, expected);
        }

        let allones = [0xffu8; 4096];
        let mut ones_key = GhashKey::default();
        let ones_raw = [0xffu8; 16];
        ghash_preparekey(&mut ones_key, &ones_raw);
        let mut hashofhashes = ghash_init(&ones_key);
        let mut hash = [0u8; 16];
        let mut len = 0;
        while len <= 4096 {
            ghash(&ones_key, &allones[..len], &mut hash);
            ghash_update(&mut hashofhashes, &hash);
            len += 16;
        }
        ghash_final(&mut hashofhashes, &mut hash);
        assert_eq!(
            hash,
            [
                0xef, 0x85, 0x58, 0xf8, 0x54, 0x9c, 0x5e, 0x54, 0xd9, 0xbe, 0x04, 0x1f, 0xff, 0xff,
                0xff, 0xff,
            ]
        );
    }

    #[test]
    fn polyval_matches_rfc8452() {
        let raw_key = [
            0x31, 0x07, 0x28, 0xd9, 0x91, 0x1f, 0x1f, 0x38, 0x37, 0xb2, 0x43, 0x16, 0xc3, 0xfa,
            0xb9, 0xa0,
        ];
        let data = [
            0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x77, 0x6f, 0x72, 0x6c, 0x64, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x58, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut key = PolyvalKey::default();
        polyval_preparekey(&mut key, &raw_key);
        let mut hash = [0u8; 16];
        polyval(&key, &data, &mut hash);
        assert_eq!(
            hash,
            [
                0xad, 0x7f, 0xcf, 0x0b, 0x51, 0x69, 0x85, 0x16, 0x62, 0x67, 0x2f, 0x3c, 0x5f, 0x95,
                0x13, 0x8f,
            ]
        );

        let allones = [0xffu8; 4096];
        let ones_raw = [0xffu8; 16];
        polyval_preparekey(&mut key, &ones_raw);
        let mut hashofhashes = polyval_init(&key);
        let mut len = 0;
        while len <= 4096 {
            polyval(&key, &allones[..len], &mut hash);
            polyval_update(&mut hashofhashes, &hash);
            len += 16;
        }
        polyval_final(&mut hashofhashes, &mut hash);
        assert_eq!(
            hash,
            [
                0xd5, 0xf7, 0xfd, 0xb2, 0xa6, 0xef, 0x0b, 0x85, 0x0d, 0x0a, 0x06, 0x10, 0xbc, 0x64,
                0x94, 0x73,
            ]
        );
    }

    #[test]
    fn ghash_incremental_matches_oneshot() {
        let mut raw_key = [0u8; 16];
        rand_bytes_seeded_from_len(&mut raw_key);
        let mut key = GhashKey::default();
        ghash_preparekey(&mut key, &raw_key);
        let mut data = [0u8; 65];
        rand_bytes_seeded_from_len(&mut data);
        let mut oneshot = [0u8; 16];
        ghash(&key, &data, &mut oneshot);
        let mut ctx = ghash_init(&key);
        ghash_update(&mut ctx, &data[..7]);
        ghash_update(&mut ctx, &data[7..40]);
        ghash_update(&mut ctx, &data[40..]);
        let mut streamed = [0u8; 16];
        ghash_final(&mut ctx, &mut streamed);
        assert_eq!(streamed, oneshot);
    }
}
