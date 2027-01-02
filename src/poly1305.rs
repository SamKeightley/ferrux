// SPDX-License-Identifier: GPL-2.0-or-later
//! Poly1305 matching Linux `lib/crypto/poly1305.c` and the 64-bit donna core.
//!
//! Keys are 32 bytes. Tags are 16 bytes. `poly1305_final` zeroizes the context.

use core::fmt;

use crate::memneq::{memzero_explicit, memzero_explicit_u32, memzero_explicit_u64};

/// Linux `POLY1305_BLOCK_SIZE`.
pub const POLY1305_BLOCK_SIZE: usize = 16;
/// Linux `POLY1305_KEY_SIZE`.
pub const POLY1305_KEY_SIZE: usize = 32;
/// Linux `POLY1305_DIGEST_SIZE`.
pub const POLY1305_DIGEST_SIZE: usize = 16;

const MASK44: u64 = 0xfff_ffff_ffff;
const MASK42: u64 = 0x3ff_ffff_ffff;

/// Linux `poly1305_core_key` in the 64-bit limb layout.
#[derive(Clone)]
pub struct Poly1305CoreKey {
    r: [u64; 3],
    s: [u64; 2],
}

/// Linux `poly1305_state` in the 64-bit limb layout.
#[derive(Clone)]
pub struct Poly1305State {
    h: [u64; 3],
}

/// Linux `poly1305_desc_ctx`.
#[derive(Clone)]
pub struct Poly1305DescCtx {
    buf: [u8; POLY1305_BLOCK_SIZE],
    buflen: usize,
    s: [u32; 4],
    h: Poly1305State,
    key: Poly1305CoreKey,
}

impl fmt::Debug for Poly1305CoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Poly1305CoreKey")
            .field("r", &"[REDACTED]")
            .field("s", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for Poly1305State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Poly1305State")
            .field("h", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for Poly1305DescCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Poly1305DescCtx")
            .field("buf", &"[REDACTED]")
            .field("buflen", &self.buflen)
            .field("s", &"[REDACTED]")
            .field("h", &"[REDACTED]")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Poly1305CoreKey {
    /// Explicitly zeroize the Poly1305 core key.
    pub fn zeroize(&mut self) {
        memzero_explicit_u64(&mut self.r);
        memzero_explicit_u64(&mut self.s);
    }
}

impl Poly1305State {
    /// Explicitly zeroize the Poly1305 state.
    pub fn zeroize(&mut self) {
        memzero_explicit_u64(&mut self.h);
    }
}

impl Drop for Poly1305CoreKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for Poly1305State {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for Poly1305DescCtx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Poly1305DescCtx {
    fn zeroize(&mut self) {
        memzero_explicit(&mut self.buf);
        self.buflen = 0;
        memzero_explicit_u32(&mut self.s);
        self.h.zeroize();
        self.key.zeroize();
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

/// Linux `poly1305_core_setkey`.
pub fn poly1305_core_setkey(raw_key: &[u8; POLY1305_BLOCK_SIZE]) -> Poly1305CoreKey {
    let t0 = le64_at(raw_key, 0);
    let t1 = le64_at(raw_key, 8);
    let r0 = t0 & 0xffc_0fff_ffff;
    let r1 = ((t0 >> 44) | (t1 << 20)) & 0x0fff_ffc0_ffff;
    let r2 = (t1 >> 24) & 0x000f_ffff_fc0f;
    Poly1305CoreKey {
        r: [r0, r1, r2],
        s: [r1.wrapping_mul(20), r2.wrapping_mul(20)],
    }
}

/// Linux `poly1305_core_init`.
#[must_use]
pub fn poly1305_core_init() -> Poly1305State {
    Poly1305State { h: [0; 3] }
}

/// Linux `poly1305_core_blocks`.
pub fn poly1305_core_blocks(
    state: &mut Poly1305State,
    key: &Poly1305CoreKey,
    input: &[u8],
    hibit: u32,
) {
    let nblocks = input.len() / POLY1305_BLOCK_SIZE;
    if nblocks == 0 {
        return;
    }
    let hibit64 = u64::from(hibit) << 40;
    let r0 = key.r[0];
    let r1 = key.r[1];
    let r2 = key.r[2];
    let mut h0 = state.h[0];
    let mut h1 = state.h[1];
    let mut h2 = state.h[2];
    let s1 = key.s[0];
    let s2 = key.s[1];

    for block in 0..nblocks {
        let offset = block * POLY1305_BLOCK_SIZE;
        let t0 = le64_at(input, offset);
        let t1 = le64_at(input, offset + 8);

        h0 = h0.wrapping_add(t0 & MASK44);
        h1 = h1.wrapping_add(((t0 >> 44) | (t1 << 20)) & MASK44);
        h2 = h2.wrapping_add(((t1 >> 24) & MASK42) | hibit64);

        let mut d0 = u128::from(h0) * u128::from(r0);
        d0 += u128::from(h1) * u128::from(s2);
        d0 += u128::from(h2) * u128::from(s1);
        let mut d1 = u128::from(h0) * u128::from(r1);
        d1 += u128::from(h1) * u128::from(r0);
        d1 += u128::from(h2) * u128::from(s2);
        let mut d2 = u128::from(h0) * u128::from(r2);
        d2 += u128::from(h1) * u128::from(r1);
        d2 += u128::from(h2) * u128::from(r0);

        let mut c = (d0 >> 44) as u64;
        h0 = (d0 as u64) & MASK44;
        d1 += u128::from(c);
        c = (d1 >> 44) as u64;
        h1 = (d1 as u64) & MASK44;
        d2 += u128::from(c);
        c = (d2 >> 42) as u64;
        h2 = (d2 as u64) & MASK42;
        h0 = h0.wrapping_add(c.wrapping_mul(5));
        c = h0 >> 44;
        h0 &= MASK44;
        h1 = h1.wrapping_add(c);
    }

    state.h[0] = h0;
    state.h[1] = h1;
    state.h[2] = h2;
}

/// Linux `poly1305_core_emit`.
pub fn poly1305_core_emit(
    state: &Poly1305State,
    nonce: &[u32; 4],
    dst: &mut [u8; POLY1305_DIGEST_SIZE],
) {
    let mut h0 = state.h[0];
    let mut h1 = state.h[1];
    let mut h2 = state.h[2];

    let mut c = h1 >> 44;
    h1 &= MASK44;
    h2 = h2.wrapping_add(c);
    c = h2 >> 42;
    h2 &= MASK42;
    h0 = h0.wrapping_add(c.wrapping_mul(5));
    c = h0 >> 44;
    h0 &= MASK44;
    h1 = h1.wrapping_add(c);
    c = h1 >> 44;
    h1 &= MASK44;
    h2 = h2.wrapping_add(c);
    c = h2 >> 42;
    h2 &= MASK42;
    h0 = h0.wrapping_add(c.wrapping_mul(5));
    c = h0 >> 44;
    h0 &= MASK44;
    h1 = h1.wrapping_add(c);

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 44;
    g0 &= MASK44;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 44;
    g1 &= MASK44;
    let g2 = h2.wrapping_add(c).wrapping_sub(1u64 << 42);

    c = (g2 >> 63).wrapping_sub(1);
    g0 &= c;
    g1 &= c;
    let g2 = g2 & c;
    c = !c;
    h0 = (h0 & c) | g0;
    h1 = (h1 & c) | g1;
    h2 = (h2 & c) | g2;

    let t0 = (u64::from(nonce[1]) << 32) | u64::from(nonce[0]);
    let t1 = (u64::from(nonce[3]) << 32) | u64::from(nonce[2]);
    h0 = h0.wrapping_add(t0 & MASK44);
    c = h0 >> 44;
    h0 &= MASK44;
    h1 = h1.wrapping_add((((t0 >> 44) | (t1 << 20)) & MASK44).wrapping_add(c));
    c = h1 >> 44;
    h1 &= MASK44;
    h2 = h2.wrapping_add(((t1 >> 24) & MASK42).wrapping_add(c));
    h2 &= MASK42;

    let out0 = h0 | (h1 << 44);
    let out1 = (h1 >> 20) | (h2 << 24);
    dst[..8].copy_from_slice(&out0.to_le_bytes());
    dst[8..].copy_from_slice(&out1.to_le_bytes());
}

/// Linux `poly1305_init`.
#[must_use]
pub fn poly1305_init(key: &[u8; POLY1305_KEY_SIZE]) -> Poly1305DescCtx {
    let mut r = [0u8; POLY1305_BLOCK_SIZE];
    r.copy_from_slice(&key[..POLY1305_BLOCK_SIZE]);
    let core_key = poly1305_core_setkey(&r);
    memzero_explicit(&mut r);
    Poly1305DescCtx {
        buf: [0; POLY1305_BLOCK_SIZE],
        buflen: 0,
        s: [
            le32_at(key, 16),
            le32_at(key, 20),
            le32_at(key, 24),
            le32_at(key, 28),
        ],
        h: poly1305_core_init(),
        key: core_key,
    }
}

/// Linux `poly1305_update`.
pub fn poly1305_update(desc: &mut Poly1305DescCtx, mut src: &[u8]) {
    if src.len() >= POLY1305_BLOCK_SIZE - desc.buflen {
        if desc.buflen != 0 {
            let take = POLY1305_BLOCK_SIZE - desc.buflen;
            desc.buf[desc.buflen..].copy_from_slice(&src[..take]);
            src = &src[take..];
            poly1305_core_blocks(&mut desc.h, &desc.key, &desc.buf, 1);
            desc.buflen = 0;
        }
        let bulk_len = src.len() - (src.len() % POLY1305_BLOCK_SIZE);
        if bulk_len != 0 {
            poly1305_core_blocks(&mut desc.h, &desc.key, &src[..bulk_len], 1);
            src = &src[bulk_len..];
        }
    }
    if !src.is_empty() {
        desc.buf[desc.buflen..desc.buflen + src.len()].copy_from_slice(src);
        desc.buflen += src.len();
    }
}

/// Linux `poly1305_final`. Zeroizes `desc`.
pub fn poly1305_final(desc: &mut Poly1305DescCtx, dst: &mut [u8; POLY1305_DIGEST_SIZE]) {
    if desc.buflen != 0 {
        desc.buf[desc.buflen] = 1;
        desc.buflen += 1;
        desc.buf[desc.buflen..].fill(0);
        poly1305_core_blocks(&mut desc.h, &desc.key, &desc.buf, 0);
    }
    poly1305_core_emit(&desc.h, &desc.s, dst);
    desc.zeroize();
}

/// One-shot Poly1305 MAC.
pub fn poly1305(key: &[u8; POLY1305_KEY_SIZE], data: &[u8], out: &mut [u8; POLY1305_DIGEST_SIZE]) {
    let mut ctx = poly1305_init(key);
    poly1305_update(&mut ctx, data);
    poly1305_final(&mut ctx, out);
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

    const KUNIT_DIGESTS: [[u8; POLY1305_DIGEST_SIZE]; 24] = [
        [
            0xe8, 0x2d, 0x67, 0x2c, 0x01, 0x48, 0xf9, 0xb7, 0x87, 0x85, 0x3f, 0xcf, 0x18, 0x66,
            0x8c, 0xd3,
        ],
        [
            0xb8, 0xad, 0xca, 0x6b, 0x32, 0xba, 0x34, 0x42, 0x54, 0x10, 0x28, 0xf5, 0x0f, 0x7e,
            0x8e, 0xe3,
        ],
        [
            0xb8, 0xf7, 0xf4, 0xc2, 0x85, 0x33, 0x80, 0x63, 0xd1, 0x45, 0xda, 0xf8, 0x7c, 0x79,
            0x42, 0xd1,
        ],
        [
            0xf3, 0x73, 0x7b, 0x60, 0x24, 0xcc, 0x5d, 0x3e, 0xd1, 0x95, 0x86, 0xce, 0x89, 0x0a,
            0x33, 0xba,
        ],
        [
            0x0a, 0x1a, 0x2d, 0x39, 0xea, 0x49, 0x8f, 0xb7, 0x90, 0xb6, 0x74, 0x3b, 0x41, 0x3b,
            0x96, 0x11,
        ],
        [
            0x99, 0x05, 0xe3, 0xa7, 0x9e, 0x2a, 0xd2, 0x42, 0xb9, 0x45, 0x0c, 0x08, 0xe7, 0x10,
            0xe4, 0xe1,
        ],
        [
            0xe1, 0xb2, 0x15, 0xee, 0xa2, 0xf3, 0x04, 0xac, 0xdd, 0x27, 0x57, 0x95, 0x2f, 0x45,
            0xa8, 0xd3,
        ],
        [
            0x1c, 0xf3, 0xab, 0x39, 0xc0, 0x69, 0x49, 0x69, 0x89, 0x6f, 0x1f, 0x03, 0x16, 0xe7,
            0xc0, 0xf0,
        ],
        [
            0x30, 0xb0, 0x32, 0x87, 0x51, 0x55, 0x9c, 0x39, 0x38, 0x42, 0x06, 0xe9, 0x2a, 0x3e,
            0x2c, 0x92,
        ],
        [
            0x2c, 0x04, 0x16, 0x36, 0x55, 0x25, 0x2d, 0xc6, 0x3d, 0x70, 0x5b, 0x88, 0x46, 0xb6,
            0x71, 0x77,
        ],
        [
            0x03, 0x87, 0xdd, 0xbe, 0xe8, 0x30, 0xf2, 0x15, 0x40, 0x44, 0x29, 0x7b, 0xb1, 0xe9,
            0x9d, 0xe7,
        ],
        [
            0x29, 0x83, 0x4f, 0xcb, 0x5a, 0x93, 0x25, 0xad, 0x05, 0xa4, 0xb3, 0x24, 0x77, 0x62,
            0x2d, 0x3d,
        ],
        [
            0x20, 0x0e, 0x2c, 0x05, 0xe2, 0x0b, 0x85, 0xa0, 0x24, 0x73, 0x7f, 0x65, 0x70, 0x6c,
            0x3e, 0xb0,
        ],
        [
            0xef, 0x2f, 0x98, 0x42, 0xc2, 0x90, 0x55, 0xea, 0xba, 0x28, 0x76, 0xfd, 0x9e, 0x3e,
            0x4d, 0x53,
        ],
        [
            0x9e, 0x75, 0x4b, 0xc7, 0x69, 0x68, 0x51, 0x90, 0xdc, 0x29, 0xc8, 0xfa, 0x86, 0xf1,
            0xc9, 0xb3,
        ],
        [
            0x9d, 0x13, 0xf5, 0x54, 0xe6, 0xe3, 0x45, 0x38, 0x8b, 0x6d, 0x5c, 0xc4, 0x50, 0xeb,
            0x90, 0xcb,
        ],
        [
            0xaa, 0xb2, 0x3e, 0x3c, 0x2a, 0xfc, 0x62, 0x0e, 0xd4, 0xe6, 0xe5, 0x5c, 0x6b, 0x9f,
            0x3d, 0xc7,
        ],
        [
            0xd6, 0x8c, 0xea, 0x8a, 0x0f, 0x68, 0xa9, 0xa8, 0x67, 0x86, 0xf9, 0xc1, 0x4c, 0x26,
            0x10, 0x6d,
        ],
        [
            0xdc, 0xc1, 0x54, 0xe7, 0x38, 0xc6, 0xdb, 0x24, 0xa7, 0x0b, 0xff, 0xd3, 0x1b, 0x93,
            0x01, 0xa6,
        ],
        [
            0x8f, 0x88, 0x3e, 0x9c, 0x7b, 0x2e, 0x82, 0x5a, 0x1d, 0x31, 0x82, 0xcc, 0x69, 0xb4,
            0x16, 0x26,
        ],
        [
            0x23, 0x45, 0x94, 0xa8, 0x11, 0x54, 0x9d, 0xf2, 0xa1, 0x9a, 0xca, 0xf9, 0x3e, 0x65,
            0x52, 0xfd,
        ],
        [
            0x7b, 0xfc, 0xa9, 0x1e, 0x03, 0xad, 0xef, 0x03, 0xe2, 0x20, 0x92, 0xc7, 0x54, 0x83,
            0xfa, 0x37,
        ],
        [
            0x46, 0xab, 0x8c, 0x75, 0xb3, 0x10, 0xa6, 0x3f, 0x74, 0x55, 0x42, 0x6d, 0x69, 0x35,
            0xd2, 0xf5,
        ],
        [
            0xd0, 0xfe, 0x26, 0xc2, 0xca, 0x94, 0x2d, 0x52, 0x2d, 0xe1, 0x11, 0xdd, 0x42, 0x28,
            0x83, 0xa6,
        ],
    ];

    #[test]
    fn poly1305_matches_linux_kunit_vectors() {
        let mut key = [0u8; POLY1305_KEY_SIZE];
        rand_bytes_seeded_from_len(&mut key);
        let mut data = [0u8; 16384];
        let mut digest = [0u8; POLY1305_DIGEST_SIZE];
        for (i, &len) in KUNIT_LENS.iter().enumerate() {
            rand_bytes_seeded_from_len(&mut data[..len]);
            poly1305(&key, &data[..len], &mut digest);
            assert_eq!(digest, KUNIT_DIGESTS[i]);
        }
    }

    #[test]
    fn poly1305_matches_rfc7539() {
        let key = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let mut tag = [0u8; POLY1305_DIGEST_SIZE];
        poly1305(&key, b"Cryptographic Forum Research Group", &mut tag);
        assert_eq!(
            tag,
            [
                0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
                0x27, 0xa9,
            ]
        );
    }

    #[test]
    fn poly1305_reduction_edge_cases() {
        let mut key = [0u8; POLY1305_KEY_SIZE];
        key[0] = 1;
        let mut data = [0u8; 3 * POLY1305_BLOCK_SIZE];
        for i in 1u8..=10 {
            data[0] = i.wrapping_neg();
            data[1..POLY1305_BLOCK_SIZE].fill(0xff);
            let mut expected = [0u8; POLY1305_DIGEST_SIZE];
            if i <= 5 {
                expected[0] = 5 - i;
            } else {
                expected[0] = i.wrapping_neg();
                expected[1..].fill(0xff);
            }
            let mut actual = [0u8; POLY1305_DIGEST_SIZE];
            poly1305(&key, &data, &mut actual);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn poly1305_allones_macofmacs_matches_linux_kunit() {
        let data = [0xffu8; 4096];
        let mut allones_key = [0u8; POLY1305_KEY_SIZE];
        allones_key.copy_from_slice(&data[..POLY1305_KEY_SIZE]);
        let mut mac_ctx = poly1305_init(&allones_key);
        let mut macofmacs_ctx = poly1305_init(&allones_key);
        for _ in 0..32 {
            let mut len = 0;
            while len <= 4096 {
                poly1305_update(&mut mac_ctx, &data[..len]);
                let mut tmp = mac_ctx.clone();
                let mut mac = [0u8; POLY1305_DIGEST_SIZE];
                poly1305_final(&mut tmp, &mut mac);
                poly1305_update(&mut macofmacs_ctx, &mac);
                len += 16;
            }
        }
        let mut mac = [0u8; POLY1305_DIGEST_SIZE];
        poly1305_final(&mut macofmacs_ctx, &mut mac);
        assert_eq!(
            mac,
            [
                0x0c, 0x26, 0x6b, 0x45, 0x87, 0x06, 0xcf, 0xc4, 0x3f, 0x70, 0x7d, 0xb3, 0x50, 0xdd,
                0x81, 0x25,
            ]
        );
    }

    #[test]
    fn poly1305_incremental_matches_oneshot() {
        let mut key = [0u8; POLY1305_KEY_SIZE];
        rand_bytes_seeded_from_len(&mut key);
        let mut data = [0u8; 129];
        rand_bytes_seeded_from_len(&mut data);
        let mut oneshot = [0u8; POLY1305_DIGEST_SIZE];
        poly1305(&key, &data, &mut oneshot);
        let mut ctx = poly1305_init(&key);
        poly1305_update(&mut ctx, &data[..17]);
        poly1305_update(&mut ctx, &data[17..80]);
        poly1305_update(&mut ctx, &data[80..]);
        let mut streamed = [0u8; POLY1305_DIGEST_SIZE];
        poly1305_final(&mut ctx, &mut streamed);
        assert_eq!(streamed, oneshot);
    }
}
