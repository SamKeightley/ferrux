// SPDX-License-Identifier: GPL-2.0
//! AES-CMAC, AES-XCBC-MAC, and AES-CBC-MAC matching Linux `lib/crypto/aes.c`.
//!
//! CMAC and XCBC-MAC share the update and final path. CBC-MAC is the internal
//! chaining used by AES-CCM and is not a secure MAC for variable-length
//! messages. Digests are 16 bytes.

use core::fmt;

use crate::aes::{AES_BLOCK_SIZE, AesEnckey, aes_encrypt, aes_prepareenckey};
use crate::errno::Errno;
use crate::memneq::memzero_explicit;

/// Linux `aes_cmac_key`.
#[derive(Clone)]
pub struct AesCmacKey {
    aes: AesEnckey,
    k_final: [[u8; AES_BLOCK_SIZE]; 2],
}

/// Linux `aes_cmac_ctx`.
#[derive(Clone)]
pub struct AesCmacCtx {
    key: AesCmacKey,
    partial_len: usize,
    h: [u8; AES_BLOCK_SIZE],
}

/// Linux `aes_cbcmac_ctx`.
#[derive(Clone)]
pub struct AesCbcmacCtx {
    key: AesEnckey,
    partial_len: usize,
    h: [u8; AES_BLOCK_SIZE],
}

impl fmt::Debug for AesCmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesCmacKey")
            .field("aes", &"[REDACTED]")
            .field("k_final", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for AesCmacCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesCmacCtx")
            .field("key", &"[REDACTED]")
            .field("partial_len", &self.partial_len)
            .field("h", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for AesCbcmacCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesCbcmacCtx")
            .field("key", &"[REDACTED]")
            .field("partial_len", &self.partial_len)
            .field("h", &"[REDACTED]")
            .finish()
    }
}

impl Drop for AesCmacKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for AesCmacCtx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for AesCbcmacCtx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl AesCmacKey {
    /// An all-zero CMAC key, ready for `aes_cmac_preparekey`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            aes: AesEnckey::new(),
            k_final: [[0; AES_BLOCK_SIZE]; 2],
        }
    }

    /// Linux `aes_cmac_zeroize_key`.
    pub fn zeroize(&mut self) {
        self.aes.zeroize();
        memzero_explicit(&mut self.k_final[0]);
        memzero_explicit(&mut self.k_final[1]);
    }
}

impl AesCmacCtx {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.partial_len = 0;
        memzero_explicit(&mut self.h);
    }
}

impl AesCbcmacCtx {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.partial_len = 0;
        memzero_explicit(&mut self.h);
    }
}

impl Default for AesCmacKey {
    fn default() -> Self {
        Self::new()
    }
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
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

fn aes_cbcmac_blocks(
    h: &mut [u8; AES_BLOCK_SIZE],
    key: &AesEnckey,
    data: &[u8],
    nblocks: usize,
    enc_before: bool,
    enc_after: bool,
) {
    if enc_before {
        let input = *h;
        aes_encrypt(key, h, &input);
    }
    let mut offset = 0;
    let mut remaining = nblocks;
    while remaining > 1 {
        xor_into(h, &data[offset..offset + AES_BLOCK_SIZE]);
        offset += AES_BLOCK_SIZE;
        let input = *h;
        aes_encrypt(key, h, &input);
        remaining -= 1;
    }
    xor_into(h, &data[offset..offset + AES_BLOCK_SIZE]);
    if enc_after {
        let input = *h;
        aes_encrypt(key, h, &input);
    }
}

/// Linux `aes_cmac_preparekey`.
pub fn aes_cmac_preparekey(key: &mut AesCmacKey, in_key: &[u8]) -> Result<(), Errno> {
    aes_prepareenckey(&mut key.aes, in_key)?;
    key.k_final[0] = [0; AES_BLOCK_SIZE];
    let zeroes = [0u8; AES_BLOCK_SIZE];
    aes_encrypt(&key.aes, &mut key.k_final[0], &zeroes);
    let mut hi = be64_at(&key.k_final[0], 0);
    let mut lo = be64_at(&key.k_final[0], 8);
    for slot in &mut key.k_final {
        let mask = (((hi as i64) >> 63) as u64) & 0x87;
        hi = (hi << 1) ^ (lo >> 63);
        lo = (lo << 1) ^ mask;
        slot[..8].copy_from_slice(&hi.to_be_bytes());
        slot[8..].copy_from_slice(&lo.to_be_bytes());
    }
    Ok(())
}

/// Linux `aes_xcbcmac_preparekey`.
pub fn aes_xcbcmac_preparekey(key: &mut AesCmacKey, in_key: &[u8; AES_BLOCK_SIZE]) {
    let constants = [
        [0x01u8; AES_BLOCK_SIZE],
        [0x02; AES_BLOCK_SIZE],
        [0x03; AES_BLOCK_SIZE],
    ];
    let mut new_aes_key = [0u8; AES_BLOCK_SIZE];
    let _ = aes_prepareenckey(&mut key.aes, in_key);
    aes_encrypt(&key.aes, &mut new_aes_key, &constants[0]);
    aes_encrypt(&key.aes, &mut key.k_final[0], &constants[1]);
    aes_encrypt(&key.aes, &mut key.k_final[1], &constants[2]);
    let _ = aes_prepareenckey(&mut key.aes, &new_aes_key);
    memzero_explicit(&mut new_aes_key);
}

/// Linux `aes_cmac_init`.
#[must_use]
pub fn aes_cmac_init(key: &AesCmacKey) -> AesCmacCtx {
    AesCmacCtx {
        key: key.clone(),
        partial_len: 0,
        h: [0; AES_BLOCK_SIZE],
    }
}

/// Linux `aes_cmac_update`.
pub fn aes_cmac_update(ctx: &mut AesCmacCtx, data: &[u8]) {
    let mut data = data;
    let mut enc_before = false;

    if ctx.partial_len != 0 {
        let n = data.len().min(AES_BLOCK_SIZE - ctx.partial_len);
        xor_into(&mut ctx.h[ctx.partial_len..], &data[..n]);
        data = &data[n..];
        ctx.partial_len += n;
        if data.is_empty() {
            return;
        }
        enc_before = true;
    }

    let nblocks = data.len() / AES_BLOCK_SIZE;
    let rem = data.len() % AES_BLOCK_SIZE;
    if nblocks == 0 {
        if enc_before {
            let input = ctx.h;
            aes_encrypt(&ctx.key.aes, &mut ctx.h, &input);
        }
        xor_into(&mut ctx.h, &data[..rem]);
        ctx.partial_len = rem;
    } else if rem != 0 {
        aes_cbcmac_blocks(&mut ctx.h, &ctx.key.aes, data, nblocks, enc_before, true);
        xor_into(&mut ctx.h, &data[nblocks * AES_BLOCK_SIZE..]);
        ctx.partial_len = rem;
    } else {
        aes_cbcmac_blocks(&mut ctx.h, &ctx.key.aes, data, nblocks, enc_before, false);
        ctx.partial_len = AES_BLOCK_SIZE;
    }
}

/// Linux `aes_cmac_final`. Zeroizes `ctx`.
pub fn aes_cmac_final(ctx: &mut AesCmacCtx, out: &mut [u8; AES_BLOCK_SIZE]) {
    if ctx.partial_len == AES_BLOCK_SIZE {
        xor_into(&mut ctx.h, &ctx.key.k_final[0]);
    } else {
        ctx.h[ctx.partial_len] ^= 0x80;
        xor_into(&mut ctx.h, &ctx.key.k_final[1]);
    }
    aes_encrypt(&ctx.key.aes, out, &ctx.h);
    ctx.zeroize();
}

/// Linux `aes_cmac`.
pub fn aes_cmac(key: &AesCmacKey, data: &[u8], out: &mut [u8; AES_BLOCK_SIZE]) {
    let mut ctx = aes_cmac_init(key);
    aes_cmac_update(&mut ctx, data);
    aes_cmac_final(&mut ctx, out);
}

/// Linux `aes_cbcmac_init`.
#[must_use]
pub fn aes_cbcmac_init(key: &AesEnckey) -> AesCbcmacCtx {
    AesCbcmacCtx {
        key: key.clone(),
        partial_len: 0,
        h: [0; AES_BLOCK_SIZE],
    }
}

/// Linux `aes_cbcmac_update`.
pub fn aes_cbcmac_update(ctx: &mut AesCbcmacCtx, data: &[u8]) {
    let mut data = data;
    let mut enc_before = false;

    if ctx.partial_len != 0 {
        let n = data.len().min(AES_BLOCK_SIZE - ctx.partial_len);
        xor_into(&mut ctx.h[ctx.partial_len..], &data[..n]);
        data = &data[n..];
        ctx.partial_len += n;
        if ctx.partial_len < AES_BLOCK_SIZE {
            return;
        }
        enc_before = true;
    }

    let nblocks = data.len() / AES_BLOCK_SIZE;
    let rem = data.len() % AES_BLOCK_SIZE;
    if nblocks == 0 {
        if enc_before {
            let input = ctx.h;
            aes_encrypt(&ctx.key, &mut ctx.h, &input);
        }
    } else {
        aes_cbcmac_blocks(&mut ctx.h, &ctx.key, data, nblocks, enc_before, true);
        data = &data[nblocks * AES_BLOCK_SIZE..];
    }
    xor_into(&mut ctx.h, &data[..rem]);
    ctx.partial_len = rem;
}

/// Linux `aes_cbcmac_final`. Zeroizes `ctx`.
pub fn aes_cbcmac_final(ctx: &mut AesCbcmacCtx, out: &mut [u8; AES_BLOCK_SIZE]) {
    if ctx.partial_len != 0 {
        aes_encrypt(&ctx.key, out, &ctx.h);
    } else {
        out.copy_from_slice(&ctx.h);
    }
    ctx.zeroize();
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
    fn aes_cmac_matches_rfc4493_and_linux_kunit() {
        let raw_key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let mut key = AesCmacKey::new();
        aes_cmac_preparekey(&mut key, &raw_key).unwrap();
        let mut mac = [0u8; 16];
        aes_cmac(&key, &[], &mut mac);
        assert_eq!(
            mac,
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
                0x67, 0x46,
            ]
        );
        let block = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        aes_cmac(&key, &block, &mut mac);
        assert_eq!(
            mac,
            [
                0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
                0x28, 0x7c,
            ]
        );
        let forty = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
        ];
        aes_cmac(&key, &forty, &mut mac);
        assert_eq!(
            mac,
            [
                0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61, 0x14, 0x97,
                0xc8, 0x27,
            ]
        );

        let mut ctx = aes_cmac_init(&key);
        aes_cmac_update(&mut ctx, &forty[..7]);
        aes_cmac_update(&mut ctx, &forty[7..16]);
        aes_cmac_update(&mut ctx, &forty[16..]);
        let mut streamed = [0u8; 16];
        aes_cmac_final(&mut ctx, &mut streamed);
        assert_eq!(streamed, mac);

        let mut generated_key = [0u8; 32];
        rand_bytes_seeded_from_len(&mut generated_key);
        aes_cmac_preparekey(&mut key, &generated_key).unwrap();
        let cases: [(usize, [u8; 16]); 6] = [
            (
                0,
                [
                    0x9a, 0xeb, 0x94, 0xc1, 0xe9, 0xc1, 0x57, 0x49, 0x7e, 0xba, 0x66, 0x47, 0x9f,
                    0x03, 0x2c, 0x5b,
                ],
            ),
            (
                1,
                [
                    0x52, 0xef, 0x65, 0xda, 0x7b, 0x92, 0x0c, 0x0f, 0xdd, 0xd6, 0xb9, 0x68, 0x3f,
                    0xcc, 0x5f, 0xea,
                ],
            ),
            (
                16,
                [
                    0x94, 0x09, 0x80, 0x07, 0xba, 0x7c, 0xed, 0xd2, 0x74, 0x72, 0x30, 0x26, 0xb5,
                    0x11, 0x64, 0xc1,
                ],
            ),
            (
                64,
                [
                    0xf7, 0x49, 0xb9, 0xa7, 0xf9, 0x3e, 0xa0, 0xca, 0xb2, 0x6c, 0xd7, 0x87, 0x7d,
                    0x1e, 0xd2, 0xcb,
                ],
            ),
            (
                65,
                [
                    0x27, 0x2c, 0xb7, 0xc8, 0xdd, 0x26, 0xa9, 0xfe, 0x37, 0x64, 0x84, 0x38, 0xa5,
                    0x7e, 0xbc, 0x04,
                ],
            ),
            (
                4096,
                [
                    0x41, 0x7c, 0xbc, 0x2e, 0x2f, 0xff, 0xdf, 0x09, 0x31, 0xc5, 0x79, 0x0a, 0x1d,
                    0x6e, 0x46, 0xec,
                ],
            ),
        ];
        let mut data = [0u8; 4096];
        for (len, expected) in cases {
            rand_bytes_seeded_from_len(&mut data[..len]);
            aes_cmac(&key, &data[..len], &mut mac);
            assert_eq!(mac, expected);
        }

        let fips_key = *b"fips test key\0\0\0";
        let fips_data = *b"fips test data\0\0";
        aes_cmac_preparekey(&mut key, &fips_key).unwrap();
        aes_cmac(&key, &fips_data, &mut mac);
        assert_eq!(
            mac,
            [
                0xc5, 0x88, 0x28, 0x55, 0xd7, 0x2c, 0x00, 0xb6, 0x6a, 0xa7, 0xfc, 0x82, 0x90, 0x81,
                0xcf, 0x18,
            ]
        );
        assert_eq!(aes_cmac_preparekey(&mut key, &[0; 15]), Err(Errno::Inval));
    }

    #[test]
    fn aes_xcbcmac_and_cbcmac_match_linux_kunit() {
        let raw_key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let message = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
        ];
        let mut key = AesCmacKey::new();
        aes_xcbcmac_preparekey(&mut key, &raw_key);
        let mut mac = [0u8; 16];
        aes_cmac(&key, &message, &mut mac);
        assert_eq!(
            mac,
            [
                0x47, 0xf5, 0x1b, 0x45, 0x64, 0x96, 0x62, 0x15, 0xb8, 0x98, 0x5c, 0x63, 0x05, 0x5e,
                0xd3, 0x08,
            ]
        );

        let ccm_key = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf,
        ];
        let data = [
            0x61, 0x00, 0x00, 0x00, 0x0d, 0x0c, 0x0b, 0x0a, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
            0x00, 0x14, 0x00, 0x0c, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
            0x0a, 0x0b, 0x00, 0x00, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
            0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let expected = [
            0x6b, 0x5e, 0x24, 0x34, 0x12, 0xcc, 0xc2, 0xad, 0x6f, 0x1b, 0x11, 0xc3, 0xa1, 0xa9,
            0xd8, 0xbc,
        ];
        let mut enc = AesEnckey::new();
        aes_prepareenckey(&mut enc, &ccm_key).unwrap();
        for data_len in 52..=64 {
            let mut ctx = aes_cbcmac_init(&enc);
            aes_cbcmac_update(&mut ctx, &data[..data_len]);
            aes_cbcmac_final(&mut ctx, &mut mac);
            assert_eq!(mac, expected);
            for part1 in 0..=data_len {
                let mut ctx = aes_cbcmac_init(&enc);
                aes_cbcmac_update(&mut ctx, &data[..part1]);
                aes_cbcmac_update(&mut ctx, &data[part1..data_len]);
                aes_cbcmac_final(&mut ctx, &mut mac);
                assert_eq!(mac, expected);
            }
        }
    }
}
