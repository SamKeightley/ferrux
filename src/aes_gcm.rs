// SPDX-License-Identifier: GPL-2.0
//! AES-GCM matching Linux `lib/crypto/aes.c`.
//!
//! Nonces are 12 bytes. Tags are 4, 8, 12, 13, 14, 15, or 16 bytes.
//! Decrypt fails closed on a bad tag and clears the output.

use core::fmt;

use crate::aes::{AES_BLOCK_SIZE, AesEnckey, aes_encrypt, aes_prepareenckey};
use crate::aes_ctr::aes_ctr;
use crate::errno::Errno;
use crate::ghash::{
    GHASH_BLOCK_SIZE, GhashCtx, GhashKey, ghash_final, ghash_init, ghash_preparekey, ghash_update,
};
use crate::memneq::{crypto_memneq, memzero_explicit};

/// Linux `GCM_AES_IV_SIZE`.
pub const AES_GCM_NONCE_LEN: usize = 12;
/// Linux `AES_GCM_MAX_AD_LEN`.
pub const AES_GCM_MAX_AD_LEN: u64 = (1u64 << 61) - 1;
/// Linux `AES_GCM_MAX_DATA_LEN`.
pub const AES_GCM_MAX_DATA_LEN: u64 = (1u64 << 36) - 32;

/// Linux `aes_gcm_key`.
#[derive(Clone)]
pub struct AesGcmKey {
    aes: AesEnckey,
    ghash: GhashKey,
    authtag_len: usize,
}

/// Linux `aes_gcm_ctx`.
#[derive(Clone)]
pub struct AesGcmCtx {
    key: AesGcmKey,
    ghash: GhashCtx,
    ctr: [u8; AES_BLOCK_SIZE],
    keystream: [u8; AES_BLOCK_SIZE],
    j0_enc: [u8; AES_BLOCK_SIZE],
    ad_len: u64,
    data_len: u64,
}

impl fmt::Debug for AesGcmKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcmKey")
            .field("aes", &"[REDACTED]")
            .field("ghash", &"[REDACTED]")
            .field("authtag_len", &self.authtag_len)
            .finish()
    }
}

impl fmt::Debug for AesGcmCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcmCtx")
            .field("key", &"[REDACTED]")
            .field("ghash", &"[REDACTED]")
            .field("ctr", &"[REDACTED]")
            .field("keystream", &"[REDACTED]")
            .field("j0_enc", &"[REDACTED]")
            .field("ad_len", &self.ad_len)
            .field("data_len", &self.data_len)
            .finish()
    }
}

impl Drop for AesGcmKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for AesGcmCtx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl AesGcmKey {
    /// An all-zero GCM key, ready for `aes_gcm_preparekey`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            aes: AesEnckey::new(),
            ghash: GhashKey::default(),
            authtag_len: 0,
        }
    }

    /// Linux `aes_gcm_zeroize_key`.
    pub fn zeroize(&mut self) {
        self.aes.zeroize();
        self.ghash.zeroize();
        self.authtag_len = 0;
    }
}

impl AesGcmCtx {
    fn zeroize(&mut self) {
        self.key.zeroize();
        memzero_explicit(&mut self.ctr);
        memzero_explicit(&mut self.keystream);
        memzero_explicit(&mut self.j0_enc);
        self.ad_len = 0;
        self.data_len = 0;
    }
}

impl Default for AesGcmKey {
    fn default() -> Self {
        Self::new()
    }
}

fn gcm_check_authsize(authsize: usize) -> Result<(), Errno> {
    match authsize {
        4 | 8 | 12 | 13 | 14 | 15 | 16 => Ok(()),
        _ => Err(Errno::Inval),
    }
}

fn ghash_pad(ctx: &mut GhashCtx, len: u64) {
    let rem = (len as usize) % GHASH_BLOCK_SIZE;
    if rem != 0 {
        let zeroes = [0u8; GHASH_BLOCK_SIZE];
        ghash_update(ctx, &zeroes[..GHASH_BLOCK_SIZE - rem]);
    }
}

fn inc_gcm_ctr(ctr: &mut [u8; AES_BLOCK_SIZE]) {
    let mut n = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]);
    n = n.wrapping_add(1);
    ctr[12..].copy_from_slice(&n.to_be_bytes());
}

/// Linux `aes_gcm_preparekey`.
pub fn aes_gcm_preparekey(
    key: &mut AesGcmKey,
    in_key: &[u8],
    authtag_len: usize,
) -> Result<(), Errno> {
    gcm_check_authsize(authtag_len)?;
    aes_prepareenckey(&mut key.aes, in_key)?;
    let mut h = [0u8; AES_BLOCK_SIZE];
    aes_encrypt(&key.aes, &mut h, &[0u8; AES_BLOCK_SIZE]);
    ghash_preparekey(&mut key.ghash, &h);
    key.authtag_len = authtag_len;
    memzero_explicit(&mut h);
    Ok(())
}

/// Linux `aes_gcm_init`.
#[must_use]
pub fn aes_gcm_init(nonce: &[u8; AES_GCM_NONCE_LEN], key: &AesGcmKey) -> AesGcmCtx {
    let mut ctx = AesGcmCtx {
        key: key.clone(),
        ghash: ghash_init(&key.ghash),
        ctr: [0; AES_BLOCK_SIZE],
        keystream: [0; AES_BLOCK_SIZE],
        j0_enc: [0; AES_BLOCK_SIZE],
        ad_len: 0,
        data_len: 0,
    };
    ctx.ctr[..12].copy_from_slice(nonce);
    ctx.ctr[12..].copy_from_slice(&1u32.to_be_bytes());
    aes_encrypt(&key.aes, &mut ctx.j0_enc, &ctx.ctr);
    ctx.ctr[12..].copy_from_slice(&2u32.to_be_bytes());
    ctx
}

/// Linux `aes_gcm_auth_update`.
pub fn aes_gcm_auth_update(ctx: &mut AesGcmCtx, ad: &[u8]) {
    if !ad.is_empty() {
        ghash_update(&mut ctx.ghash, ad);
        ctx.ad_len += ad.len() as u64;
    }
}

fn crypt_update(ctx: &mut AesGcmCtx, dst: &mut [u8], src: &[u8], enc: bool) {
    let mut len = dst.len().min(src.len());
    if len == 0 {
        return;
    }
    let mut src_off = 0;
    let mut dst_off = 0;
    let partial_len = (ctx.data_len as usize) % AES_BLOCK_SIZE;
    if ctx.data_len == 0 {
        ghash_pad(&mut ctx.ghash, ctx.ad_len);
    }
    ctx.data_len += len as u64;

    if partial_len != 0 {
        let n = len.min(AES_BLOCK_SIZE - partial_len);
        if enc {
            for i in 0..n {
                dst[dst_off + i] = src[src_off + i] ^ ctx.keystream[partial_len + i];
            }
            ghash_update(&mut ctx.ghash, &dst[dst_off..dst_off + n]);
        } else {
            let mut ct = [0u8; AES_BLOCK_SIZE];
            ct[..n].copy_from_slice(&src[src_off..src_off + n]);
            ghash_update(&mut ctx.ghash, &ct[..n]);
            for i in 0..n {
                dst[dst_off + i] = ct[i] ^ ctx.keystream[partial_len + i];
            }
        }
        src_off += n;
        dst_off += n;
        len -= n;
    }

    if len >= AES_BLOCK_SIZE {
        let n = len - (len % AES_BLOCK_SIZE);
        let mut src_copy = [0u8; 64];
        let mut offset = 0;
        while offset < n {
            let chunk = (n - offset).min(src_copy.len());
            src_copy[..chunk].copy_from_slice(&src[src_off + offset..src_off + offset + chunk]);
            if enc {
                aes_ctr(
                    &mut dst[dst_off + offset..dst_off + offset + chunk],
                    &src_copy[..chunk],
                    &mut ctx.ctr,
                    &ctx.key.aes,
                );
                ghash_update(
                    &mut ctx.ghash,
                    &dst[dst_off + offset..dst_off + offset + chunk],
                );
            } else {
                ghash_update(&mut ctx.ghash, &src_copy[..chunk]);
                aes_ctr(
                    &mut dst[dst_off + offset..dst_off + offset + chunk],
                    &src_copy[..chunk],
                    &mut ctx.ctr,
                    &ctx.key.aes,
                );
            }
            offset += chunk;
        }
        src_off += n;
        dst_off += n;
        len -= n;
    }

    if len != 0 {
        aes_encrypt(&ctx.key.aes, &mut ctx.keystream, &ctx.ctr);
        inc_gcm_ctr(&mut ctx.ctr);
        if enc {
            for i in 0..len {
                dst[dst_off + i] = src[src_off + i] ^ ctx.keystream[i];
            }
            ghash_update(&mut ctx.ghash, &dst[dst_off..dst_off + len]);
        } else {
            let mut ct = [0u8; AES_BLOCK_SIZE];
            ct[..len].copy_from_slice(&src[src_off..src_off + len]);
            ghash_update(&mut ctx.ghash, &ct[..len]);
            for i in 0..len {
                dst[dst_off + i] = ct[i] ^ ctx.keystream[i];
            }
        }
    }
}

/// Linux `aes_gcm_encrypt_update`.
pub fn aes_gcm_encrypt_update(ctx: &mut AesGcmCtx, dst: &mut [u8], src: &[u8]) {
    crypt_update(ctx, dst, src, true);
}

/// Linux `aes_gcm_decrypt_update`.
pub fn aes_gcm_decrypt_update(ctx: &mut AesGcmCtx, dst: &mut [u8], src: &[u8]) {
    crypt_update(ctx, dst, src, false);
}

fn finish_tag(ctx: &mut AesGcmCtx, tag: &mut [u8]) {
    ghash_pad(
        &mut ctx.ghash,
        if ctx.data_len == 0 {
            ctx.ad_len
        } else {
            ctx.data_len
        },
    );
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(ctx.ad_len * 8).to_be_bytes());
    lens[8..].copy_from_slice(&(ctx.data_len * 8).to_be_bytes());
    ghash_update(&mut ctx.ghash, &lens);
    let mut ghash_out = [0u8; 16];
    ghash_final(&mut ctx.ghash, &mut ghash_out);
    let n = ctx.key.authtag_len.min(tag.len());
    for i in 0..n {
        tag[i] = ghash_out[i] ^ ctx.j0_enc[i];
    }
    memzero_explicit(&mut ghash_out);
}

/// Linux `aes_gcm_encrypt_final`. Zeroizes `ctx`.
pub fn aes_gcm_encrypt_final(ctx: &mut AesGcmCtx, authtag: &mut [u8]) {
    finish_tag(ctx, authtag);
    ctx.zeroize();
}

/// Linux `aes_gcm_decrypt_final`. Zeroizes `ctx`.
pub fn aes_gcm_decrypt_final(ctx: &mut AesGcmCtx, authtag: &[u8]) -> Result<(), Errno> {
    if ctx.ad_len > AES_GCM_MAX_AD_LEN
        || ctx.data_len > AES_GCM_MAX_DATA_LEN
        || ctx.key.authtag_len == 0
        || authtag.len() != ctx.key.authtag_len
    {
        ctx.zeroize();
        return Err(Errno::Badmsg);
    }
    let tag_len = ctx.key.authtag_len;
    let mut computed = [0u8; 16];
    finish_tag(ctx, &mut computed[..tag_len]);
    let err = if crypto_memneq(&computed[..tag_len], authtag, tag_len) != 0 {
        Err(Errno::Badmsg)
    } else {
        Ok(())
    };
    memzero_explicit(&mut computed);
    ctx.zeroize();
    err
}

/// Linux `aes_gcm_encrypt`.
pub fn aes_gcm_encrypt(
    dst: &mut [u8],
    src: &[u8],
    authtag: &mut [u8],
    ad: &[u8],
    nonce: &[u8; AES_GCM_NONCE_LEN],
    key: &AesGcmKey,
) {
    let mut ctx = aes_gcm_init(nonce, key);
    aes_gcm_auth_update(&mut ctx, ad);
    aes_gcm_encrypt_update(&mut ctx, dst, src);
    aes_gcm_encrypt_final(&mut ctx, authtag);
}

/// Linux `aes_gcm_decrypt`.
pub fn aes_gcm_decrypt(
    dst: &mut [u8],
    src: &[u8],
    authtag: &[u8],
    ad: &[u8],
    nonce: &[u8; AES_GCM_NONCE_LEN],
    key: &AesGcmKey,
) -> Result<(), Errno> {
    if key.authtag_len == 0 || authtag.len() != key.authtag_len || dst.len() < src.len() {
        memzero_explicit(dst);
        return Err(Errno::Badmsg);
    }
    let mut ctx = aes_gcm_init(nonce, key);
    aes_gcm_auth_update(&mut ctx, ad);
    aes_gcm_decrypt_update(&mut ctx, dst, src);
    let err = aes_gcm_decrypt_final(&mut ctx, authtag);
    if err.is_err() {
        memzero_explicit(dst);
    }
    err
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_vec(
        key_bytes: &[u8],
        nonce: [u8; 12],
        ad: &[u8],
        ptext: &[u8],
        ctext: &[u8],
        tag: &[u8],
    ) {
        let mut key = AesGcmKey::new();
        aes_gcm_preparekey(&mut key, key_bytes, tag.len()).unwrap();
        let mut out = [0u8; 64];
        let mut got_tag = [0u8; 16];
        aes_gcm_encrypt(
            &mut out[..ptext.len()],
            ptext,
            &mut got_tag[..tag.len()],
            ad,
            &nonce,
            &key,
        );
        assert_eq!(&out[..ctext.len()], ctext);
        assert_eq!(&got_tag[..tag.len()], tag);
        let mut plain = [0u8; 64];
        aes_gcm_decrypt(&mut plain[..ctext.len()], ctext, tag, ad, &nonce, &key).unwrap();
        assert_eq!(&plain[..ptext.len()], ptext);

        let mut ctx = aes_gcm_init(&nonce, &key);
        aes_gcm_auth_update(&mut ctx, ad);
        if !ptext.is_empty() {
            let split = ptext.len().min(7);
            aes_gcm_encrypt_update(&mut ctx, &mut out[..split], &ptext[..split]);
            aes_gcm_encrypt_update(&mut ctx, &mut out[split..ptext.len()], &ptext[split..]);
        }
        aes_gcm_encrypt_final(&mut ctx, &mut got_tag[..tag.len()]);
        assert_eq!(&out[..ctext.len()], ctext);
        assert_eq!(&got_tag[..tag.len()], tag);
    }

    #[test]
    fn aes_gcm_matches_linux_kunit_mcgrew() {
        let zero_key = [0u8; 16];
        let zero_nonce = [0u8; 12];
        run_vec(
            &zero_key,
            zero_nonce,
            &[],
            &[],
            &[],
            &[
                0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61, 0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7,
                0x45, 0x5a,
            ],
        );
        run_vec(
            &zero_key,
            zero_nonce,
            &[],
            &[0; 16],
            &[
                0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
                0xfe, 0x78,
            ],
            &[
                0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57,
                0xbd, 0xdf,
            ],
        );

        let key3 = [
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30,
            0x83, 0x08,
        ];
        let nonce3 = [
            0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
        ];
        let ptext3 = [
            0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5,
            0x26, 0x9a, 0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda, 0x2e, 0x4c, 0x30, 0x3d,
            0x8a, 0x31, 0x8a, 0x72, 0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf,
            0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25, 0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57,
            0xba, 0x63, 0x7b, 0x39, 0x1a, 0xaf, 0xd2, 0x55,
        ];
        let ctext3 = [
            0x42, 0x83, 0x1e, 0xc2, 0x21, 0x77, 0x74, 0x24, 0x4b, 0x72, 0x21, 0xb7, 0x84, 0xd0,
            0xd4, 0x9c, 0xe3, 0xaa, 0x21, 0x2f, 0x2c, 0x02, 0xa4, 0xe0, 0x35, 0xc1, 0x7e, 0x23,
            0x29, 0xac, 0xa1, 0x2e, 0x21, 0xd5, 0x14, 0xb2, 0x54, 0x66, 0x93, 0x1c, 0x7d, 0x8f,
            0x6a, 0x5a, 0xac, 0x84, 0xaa, 0x05, 0x1b, 0xa3, 0x0b, 0x39, 0x6a, 0x0a, 0xac, 0x97,
            0x3d, 0x58, 0xe0, 0x91, 0x47, 0x3f, 0x59, 0x85,
        ];
        run_vec(
            &key3,
            nonce3,
            &[],
            &ptext3,
            &ctext3,
            &[
                0x4d, 0x5c, 0x2a, 0xf3, 0x27, 0xcd, 0x64, 0xa6, 0x2c, 0xf3, 0x5a, 0xbd, 0x2b, 0xa6,
                0xfa, 0xb4,
            ],
        );
        let ad4 = [
            0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad,
            0xbe, 0xef, 0xab, 0xad, 0xda, 0xd2,
        ];
        run_vec(
            &key3,
            nonce3,
            &ad4,
            &ptext3[..60],
            &ctext3[..60],
            &[
                0x5b, 0xc9, 0x4f, 0xbc, 0x32, 0x21, 0xa5, 0xdb, 0x94, 0xfa, 0xe9, 0x5a, 0xe7, 0x12,
                0x1a, 0x47,
            ],
        );

        let key7 = [0u8; 24];
        run_vec(
            &key7,
            zero_nonce,
            &[],
            &[],
            &[],
            &[
                0xcd, 0x33, 0xb2, 0x8a, 0xc7, 0x73, 0xf7, 0x4b, 0xa0, 0x0e, 0xd1, 0xf3, 0x12, 0x57,
                0x24, 0x35,
            ],
        );
        run_vec(
            &key7,
            zero_nonce,
            &[],
            &[0; 16],
            &[
                0x98, 0xe7, 0x24, 0x7c, 0x07, 0xf0, 0xfe, 0x41, 0x1c, 0x26, 0x7e, 0x43, 0x84, 0xb0,
                0xf6, 0x00,
            ],
            &[
                0x2f, 0xf5, 0x8d, 0x80, 0x03, 0x39, 0x27, 0xab, 0x8e, 0xf4, 0xd4, 0x58, 0x75, 0x14,
                0xf0, 0xfb,
            ],
        );

        let mut key9 = [0u8; 24];
        key9[..16].copy_from_slice(&key3);
        key9[16..].copy_from_slice(&key3[..8]);
        let ctext9 = [
            0x39, 0x80, 0xca, 0x0b, 0x3c, 0x00, 0xe8, 0x41, 0xeb, 0x06, 0xfa, 0xc4, 0x87, 0x2a,
            0x27, 0x57, 0x85, 0x9e, 0x1c, 0xea, 0xa6, 0xef, 0xd9, 0x84, 0x62, 0x85, 0x93, 0xb4,
            0x0c, 0xa1, 0xe1, 0x9c, 0x7d, 0x77, 0x3d, 0x00, 0xc1, 0x44, 0xc5, 0x25, 0xac, 0x61,
            0x9d, 0x18, 0xc8, 0x4a, 0x3f, 0x47, 0x18, 0xe2, 0x44, 0x8b, 0x2f, 0xe3, 0x24, 0xd9,
            0xcc, 0xda, 0x27, 0x10, 0xac, 0xad, 0xe2, 0x56,
        ];
        run_vec(
            &key9,
            nonce3,
            &[],
            &ptext3,
            &ctext9,
            &[
                0x99, 0x24, 0xa7, 0xc8, 0x58, 0x73, 0x36, 0xbf, 0xb1, 0x18, 0x02, 0x4d, 0xb8, 0x67,
                0x4a, 0x14,
            ],
        );
        run_vec(
            &key9,
            nonce3,
            &ad4,
            &ptext3[..60],
            &ctext9[..60],
            &[
                0x25, 0x19, 0x49, 0x8e, 0x80, 0xf1, 0x47, 0x8f, 0x37, 0xba, 0x55, 0xbd, 0x6d, 0x27,
                0x61, 0x8c,
            ],
        );

        let key13 = [0u8; 32];
        run_vec(
            &key13,
            zero_nonce,
            &[],
            &[],
            &[],
            &[
                0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
                0x73, 0x8b,
            ],
        );
        run_vec(
            &key13,
            zero_nonce,
            &[],
            &[0; 16],
            &[
                0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
                0x9d, 0x18,
            ],
            &[
                0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a,
                0xb9, 0x19,
            ],
        );

        let mut key15 = [0u8; 32];
        key15[..16].copy_from_slice(&key3);
        key15[16..].copy_from_slice(&key3);
        let ctext15 = [
            0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07, 0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84,
            0x42, 0x7d, 0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9, 0x75, 0x98, 0xa2, 0xbd,
            0x25, 0x55, 0xd1, 0xaa, 0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d, 0xa7, 0xb0,
            0x8b, 0x10, 0x56, 0x82, 0x88, 0x38, 0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a,
            0xbc, 0xc9, 0xf6, 0x62, 0x89, 0x80, 0x15, 0xad,
        ];
        run_vec(
            &key15,
            nonce3,
            &[],
            &ptext3,
            &ctext15,
            &[
                0xb0, 0x94, 0xda, 0xc5, 0xd9, 0x34, 0x71, 0xbd, 0xec, 0x1a, 0x50, 0x22, 0x70, 0xe3,
                0xcc, 0x6c,
            ],
        );
        run_vec(
            &key15,
            nonce3,
            &ad4,
            &ptext3[..60],
            &ctext15[..60],
            &[
                0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68, 0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d,
                0x55, 0x1b,
            ],
        );
    }

    #[test]
    fn aes_gcm_rejects_bad_tag_and_fips() {
        let fips_key = *b"fips test key\0\0\0";
        let fips_iv = *b"fips test iv";
        let fips_ad = *b"fips test ad\0\0\0\0";
        let fips_data = *b"fips test data\0\0";
        let fips_ct = [
            0x12, 0x0c, 0x5d, 0x03, 0x32, 0x93, 0x13, 0x44, 0x06, 0x35, 0x26, 0x9d, 0xe0, 0xea,
            0xbc, 0xe2, 0x30, 0xa9, 0xa4, 0x15, 0xc5, 0x3d, 0xb3, 0xf9, 0x30, 0x82, 0xdf, 0x9c,
            0xd8, 0xc4, 0x3f, 0x2f,
        ];
        let mut key = AesGcmKey::new();
        aes_gcm_preparekey(&mut key, &fips_key, 16).unwrap();
        let mut out = [0u8; 16];
        let mut tag = [0u8; 16];
        aes_gcm_encrypt(&mut out, &fips_data, &mut tag, &fips_ad, &fips_iv, &key);
        assert_eq!(&out, &fips_ct[..16]);
        assert_eq!(&tag, &fips_ct[16..]);
        let mut plain = [0u8; 16];
        aes_gcm_decrypt(&mut plain, &out, &tag, &fips_ad, &fips_iv, &key).unwrap();
        assert_eq!(plain, fips_data);
        tag[0] ^= 1;
        assert_eq!(
            aes_gcm_decrypt(&mut plain, &out, &tag, &fips_ad, &fips_iv, &key),
            Err(Errno::Badmsg)
        );
        assert_eq!(plain, [0; 16]);
        assert_eq!(
            aes_gcm_preparekey(&mut key, &fips_key, 7),
            Err(Errno::Inval)
        );
    }

    #[test]
    fn aes_gcm_rejects_mismatched_tag_lengths() {
        let raw_key = [0x42u8; 16];
        let nonce = [0x11u8; 12];
        let pt = *b"hello world 1234";
        let mut key = AesGcmKey::new();
        aes_gcm_preparekey(&mut key, &raw_key, 16).unwrap();

        let mut ct = [0u8; 16];
        let mut tag = [0u8; 16];
        aes_gcm_encrypt(&mut ct, &pt, &mut tag, b"ad", &nonce, &key);

        let mut plain = [0xaa; 16];
        // Truncated tag must fail closed and clear dst without panicking.
        assert_eq!(
            aes_gcm_decrypt(&mut plain, &ct, &tag[..8], b"ad", &nonce, &key),
            Err(Errno::Badmsg)
        );
        assert_eq!(plain, [0; 16]);

        // Oversized tag must also be rejected.
        let mut long_tag = [0u8; 20];
        long_tag[..16].copy_from_slice(&tag);
        plain = [0xbb; 16];
        assert_eq!(
            aes_gcm_decrypt(&mut plain, &ct, &long_tag, b"ad", &nonce, &key),
            Err(Errno::Badmsg)
        );
        assert_eq!(plain, [0; 16]);

        // Uninitialized key (authtag_len == 0) must be rejected.
        let zero_key = AesGcmKey::new();
        assert_eq!(
            aes_gcm_decrypt(&mut plain, &ct, &[], b"ad", &nonce, &zero_key),
            Err(Errno::Badmsg)
        );
    }
}
