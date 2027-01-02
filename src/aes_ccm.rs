// SPDX-License-Identifier: GPL-2.0
//! AES-CCM matching Linux `lib/crypto/aes.c`.
//!
//! Nonces are 7 to 13 bytes. Tags are 4, 6, 8, 10, 12, 14, or 16 bytes.
//! Associated-data and payload lengths must be known at init. Decrypt fails
//! closed on a bad tag and clears the output.

use core::fmt;

use crate::aes::{AES_BLOCK_SIZE, AesEnckey, aes_encrypt, aes_prepareenckey};
use crate::aes_ctr::aes_ctr;
use crate::errno::Errno;
use crate::memneq::{crypto_memneq, memzero_explicit};

/// Linux `aes_ccm_key`.
#[derive(Clone)]
pub struct AesCcmKey {
    aes: AesEnckey,
    authtag_len: usize,
}

/// Linux `aes_ccm_ctx`.
#[derive(Clone)]
pub struct AesCcmCtx {
    key: AesCcmKey,
    mac: [u8; AES_BLOCK_SIZE],
    ctr: [u8; AES_BLOCK_SIZE],
    keystream: [u8; AES_BLOCK_SIZE],
    s0: [u8; AES_BLOCK_SIZE],
    ad_remaining: u64,
    data_remaining: u64,
    partial_len: usize,
    ad_padded: bool,
    failed: bool,
}

impl fmt::Debug for AesCcmKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesCcmKey")
            .field("aes", &"[REDACTED]")
            .field("authtag_len", &self.authtag_len)
            .finish()
    }
}

impl fmt::Debug for AesCcmCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesCcmCtx")
            .field("key", &"[REDACTED]")
            .field("mac", &"[REDACTED]")
            .field("ctr", &"[REDACTED]")
            .field("keystream", &"[REDACTED]")
            .field("s0", &"[REDACTED]")
            .field("ad_remaining", &self.ad_remaining)
            .field("data_remaining", &self.data_remaining)
            .finish()
    }
}

impl Drop for AesCcmKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for AesCcmCtx {
    fn drop(&mut self) {
        zeroize_ctx(self);
    }
}

impl AesCcmKey {
    /// An all-zero CCM key, ready for `aes_ccm_preparekey`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            aes: AesEnckey::new(),
            authtag_len: 0,
        }
    }

    /// Linux `aes_ccm_zeroize_key`.
    pub fn zeroize(&mut self) {
        self.aes.zeroize();
        self.authtag_len = 0;
    }
}

impl Default for AesCcmKey {
    fn default() -> Self {
        Self::new()
    }
}

fn ccm_check_authsize(authsize: usize) -> Result<(), Errno> {
    if !(4..=16).contains(&authsize) || !authsize.is_multiple_of(2) {
        return Err(Errno::Inval);
    }
    Ok(())
}

fn inc_be128_ctr(ctr: &mut [u8; AES_BLOCK_SIZE]) {
    if ctr[AES_BLOCK_SIZE - 1].wrapping_add(1) != 0 {
        ctr[AES_BLOCK_SIZE - 1] = ctr[AES_BLOCK_SIZE - 1].wrapping_add(1);
        return;
    }
    ctr[AES_BLOCK_SIZE - 1] = 0;
    let mut i = AES_BLOCK_SIZE - 2;
    loop {
        ctr[i] = ctr[i].wrapping_add(1);
        if ctr[i] != 0 {
            break;
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

fn aes_cbcmac_blocks(
    mac: &mut [u8; AES_BLOCK_SIZE],
    key: &AesEnckey,
    data: &[u8],
    nblocks: usize,
    enc_before: bool,
    enc_after: bool,
) {
    if enc_before {
        let input = *mac;
        aes_encrypt(key, mac, &input);
    }
    let mut offset = 0;
    let mut remaining = nblocks;
    while remaining > 1 {
        xor_into(mac, &data[offset..offset + AES_BLOCK_SIZE]);
        offset += AES_BLOCK_SIZE;
        let input = *mac;
        aes_encrypt(key, mac, &input);
        remaining -= 1;
    }
    xor_into(mac, &data[offset..offset + AES_BLOCK_SIZE]);
    if enc_after {
        let input = *mac;
        aes_encrypt(key, mac, &input);
    }
}

/// Linux `aes_ccm_preparekey`.
pub fn aes_ccm_preparekey(
    key: &mut AesCcmKey,
    in_key: &[u8],
    authtag_len: usize,
) -> Result<(), Errno> {
    ccm_check_authsize(authtag_len)?;
    aes_prepareenckey(&mut key.aes, in_key)?;
    key.authtag_len = authtag_len;
    Ok(())
}

/// Linux `aes_ccm_init`.
pub fn aes_ccm_init(
    data_len: u64,
    ad_len: u64,
    nonce: &[u8],
    key: &AesCcmKey,
) -> Result<AesCcmCtx, Errno> {
    let nonce_len = nonce.len();
    if !(7..=13).contains(&nonce_len) {
        return Err(Errno::Inval);
    }
    let l = 15 - nonce_len;
    if data_len > u64::MAX >> (64 - 8 * l) {
        return Err(Errno::Overflow);
    }

    let mut ctx = AesCcmCtx {
        key: key.clone(),
        mac: [0; AES_BLOCK_SIZE],
        ctr: [0; AES_BLOCK_SIZE],
        keystream: [0; AES_BLOCK_SIZE],
        s0: [0; AES_BLOCK_SIZE],
        ad_remaining: ad_len,
        data_remaining: data_len,
        partial_len: 0,
        ad_padded: false,
        failed: false,
    };
    ctx.mac[8..].copy_from_slice(&data_len.to_be_bytes());
    ctx.ctr[0] = (l - 1) as u8;
    ctx.mac[0] = (if ad_len != 0 { 0x40 } else { 0 })
        | ((((key.authtag_len - 2) / 2) as u8) << 3)
        | ((l - 1) as u8);
    ctx.ctr[1..1 + nonce_len].copy_from_slice(nonce);
    ctx.mac[1..1 + nonce_len].copy_from_slice(nonce);

    aes_encrypt(&key.aes, &mut ctx.s0, &ctx.ctr);
    let mac_in = ctx.mac;
    aes_encrypt(&key.aes, &mut ctx.mac, &mac_in);
    ctx.ctr[15] = 1;

    if ad_len != 0 {
        if ad_len < 0xff00 {
            let encoded = (ad_len as u16).to_be_bytes();
            ctx.mac[0] ^= encoded[0];
            ctx.mac[1] ^= encoded[1];
            ctx.partial_len = 2;
        } else if ad_len <= u64::from(u32::MAX) {
            ctx.mac[0] ^= 0xff;
            ctx.mac[1] ^= 0xfe;
            xor_into(&mut ctx.mac[2..6], &(ad_len as u32).to_be_bytes());
            ctx.partial_len = 6;
        } else {
            ctx.mac[0] ^= 0xff;
            ctx.mac[1] ^= 0xff;
            xor_into(&mut ctx.mac[2..10], &ad_len.to_be_bytes());
            ctx.partial_len = 10;
        }
    }
    Ok(ctx)
}

/// Linux `aes_ccm_auth_update`.
pub fn aes_ccm_auth_update(ctx: &mut AesCcmCtx, ad: &[u8]) {
    if ad.is_empty() {
        return;
    }
    if ctx.ad_padded || (ad.len() as u64) > ctx.ad_remaining {
        ctx.failed = true;
        ctx.ad_remaining = 0;
        return;
    }
    ctx.ad_remaining -= ad.len() as u64;

    let mut ad = ad;
    let mut partial_len = ctx.partial_len;
    let mut enc_before = false;

    if partial_len != 0 {
        let n = ad.len().min(AES_BLOCK_SIZE - partial_len);
        xor_into(&mut ctx.mac[partial_len..], &ad[..n]);
        ad = &ad[n..];
        partial_len += n;
        if partial_len < AES_BLOCK_SIZE {
            ctx.partial_len = partial_len;
            return;
        }
        enc_before = true;
    }

    let nblocks = ad.len() / AES_BLOCK_SIZE;
    let rem = ad.len() % AES_BLOCK_SIZE;
    if nblocks == 0 {
        if enc_before {
            let input = ctx.mac;
            aes_encrypt(&ctx.key.aes, &mut ctx.mac, &input);
        }
    } else {
        aes_cbcmac_blocks(&mut ctx.mac, &ctx.key.aes, ad, nblocks, enc_before, true);
        ad = &ad[nblocks * AES_BLOCK_SIZE..];
    }
    xor_into(&mut ctx.mac, &ad[..rem]);
    ctx.partial_len = rem;
}

fn crypt_update(ctx: &mut AesCcmCtx, dst: &mut [u8], src: &[u8], enc: bool) {
    let mut len = dst.len().min(src.len());
    if len == 0 {
        return;
    }
    if ctx.ad_remaining != 0 || (len as u64) > ctx.data_remaining {
        ctx.failed = true;
        ctx.data_remaining = 0;
        return;
    }
    ctx.data_remaining -= len as u64;

    let mut src_off = 0;
    let mut dst_off = 0;
    let mut partial_len = ctx.partial_len;

    if !ctx.ad_padded {
        ctx.ad_padded = true;
        if partial_len != 0 {
            let input = ctx.mac;
            aes_encrypt(&ctx.key.aes, &mut ctx.mac, &input);
        }
    } else if partial_len != 0 {
        let n = len.min(AES_BLOCK_SIZE - partial_len);
        let mut chunk = [0u8; AES_BLOCK_SIZE];
        chunk[..n].copy_from_slice(&src[src_off..src_off + n]);
        if enc {
            xor_into(&mut ctx.mac[partial_len..], &chunk[..n]);
        }
        for i in 0..n {
            dst[dst_off + i] = chunk[i] ^ ctx.keystream[partial_len + i];
        }
        if !enc {
            xor_into(&mut ctx.mac[partial_len..], &dst[dst_off..dst_off + n]);
        }
        src_off += n;
        dst_off += n;
        len -= n;
        partial_len += n;
        if partial_len < AES_BLOCK_SIZE {
            ctx.partial_len = partial_len;
            return;
        }
        let input = ctx.mac;
        aes_encrypt(&ctx.key.aes, &mut ctx.mac, &input);
    }

    if len >= AES_BLOCK_SIZE {
        let n = len - (len % AES_BLOCK_SIZE);
        let mut src_copy = [0u8; 64];
        let mut offset = 0;
        while offset < n {
            let chunk = (n - offset).min(src_copy.len());
            src_copy[..chunk].copy_from_slice(&src[src_off + offset..src_off + offset + chunk]);
            if enc {
                aes_cbcmac_blocks(
                    &mut ctx.mac,
                    &ctx.key.aes,
                    &src_copy[..chunk],
                    chunk / AES_BLOCK_SIZE,
                    false,
                    true,
                );
            }
            aes_ctr(
                &mut dst[dst_off + offset..dst_off + offset + chunk],
                &src_copy[..chunk],
                &mut ctx.ctr,
                &ctx.key.aes,
            );
            if !enc {
                aes_cbcmac_blocks(
                    &mut ctx.mac,
                    &ctx.key.aes,
                    &dst[dst_off + offset..dst_off + offset + chunk],
                    chunk / AES_BLOCK_SIZE,
                    false,
                    true,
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
        inc_be128_ctr(&mut ctx.ctr);
        let mut chunk = [0u8; AES_BLOCK_SIZE];
        chunk[..len].copy_from_slice(&src[src_off..src_off + len]);
        if enc {
            xor_into(&mut ctx.mac, &chunk[..len]);
        }
        for i in 0..len {
            dst[dst_off + i] = chunk[i] ^ ctx.keystream[i];
        }
        if !enc {
            xor_into(&mut ctx.mac, &dst[dst_off..dst_off + len]);
        }
    }
    ctx.partial_len = len;
}

/// Linux `aes_ccm_encrypt_update`.
pub fn aes_ccm_encrypt_update(ctx: &mut AesCcmCtx, dst: &mut [u8], src: &[u8]) {
    crypt_update(ctx, dst, src, true);
}

/// Linux `aes_ccm_decrypt_update`.
pub fn aes_ccm_decrypt_update(ctx: &mut AesCcmCtx, dst: &mut [u8], src: &[u8]) {
    crypt_update(ctx, dst, src, false);
}

fn finish_mac(ctx: &mut AesCcmCtx) {
    if ctx.partial_len != 0 {
        let input = ctx.mac;
        aes_encrypt(&ctx.key.aes, &mut ctx.mac, &input);
    }
}

fn zeroize_ctx(ctx: &mut AesCcmCtx) {
    ctx.key.zeroize();
    memzero_explicit(&mut ctx.mac);
    memzero_explicit(&mut ctx.ctr);
    memzero_explicit(&mut ctx.keystream);
    memzero_explicit(&mut ctx.s0);
    ctx.ad_remaining = 0;
    ctx.data_remaining = 0;
    ctx.partial_len = 0;
    ctx.ad_padded = false;
    ctx.failed = false;
}

/// Linux `aes_ccm_encrypt_final`. Zeroizes `ctx`.
pub fn aes_ccm_encrypt_final(ctx: &mut AesCcmCtx, authtag: &mut [u8]) {
    finish_mac(ctx);
    let n = ctx.key.authtag_len.min(authtag.len());
    for i in 0..n {
        authtag[i] = ctx.mac[i] ^ ctx.s0[i];
    }
    zeroize_ctx(ctx);
}

/// Linux `aes_ccm_decrypt_final`. Zeroizes `ctx`.
pub fn aes_ccm_decrypt_final(ctx: &mut AesCcmCtx, authtag: &[u8]) -> Result<(), Errno> {
    if ctx.failed
        || ctx.ad_remaining != 0
        || ctx.data_remaining != 0
        || ctx.key.authtag_len == 0
        || authtag.len() != ctx.key.authtag_len
    {
        zeroize_ctx(ctx);
        return Err(Errno::Badmsg);
    }
    let tag_len = ctx.key.authtag_len;
    finish_mac(ctx);
    xor_into(&mut ctx.mac[..tag_len], &ctx.s0[..tag_len]);
    let err = if crypto_memneq(&ctx.mac[..tag_len], authtag, tag_len) != 0 {
        Err(Errno::Badmsg)
    } else {
        Ok(())
    };
    zeroize_ctx(ctx);
    err
}

/// Linux `aes_ccm_encrypt`.
pub fn aes_ccm_encrypt(
    dst: &mut [u8],
    src: &[u8],
    authtag: &mut [u8],
    ad: &[u8],
    nonce: &[u8],
    key: &AesCcmKey,
) -> Result<(), Errno> {
    if key.authtag_len == 0 || authtag.len() != key.authtag_len || dst.len() < src.len() {
        return Err(Errno::Inval);
    }
    let mut ctx = aes_ccm_init(src.len() as u64, ad.len() as u64, nonce, key)?;
    aes_ccm_auth_update(&mut ctx, ad);
    aes_ccm_encrypt_update(&mut ctx, dst, src);
    aes_ccm_encrypt_final(&mut ctx, authtag);
    Ok(())
}

/// Linux `aes_ccm_decrypt`.
pub fn aes_ccm_decrypt(
    dst: &mut [u8],
    src: &[u8],
    authtag: &[u8],
    ad: &[u8],
    nonce: &[u8],
    key: &AesCcmKey,
) -> Result<(), Errno> {
    if key.authtag_len == 0 || authtag.len() != key.authtag_len || dst.len() < src.len() {
        memzero_explicit(dst);
        return Err(Errno::Badmsg);
    }
    let mut ctx = aes_ccm_init(src.len() as u64, ad.len() as u64, nonce, key)?;
    aes_ccm_auth_update(&mut ctx, ad);
    aes_ccm_decrypt_update(&mut ctx, dst, src);
    let err = aes_ccm_decrypt_final(&mut ctx, authtag);
    if err.is_err() {
        memzero_explicit(dst);
    }
    err
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_vec(key_bytes: &[u8], nonce: &[u8], ad: &[u8], ptext: &[u8], ctext: &[u8], tag: &[u8]) {
        let mut key = AesCcmKey::new();
        aes_ccm_preparekey(&mut key, key_bytes, tag.len()).unwrap();
        let mut out = [0u8; 32];
        let mut got_tag = [0u8; 16];
        aes_ccm_encrypt(
            &mut out[..ptext.len()],
            ptext,
            &mut got_tag[..tag.len()],
            ad,
            nonce,
            &key,
        )
        .unwrap();
        assert_eq!(&out[..ctext.len()], ctext);
        assert_eq!(&got_tag[..tag.len()], tag);
        let mut plain = [0u8; 32];
        aes_ccm_decrypt(&mut plain[..ctext.len()], ctext, tag, ad, nonce, &key).unwrap();
        assert_eq!(&plain[..ptext.len()], ptext);

        let mut ctx = aes_ccm_init(ptext.len() as u64, ad.len() as u64, nonce, &key).unwrap();
        if !ad.is_empty() {
            let split = ad.len().min(3);
            aes_ccm_auth_update(&mut ctx, &ad[..split]);
            aes_ccm_auth_update(&mut ctx, &ad[split..]);
        }
        if !ptext.is_empty() {
            let split = ptext.len().min(7);
            aes_ccm_encrypt_update(&mut ctx, &mut out[..split], &ptext[..split]);
            aes_ccm_encrypt_update(&mut ctx, &mut out[split..ptext.len()], &ptext[split..]);
        }
        aes_ccm_encrypt_final(&mut ctx, &mut got_tag[..tag.len()]);
        assert_eq!(&out[..ctext.len()], ctext);
        assert_eq!(&got_tag[..tag.len()], tag);
    }

    #[test]
    fn aes_ccm_matches_linux_kunit_rfc3610_and_nist() {
        let key = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf,
        ];
        run_vec(
            &key,
            &[
                0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
            ],
            &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
            &[
                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
            ],
            &[
                0x58, 0x8c, 0x97, 0x9a, 0x61, 0xc6, 0x63, 0xd2, 0xf0, 0x66, 0xd0, 0xc2, 0xc0, 0xf9,
                0x89, 0x80, 0x6d, 0x5f, 0x6b, 0x61, 0xda, 0xc3, 0x84,
            ],
            &[0x17, 0xe8, 0xd1, 0x2c, 0xfd, 0xf9, 0x26, 0xe0],
        );
        run_vec(
            &key,
            &[
                0x00, 0x00, 0x00, 0x07, 0x06, 0x05, 0x04, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
            ],
            &[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            ],
            &[
                0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
                0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
            ],
            &[
                0xdc, 0xf1, 0xfb, 0x7b, 0x5d, 0x9e, 0x23, 0xfb, 0x9d, 0x4e, 0x13, 0x12, 0x53, 0x65,
                0x8a, 0xd8, 0x6e, 0xbd, 0xca, 0x3e,
            ],
            &[0x51, 0xe8, 0x3f, 0x07, 0x7d, 0x9c, 0x2d, 0x93],
        );
        run_vec(
            &key,
            &[
                0x00, 0x00, 0x00, 0x0b, 0x0a, 0x09, 0x08, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
            ],
            &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
            &[
                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
            ],
            &[
                0x82, 0x53, 0x1a, 0x60, 0xcc, 0x24, 0x94, 0x5a, 0x4b, 0x82, 0x79, 0x18, 0x1a, 0xb5,
                0xc8, 0x4d, 0xf2, 0x1c, 0xe7, 0xf9, 0xb7, 0x3f, 0x42, 0xe1, 0x97,
            ],
            &[0xea, 0x9c, 0x07, 0xe5, 0x6b, 0x5e, 0xb1, 0x7e, 0x5f, 0x4e],
        );

        let nist_key = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f,
        ];
        run_vec(
            &nist_key,
            &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16],
            &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
            &[0x20, 0x21, 0x22, 0x23],
            &[0x71, 0x62, 0x01, 0x5b],
            &[0x4d, 0xac, 0x25, 0x5d],
        );
        run_vec(
            &nist_key,
            &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17],
            &[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ],
            &[
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
                0x2e, 0x2f,
            ],
            &[
                0xd2, 0xa1, 0xf0, 0xe0, 0x51, 0xea, 0x5f, 0x62, 0x08, 0x1a, 0x77, 0x92, 0x07, 0x3d,
                0x59, 0x3d,
            ],
            &[0x1f, 0xc6, 0x4f, 0xbf, 0xac, 0xcd],
        );
        run_vec(
            &nist_key,
            &[
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            ],
            &[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
            ],
            &[
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
                0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            ],
            &[
                0xe3, 0xb2, 0x01, 0xa9, 0xf5, 0xb7, 0x1a, 0x7a, 0x9b, 0x1c, 0xea, 0xec, 0xcd, 0x97,
                0xe7, 0x0b, 0x61, 0x76, 0xaa, 0xd9, 0xa4, 0x42, 0x8a, 0xa5,
            ],
            &[0x48, 0x43, 0x92, 0xfb, 0xc1, 0xb0, 0x99, 0x51],
        );
    }

    #[test]
    fn aes_ccm_matches_nist_example4_and_fips() {
        let mut key_bytes = [0u8; 16];
        for (i, byte) in key_bytes.iter_mut().enumerate() {
            *byte = 0x40 + i as u8;
        }
        let mut nonce = [0u8; 13];
        for (i, byte) in nonce.iter_mut().enumerate() {
            *byte = 0x10 + i as u8;
        }
        let mut ad = [0u8; 65536];
        for (i, byte) in ad.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let mut ptext = [0u8; 32];
        for (i, byte) in ptext.iter_mut().enumerate() {
            *byte = 0x20 + i as u8;
        }
        let ctext = [
            0x69, 0x91, 0x5d, 0xad, 0x1e, 0x84, 0xc6, 0x37, 0x6a, 0x68, 0xc2, 0x96, 0x7e, 0x4d,
            0xab, 0x61, 0x5a, 0xe0, 0xfd, 0x1f, 0xae, 0xc4, 0x4c, 0xc4, 0x84, 0x82, 0x85, 0x29,
            0x46, 0x3c, 0xcf, 0x72,
        ];
        let tag = [
            0xb4, 0xac, 0x6b, 0xec, 0x93, 0xe8, 0x59, 0x8e, 0x7f, 0x0d, 0xad, 0xbc, 0xea, 0x5b,
        ];
        let mut key = AesCcmKey::new();
        aes_ccm_preparekey(&mut key, &key_bytes, tag.len()).unwrap();
        let mut out = [0u8; 32];
        let mut got_tag = [0u8; 14];
        aes_ccm_encrypt(&mut out, &ptext, &mut got_tag, &ad, &nonce, &key).unwrap();
        assert_eq!(out, ctext);
        assert_eq!(got_tag, tag);
        let mut plain = [0u8; 32];
        aes_ccm_decrypt(&mut plain, &ctext, &tag, &ad, &nonce, &key).unwrap();
        assert_eq!(plain, ptext);

        let fips_key = *b"fips test key\0\0\0";
        let fips_iv = *b"fips test iv\0";
        let fips_ad = *b"fips test ad\0\0\0\0";
        let fips_data = *b"fips test data\0\0";
        let fips_ct = [
            0x11, 0x8e, 0x01, 0xcb, 0xb5, 0x22, 0x6d, 0xb4, 0x66, 0x98, 0x97, 0x1d, 0x35, 0x53,
            0x78, 0xdd, 0xd1, 0xc5, 0xff, 0xb6, 0x90, 0xcf, 0xb1, 0xf2, 0x87, 0x99, 0xd6, 0x1e,
            0xd5, 0xd1, 0xed, 0x63,
        ];
        aes_ccm_preparekey(&mut key, &fips_key, 16).unwrap();
        let mut fips_out = [0u8; 16];
        let mut fips_tag = [0u8; 16];
        aes_ccm_encrypt(
            &mut fips_out,
            &fips_data,
            &mut fips_tag,
            &fips_ad,
            &fips_iv,
            &key,
        )
        .unwrap();
        assert_eq!(&fips_out, &fips_ct[..16]);
        assert_eq!(&fips_tag, &fips_ct[16..]);
        let mut fips_plain = [0u8; 16];
        aes_ccm_decrypt(
            &mut fips_plain,
            &fips_out,
            &fips_tag,
            &fips_ad,
            &fips_iv,
            &key,
        )
        .unwrap();
        assert_eq!(fips_plain, fips_data);
        fips_tag[0] ^= 1;
        assert_eq!(
            aes_ccm_decrypt(
                &mut fips_plain,
                &fips_out,
                &fips_tag,
                &fips_ad,
                &fips_iv,
                &key
            ),
            Err(Errno::Badmsg)
        );
        assert_eq!(fips_plain, [0; 16]);
        assert_eq!(
            aes_ccm_preparekey(&mut key, &fips_key, 5),
            Err(Errno::Inval)
        );
        assert_eq!(aes_ccm_init(0, 0, &[0; 6], &key).unwrap_err(), Errno::Inval);
        assert_eq!(
            aes_ccm_init(0x1_0000, 0, &[0; 13], &key).unwrap_err(),
            Errno::Overflow
        );
    }

    #[test]
    fn aes_ccm_rejects_streaming_overfeed_and_bad_tag_len() {
        let raw_key = [0x33u8; 16];
        let nonce = [0x22u8; 12];
        let ad = *b"header12";
        let pt = *b"payload_data_123";
        let mut key = AesCcmKey::new();
        aes_ccm_preparekey(&mut key, &raw_key, 16).unwrap();

        let mut ct = [0u8; 16];
        let mut tag = [0u8; 16];
        aes_ccm_encrypt(&mut ct, &pt, &mut tag, &ad, &nonce, &key).unwrap();

        // Over-feeding AD beyond declared ad_len must fail final verification.
        let mut ctx = aes_ccm_init(pt.len() as u64, ad.len() as u64, &nonce, &key).unwrap();
        aes_ccm_auth_update(&mut ctx, &ad);
        aes_ccm_auth_update(&mut ctx, b"extra");
        let mut plain = [0u8; 16];
        aes_ccm_decrypt_update(&mut ctx, &mut plain, &ct);
        assert_eq!(aes_ccm_decrypt_final(&mut ctx, &tag), Err(Errno::Badmsg));

        // Over-feeding ciphertext beyond declared data_len must fail final verification.
        let mut ctx = aes_ccm_init(pt.len() as u64, ad.len() as u64, &nonce, &key).unwrap();
        aes_ccm_auth_update(&mut ctx, &ad);
        aes_ccm_decrypt_update(&mut ctx, &mut plain, &ct);
        let mut extra_out = [0u8; 4];
        aes_ccm_decrypt_update(&mut ctx, &mut extra_out, b"1234");
        assert_eq!(aes_ccm_decrypt_final(&mut ctx, &tag), Err(Errno::Badmsg));

        // Truncated and oversized tags must be rejected.
        plain = [0x55; 16];
        assert_eq!(
            aes_ccm_decrypt(&mut plain, &ct, &tag[..8], &ad, &nonce, &key),
            Err(Errno::Badmsg)
        );
        assert_eq!(plain, [0; 16]);
        let mut long_tag = [0u8; 20];
        long_tag[..16].copy_from_slice(&tag);
        assert_eq!(
            aes_ccm_decrypt(&mut plain, &ct, &long_tag, &ad, &nonce, &key),
            Err(Errno::Badmsg)
        );
    }
}
