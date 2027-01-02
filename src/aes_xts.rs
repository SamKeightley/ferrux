// SPDX-License-Identifier: GPL-2.0
//! AES-XTS matching Linux `lib/crypto/aes.c`.
//!
//! Keys are 32, 48, or 64 bytes. Length must be at least 16. A non-multiple of
//! 16 uses ciphertext stealing. The tweak is updated after whole-block calls.

use core::fmt;

use crate::aes::{
    AES_BLOCK_SIZE, AesEnckey, AesKey, aes_decrypt, aes_encrypt, aes_prepareenckey, aes_preparekey,
};
use crate::errno::Errno;
use crate::memneq::{crypto_memneq, memzero_explicit};

/// Linux `XTS_FORBID_WEAK_KEYS`.
pub const XTS_FORBID_WEAK_KEYS: i32 = 1;

/// Linux `aes_xts_key`.
#[derive(Clone)]
pub struct AesXtsKey {
    main_key: AesKey,
    tweak_key: AesEnckey,
}

impl fmt::Debug for AesXtsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesXtsKey")
            .field("main_key", &"[REDACTED]")
            .field("tweak_key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for AesXtsKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl AesXtsKey {
    /// An all-zero XTS key, ready for `aes_xts_preparekey`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            main_key: AesKey::new(),
            tweak_key: AesEnckey::new(),
        }
    }

    /// Linux `aes_xts_zeroize_key`.
    pub fn zeroize(&mut self) {
        self.main_key.zeroize();
        self.tweak_key.zeroize();
    }
}

impl Default for AesXtsKey {
    fn default() -> Self {
        Self::new()
    }
}

fn xts_verify_key(key: &[u8], flags: i32) -> Result<(), Errno> {
    if !key.len().is_multiple_of(2) {
        return Err(Errno::Inval);
    }
    let half = key.len() / 2;
    if (flags & XTS_FORBID_WEAK_KEYS) != 0 && crypto_memneq(&key[..half], &key[half..], half) == 0 {
        return Err(Errno::Inval);
    }
    Ok(())
}

/// Linux `aes_xts_preparekey`.
pub fn aes_xts_preparekey(key: &mut AesXtsKey, in_key: &[u8], flags: i32) -> Result<(), Errno> {
    if let Err(err) = xts_verify_key(in_key, flags) {
        key.zeroize();
        return Err(err);
    }
    let half = in_key.len() / 2;
    if aes_preparekey(&mut key.main_key, &in_key[..half]).is_err()
        || aes_prepareenckey(&mut key.tweak_key, &in_key[half..]).is_err()
    {
        key.zeroize();
        return Err(Errno::Inval);
    }
    Ok(())
}

fn gf128mul_x_ble(tweak: &mut [u8; AES_BLOCK_SIZE]) {
    // Linux `le128` stores `{ b, a }`, so the low half is the first 8 bytes.
    let b = u64::from_le_bytes([
        tweak[0], tweak[1], tweak[2], tweak[3], tweak[4], tweak[5], tweak[6], tweak[7],
    ]);
    let a = u64::from_le_bytes([
        tweak[8], tweak[9], tweak[10], tweak[11], tweak[12], tweak[13], tweak[14], tweak[15],
    ]);
    let mask = (((a as i64) >> 63) as u64) & 0x87;
    tweak[..8].copy_from_slice(&((b << 1) ^ mask).to_le_bytes());
    tweak[8..].copy_from_slice(&((a << 1) | (b >> 63)).to_le_bytes());
}

fn xor_block(dst: &mut [u8], src: &[u8], tweak: &[u8; AES_BLOCK_SIZE]) {
    for i in 0..AES_BLOCK_SIZE {
        dst[i] = src[i] ^ tweak[i];
    }
}

fn crypt_nocts(
    dst: &mut [u8],
    src: &[u8],
    len: usize,
    tweak: &mut [u8; AES_BLOCK_SIZE],
    key: &AesXtsKey,
    cont: bool,
    enc: bool,
) {
    let mut t = *tweak;
    if !cont {
        let input = t;
        aes_encrypt(&key.tweak_key, &mut t, &input);
    }
    let mut offset = 0;
    while offset < len {
        let mut block = [0u8; AES_BLOCK_SIZE];
        xor_block(&mut block, &src[offset..offset + AES_BLOCK_SIZE], &t);
        let mut out = [0u8; AES_BLOCK_SIZE];
        if enc {
            aes_encrypt(&key.main_key.enc, &mut out, &block);
        } else {
            aes_decrypt(&key.main_key, &mut out, &block);
        }
        xor_block(&mut dst[offset..offset + AES_BLOCK_SIZE], &out, &t);
        gf128mul_x_ble(&mut t);
        offset += AES_BLOCK_SIZE;
    }
    *tweak = t;
    memzero_explicit(&mut t);
}

fn crypt_nocts_in_place(
    buf: &mut [u8],
    len: usize,
    tweak: &mut [u8; AES_BLOCK_SIZE],
    key: &AesXtsKey,
    cont: bool,
    enc: bool,
) {
    let mut t = *tweak;
    if !cont {
        let input = t;
        aes_encrypt(&key.tweak_key, &mut t, &input);
    }
    let mut offset = 0;
    while offset < len {
        let mut src_block = [0u8; AES_BLOCK_SIZE];
        src_block.copy_from_slice(&buf[offset..offset + AES_BLOCK_SIZE]);
        let mut block = [0u8; AES_BLOCK_SIZE];
        xor_block(&mut block, &src_block, &t);
        let mut out = [0u8; AES_BLOCK_SIZE];
        if enc {
            aes_encrypt(&key.main_key.enc, &mut out, &block);
        } else {
            aes_decrypt(&key.main_key, &mut out, &block);
        }
        xor_block(&mut buf[offset..offset + AES_BLOCK_SIZE], &out, &t);
        gf128mul_x_ble(&mut t);
        offset += AES_BLOCK_SIZE;
    }
    *tweak = t;
    memzero_explicit(&mut t);
}

fn encrypt_cts(
    dst: &mut [u8],
    src: &[u8],
    len: usize,
    tweak: &mut [u8; AES_BLOCK_SIZE],
    key: &AesXtsKey,
    cont: bool,
) {
    let partial_len = len % AES_BLOCK_SIZE;
    let nocts_len = len - partial_len;
    let mut partial = [0u8; AES_BLOCK_SIZE];
    partial[..partial_len].copy_from_slice(&src[nocts_len..len]);

    crypt_nocts(dst, src, nocts_len, tweak, key, cont, true);

    let last = nocts_len - AES_BLOCK_SIZE;
    let mut stolen = [0u8; AES_BLOCK_SIZE];
    stolen.copy_from_slice(&dst[last..nocts_len]);
    dst[nocts_len..len].copy_from_slice(&stolen[..partial_len]);
    dst[last..last + partial_len].copy_from_slice(&partial[..partial_len]);
    dst[last + partial_len..last + AES_BLOCK_SIZE]
        .copy_from_slice(&stolen[partial_len..AES_BLOCK_SIZE]);

    let mut block = [0u8; AES_BLOCK_SIZE];
    xor_block(&mut block, &dst[last..nocts_len], tweak);
    let mut out = [0u8; AES_BLOCK_SIZE];
    aes_encrypt(&key.main_key.enc, &mut out, &block);
    xor_block(&mut dst[last..nocts_len], &out, tweak);
    memzero_explicit(&mut partial);
}

fn decrypt_cts(
    dst: &mut [u8],
    src: &[u8],
    len: usize,
    tweak: &mut [u8; AES_BLOCK_SIZE],
    key: &AesXtsKey,
    cont: bool,
) {
    let partial_len = len % AES_BLOCK_SIZE;
    let nocts_len = (len - partial_len) - AES_BLOCK_SIZE;
    let mut partial = [0u8; AES_BLOCK_SIZE];
    partial[..partial_len].copy_from_slice(&src[len - partial_len..len]);
    let mut last_ct = [0u8; AES_BLOCK_SIZE];
    last_ct.copy_from_slice(&src[nocts_len..nocts_len + AES_BLOCK_SIZE]);

    if nocts_len != 0 {
        crypt_nocts(dst, src, nocts_len, tweak, key, cont, false);
    } else if !cont {
        let input = *tweak;
        aes_encrypt(&key.tweak_key, tweak, &input);
    }

    let mut next = *tweak;
    gf128mul_x_ble(&mut next);
    let mut block = [0u8; AES_BLOCK_SIZE];
    xor_block(&mut block, &last_ct, &next);
    let mut out = [0u8; AES_BLOCK_SIZE];
    aes_decrypt(&key.main_key, &mut out, &block);
    xor_block(&mut dst[nocts_len..nocts_len + AES_BLOCK_SIZE], &out, &next);

    let mut stolen = [0u8; AES_BLOCK_SIZE];
    stolen.copy_from_slice(&dst[nocts_len..nocts_len + AES_BLOCK_SIZE]);
    dst[nocts_len + AES_BLOCK_SIZE..len].copy_from_slice(&stolen[..partial_len]);
    dst[nocts_len..nocts_len + partial_len].copy_from_slice(&partial[..partial_len]);
    dst[nocts_len + partial_len..nocts_len + AES_BLOCK_SIZE]
        .copy_from_slice(&stolen[partial_len..AES_BLOCK_SIZE]);

    xor_block(
        &mut block,
        &dst[nocts_len..nocts_len + AES_BLOCK_SIZE],
        tweak,
    );
    aes_decrypt(&key.main_key, &mut out, &block);
    xor_block(&mut dst[nocts_len..nocts_len + AES_BLOCK_SIZE], &out, tweak);
    memzero_explicit(&mut next);
    memzero_explicit(&mut partial);
}

/// Linux `aes_xts_encrypt`.
pub fn aes_xts_encrypt(
    dst: &mut [u8],
    src: &[u8],
    tweak: &mut [u8; AES_BLOCK_SIZE],
    key: &AesXtsKey,
    cont: bool,
) {
    let len = dst.len().min(src.len());
    if len < AES_BLOCK_SIZE {
        return;
    }
    if !len.is_multiple_of(AES_BLOCK_SIZE) {
        encrypt_cts(dst, src, len, tweak, key, cont);
        return;
    }
    crypt_nocts(dst, src, len, tweak, key, cont, true);
}

/// Linux `aes_xts_decrypt`.
pub fn aes_xts_decrypt(
    dst: &mut [u8],
    src: &[u8],
    tweak: &mut [u8; AES_BLOCK_SIZE],
    key: &AesXtsKey,
    cont: bool,
) {
    let len = dst.len().min(src.len());
    if len < AES_BLOCK_SIZE {
        return;
    }
    if !len.is_multiple_of(AES_BLOCK_SIZE) {
        decrypt_cts(dst, src, len, tweak, key, cont);
        return;
    }
    crypt_nocts(dst, src, len, tweak, key, cont, false);
}

/// In-place Linux `aes_xts_encrypt`.
pub fn aes_xts_encrypt_in_place(
    buf: &mut [u8],
    tweak: &mut [u8; AES_BLOCK_SIZE],
    key: &AesXtsKey,
    cont: bool,
) {
    let len = buf.len();
    if len < AES_BLOCK_SIZE {
        return;
    }
    if !len.is_multiple_of(AES_BLOCK_SIZE) {
        let partial_len = len % AES_BLOCK_SIZE;
        let nocts_len = len - partial_len;
        let mut partial = [0u8; AES_BLOCK_SIZE];
        partial[..partial_len].copy_from_slice(&buf[nocts_len..len]);
        crypt_nocts_in_place(buf, nocts_len, tweak, key, cont, true);
        let last = nocts_len - AES_BLOCK_SIZE;
        let mut stolen = [0u8; AES_BLOCK_SIZE];
        stolen.copy_from_slice(&buf[last..nocts_len]);
        buf[nocts_len..len].copy_from_slice(&stolen[..partial_len]);
        buf[last..last + partial_len].copy_from_slice(&partial[..partial_len]);
        buf[last + partial_len..last + AES_BLOCK_SIZE]
            .copy_from_slice(&stolen[partial_len..AES_BLOCK_SIZE]);
        let mut block = [0u8; AES_BLOCK_SIZE];
        xor_block(&mut block, &buf[last..nocts_len], tweak);
        let mut out = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(&key.main_key.enc, &mut out, &block);
        xor_block(&mut buf[last..nocts_len], &out, tweak);
        memzero_explicit(&mut partial);
        memzero_explicit(&mut stolen);
        memzero_explicit(&mut block);
        memzero_explicit(&mut out);
        return;
    }
    crypt_nocts_in_place(buf, len, tweak, key, cont, true);
}

/// In-place Linux `aes_xts_decrypt`.
pub fn aes_xts_decrypt_in_place(
    buf: &mut [u8],
    tweak: &mut [u8; AES_BLOCK_SIZE],
    key: &AesXtsKey,
    cont: bool,
) {
    let len = buf.len();
    if len < AES_BLOCK_SIZE {
        return;
    }
    if !len.is_multiple_of(AES_BLOCK_SIZE) {
        let partial_len = len % AES_BLOCK_SIZE;
        let nocts_len = (len - partial_len) - AES_BLOCK_SIZE;
        let mut partial = [0u8; AES_BLOCK_SIZE];
        partial[..partial_len].copy_from_slice(&buf[len - partial_len..len]);
        let mut last_ct = [0u8; AES_BLOCK_SIZE];
        last_ct.copy_from_slice(&buf[nocts_len..nocts_len + AES_BLOCK_SIZE]);

        if nocts_len != 0 {
            crypt_nocts_in_place(buf, nocts_len, tweak, key, cont, false);
        } else if !cont {
            let input = *tweak;
            aes_encrypt(&key.tweak_key, tweak, &input);
        }

        let mut next = *tweak;
        gf128mul_x_ble(&mut next);
        let mut block = [0u8; AES_BLOCK_SIZE];
        xor_block(&mut block, &last_ct, &next);
        let mut out = [0u8; AES_BLOCK_SIZE];
        aes_decrypt(&key.main_key, &mut out, &block);
        xor_block(&mut buf[nocts_len..nocts_len + AES_BLOCK_SIZE], &out, &next);

        let mut stolen = [0u8; AES_BLOCK_SIZE];
        stolen.copy_from_slice(&buf[nocts_len..nocts_len + AES_BLOCK_SIZE]);
        buf[nocts_len + AES_BLOCK_SIZE..len].copy_from_slice(&stolen[..partial_len]);
        buf[nocts_len..nocts_len + partial_len].copy_from_slice(&partial[..partial_len]);
        buf[nocts_len + partial_len..nocts_len + AES_BLOCK_SIZE]
            .copy_from_slice(&stolen[partial_len..AES_BLOCK_SIZE]);

        xor_block(
            &mut block,
            &buf[nocts_len..nocts_len + AES_BLOCK_SIZE],
            tweak,
        );
        aes_decrypt(&key.main_key, &mut out, &block);
        xor_block(&mut buf[nocts_len..nocts_len + AES_BLOCK_SIZE], &out, tweak);

        memzero_explicit(&mut next);
        memzero_explicit(&mut partial);
        memzero_explicit(&mut last_ct);
        memzero_explicit(&mut stolen);
        memzero_explicit(&mut block);
        memzero_explicit(&mut out);
        return;
    }
    crypt_nocts_in_place(buf, len, tweak, key, cont, false);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq256() -> [u8; 256] {
        let mut out = [0u8; 256];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = i as u8;
        }
        out
    }

    #[test]
    fn aes_xts_matches_linux_kunit_ieee1619() {
        let mut key = AesXtsKey::new();

        let key1 = [0u8; 32];
        let tweak1 = [0u8; 16];
        let ptext1 = [0u8; 32];
        let ctext1 = [
            0x91, 0x7c, 0xf6, 0x9e, 0xbd, 0x68, 0xb2, 0xec, 0x9b, 0x9f, 0xe9, 0xa3, 0xea, 0xdd,
            0xa6, 0x92, 0xcd, 0x43, 0xd2, 0xf5, 0x95, 0x98, 0xed, 0x85, 0x8c, 0x02, 0xc2, 0x65,
            0x2f, 0xbf, 0x92, 0x2e,
        ];
        let next1 = [
            0x98, 0xa5, 0x2f, 0x51, 0xbf, 0x2b, 0xb2, 0xec, 0x20, 0x32, 0xe9, 0x67, 0x29, 0xd3,
            0xac, 0xb8,
        ];
        aes_xts_preparekey(&mut key, &key1, 0).unwrap();
        let mut tweak = tweak1;
        let mut ctext = [0u8; 32];
        aes_xts_encrypt(&mut ctext, &ptext1, &mut tweak, &key, false);
        assert_eq!(ctext, ctext1);
        assert_eq!(tweak, next1);
        tweak = tweak1;
        let mut ptext = [0u8; 32];
        aes_xts_decrypt(&mut ptext, &ctext, &mut tweak, &key, false);
        assert_eq!(ptext, ptext1);

        let key2 = [
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
            0x22, 0x22, 0x22, 0x22,
        ];
        let tweak2 = [
            0x33, 0x33, 0x33, 0x33, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let ptext2 = [0x44u8; 32];
        let ctext2 = [
            0xc4, 0x54, 0x18, 0x5e, 0x6a, 0x16, 0x93, 0x6e, 0x39, 0x33, 0x40, 0x38, 0xac, 0xef,
            0x83, 0x8b, 0xfb, 0x18, 0x6f, 0xff, 0x74, 0x80, 0xad, 0xc4, 0x28, 0x93, 0x82, 0xec,
            0xd6, 0xd3, 0x94, 0xf0,
        ];
        let next2 = [
            0xf2, 0x01, 0xee, 0x34, 0x37, 0xfc, 0x49, 0xcf, 0xd6, 0x61, 0x05, 0x7d, 0x66, 0x55,
            0x37, 0x9b,
        ];
        aes_xts_preparekey(&mut key, &key2, 0).unwrap();
        tweak = tweak2;
        aes_xts_encrypt(&mut ctext, &ptext2, &mut tweak, &key, false);
        assert_eq!(ctext, ctext2);
        assert_eq!(tweak, next2);

        let key10 = [
            0x27, 0x18, 0x28, 0x18, 0x28, 0x45, 0x90, 0x45, 0x23, 0x53, 0x60, 0x28, 0x74, 0x71,
            0x35, 0x26, 0x62, 0x49, 0x77, 0x57, 0x24, 0x70, 0x93, 0x69, 0x99, 0x59, 0x57, 0x49,
            0x66, 0x96, 0x76, 0x27, 0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93, 0x23, 0x84,
            0x62, 0x64, 0x33, 0x83, 0x27, 0x95, 0x02, 0x88, 0x41, 0x97, 0x16, 0x93, 0x99, 0x37,
            0x51, 0x05, 0x82, 0x09, 0x74, 0x94, 0x45, 0x92,
        ];
        let tweak10 = [
            0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let mut ptext10 = [0u8; 512];
        ptext10[..256].copy_from_slice(&seq256());
        ptext10[256..].copy_from_slice(&seq256());
        let ctext10 = [
            0x1c, 0x3b, 0x3a, 0x10, 0x2f, 0x77, 0x03, 0x86, 0xe4, 0x83, 0x6c, 0x99, 0xe3, 0x70,
            0xcf, 0x9b, 0xea, 0x00, 0x80, 0x3f, 0x5e, 0x48, 0x23, 0x57, 0xa4, 0xae, 0x12, 0xd4,
            0x14, 0xa3, 0xe6, 0x3b, 0x5d, 0x31, 0xe2, 0x76, 0xf8, 0xfe, 0x4a, 0x8d, 0x66, 0xb3,
            0x17, 0xf9, 0xac, 0x68, 0x3f, 0x44, 0x68, 0x0a, 0x86, 0xac, 0x35, 0xad, 0xfc, 0x33,
            0x45, 0xbe, 0xfe, 0xcb, 0x4b, 0xb1, 0x88, 0xfd, 0x57, 0x76, 0x92, 0x6c, 0x49, 0xa3,
            0x09, 0x5e, 0xb1, 0x08, 0xfd, 0x10, 0x98, 0xba, 0xec, 0x70, 0xaa, 0xa6, 0x69, 0x99,
            0xa7, 0x2a, 0x82, 0xf2, 0x7d, 0x84, 0x8b, 0x21, 0xd4, 0xa7, 0x41, 0xb0, 0xc5, 0xcd,
            0x4d, 0x5f, 0xff, 0x9d, 0xac, 0x89, 0xae, 0xba, 0x12, 0x29, 0x61, 0xd0, 0x3a, 0x75,
            0x71, 0x23, 0xe9, 0x87, 0x0f, 0x8a, 0xcf, 0x10, 0x00, 0x02, 0x08, 0x87, 0x89, 0x14,
            0x29, 0xca, 0x2a, 0x3e, 0x7a, 0x7d, 0x7d, 0xf7, 0xb1, 0x03, 0x55, 0x16, 0x5c, 0x8b,
            0x9a, 0x6d, 0x0a, 0x7d, 0xe8, 0xb0, 0x62, 0xc4, 0x50, 0x0d, 0xc4, 0xcd, 0x12, 0x0c,
            0x0f, 0x74, 0x18, 0xda, 0xe3, 0xd0, 0xb5, 0x78, 0x1c, 0x34, 0x80, 0x3f, 0xa7, 0x54,
            0x21, 0xc7, 0x90, 0xdf, 0xe1, 0xde, 0x18, 0x34, 0xf2, 0x80, 0xd7, 0x66, 0x7b, 0x32,
            0x7f, 0x6c, 0x8c, 0xd7, 0x55, 0x7e, 0x12, 0xac, 0x3a, 0x0f, 0x93, 0xec, 0x05, 0xc5,
            0x2e, 0x04, 0x93, 0xef, 0x31, 0xa1, 0x2d, 0x3d, 0x92, 0x60, 0xf7, 0x9a, 0x28, 0x9d,
            0x6a, 0x37, 0x9b, 0xc7, 0x0c, 0x50, 0x84, 0x14, 0x73, 0xd1, 0xa8, 0xcc, 0x81, 0xec,
            0x58, 0x3e, 0x96, 0x45, 0xe0, 0x7b, 0x8d, 0x96, 0x70, 0x65, 0x5b, 0xa5, 0xbb, 0xcf,
            0xec, 0xc6, 0xdc, 0x39, 0x66, 0x38, 0x0a, 0xd8, 0xfe, 0xcb, 0x17, 0xb6, 0xba, 0x02,
            0x46, 0x9a, 0x02, 0x0a, 0x84, 0xe1, 0x8e, 0x8f, 0x84, 0x25, 0x20, 0x70, 0xc1, 0x3e,
            0x9f, 0x1f, 0x28, 0x9b, 0xe5, 0x4f, 0xbc, 0x48, 0x14, 0x57, 0x77, 0x8f, 0x61, 0x60,
            0x15, 0xe1, 0x32, 0x7a, 0x02, 0xb1, 0x40, 0xf1, 0x50, 0x5e, 0xb3, 0x09, 0x32, 0x6d,
            0x68, 0x37, 0x8f, 0x83, 0x74, 0x59, 0x5c, 0x84, 0x9d, 0x84, 0xf4, 0xc3, 0x33, 0xec,
            0x44, 0x23, 0x88, 0x51, 0x43, 0xcb, 0x47, 0xbd, 0x71, 0xc5, 0xed, 0xae, 0x9b, 0xe6,
            0x9a, 0x2f, 0xfe, 0xce, 0xb1, 0xbe, 0xc9, 0xde, 0x24, 0x4f, 0xbe, 0x15, 0x99, 0x2b,
            0x11, 0xb7, 0x7c, 0x04, 0x0f, 0x12, 0xbd, 0x8f, 0x6a, 0x97, 0x5a, 0x44, 0xa0, 0xf9,
            0x0c, 0x29, 0xa9, 0xab, 0xc3, 0xd4, 0xd8, 0x93, 0x92, 0x72, 0x84, 0xc5, 0x87, 0x54,
            0xcc, 0xe2, 0x94, 0x52, 0x9f, 0x86, 0x14, 0xdc, 0xd2, 0xab, 0xa9, 0x91, 0x92, 0x5f,
            0xed, 0xc4, 0xae, 0x74, 0xff, 0xac, 0x6e, 0x33, 0x3b, 0x93, 0xeb, 0x4a, 0xff, 0x04,
            0x79, 0xda, 0x9a, 0x41, 0x0e, 0x44, 0x50, 0xe0, 0xdd, 0x7a, 0xe4, 0xc6, 0xe2, 0x91,
            0x09, 0x00, 0x57, 0x5d, 0xa4, 0x01, 0xfc, 0x07, 0x05, 0x9f, 0x64, 0x5e, 0x8b, 0x7e,
            0x9b, 0xfd, 0xef, 0x33, 0x94, 0x30, 0x54, 0xff, 0x84, 0x01, 0x14, 0x93, 0xc2, 0x7b,
            0x34, 0x29, 0xea, 0xed, 0xb4, 0xed, 0x53, 0x76, 0x44, 0x1a, 0x77, 0xed, 0x43, 0x85,
            0x1a, 0xd7, 0x7f, 0x16, 0xf5, 0x41, 0xdf, 0xd2, 0x69, 0xd5, 0x0d, 0x6a, 0x5f, 0x14,
            0xfb, 0x0a, 0xab, 0x1c, 0xbb, 0x4c, 0x15, 0x50, 0xbe, 0x97, 0xf7, 0xab, 0x40, 0x66,
            0x19, 0x3c, 0x4c, 0xaa, 0x77, 0x3d, 0xad, 0x38, 0x01, 0x4b, 0xd2, 0x09, 0x2f, 0xa7,
            0x55, 0xc8, 0x24, 0xbb, 0x5e, 0x54, 0xc4, 0xf3, 0x6f, 0xfd, 0xa9, 0xfc, 0xea, 0x70,
            0xb9, 0xc6, 0xe6, 0x93, 0xe1, 0x48, 0xc1, 0x51,
        ];
        let next10 = [
            0xd7, 0xcf, 0x75, 0x24, 0x5c, 0x26, 0x75, 0x77, 0xa9, 0x0c, 0xaa, 0xd6, 0xae, 0x98,
            0x8e, 0x22,
        ];
        aes_xts_preparekey(&mut key, &key10, 0).unwrap();
        tweak = tweak10;
        let mut out10 = [0u8; 512];
        aes_xts_encrypt(&mut out10, &ptext10, &mut tweak, &key, false);
        assert_eq!(out10, ctext10);
        assert_eq!(tweak, next10);
        tweak = tweak10;
        aes_xts_decrypt(&mut ptext10, &out10, &mut tweak, &key, false);
        let mut expect10 = [0u8; 512];
        expect10[..256].copy_from_slice(&seq256());
        expect10[256..].copy_from_slice(&seq256());
        assert_eq!(ptext10, expect10);

        let key15 = [
            0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2,
            0xf1, 0xf0, 0xbf, 0xbe, 0xbd, 0xbc, 0xbb, 0xba, 0xb9, 0xb8, 0xb7, 0xb6, 0xb5, 0xb4,
            0xb3, 0xb2, 0xb1, 0xb0,
        ];
        let tweak15 = [
            0x9a, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let ptext15 = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12,
        ];
        aes_xts_preparekey(&mut key, &key15, 0).unwrap();
        for (len, expected) in [
            (
                17usize,
                &[
                    0x6c, 0x16, 0x25, 0xdb, 0x46, 0x71, 0x52, 0x2d, 0x3d, 0x75, 0x99, 0x60, 0x1d,
                    0xe7, 0xca, 0x09, 0xed,
                ][..],
            ),
            (
                18,
                &[
                    0xd0, 0x69, 0x44, 0x4b, 0x7a, 0x7e, 0x0c, 0xab, 0x09, 0xe2, 0x44, 0x47, 0xd2,
                    0x4d, 0xeb, 0x1f, 0xed, 0xbf,
                ][..],
            ),
            (
                19,
                &[
                    0xe5, 0xdf, 0x13, 0x51, 0xc0, 0x54, 0x4b, 0xa1, 0x35, 0x0b, 0x33, 0x63, 0xcd,
                    0x8e, 0xf4, 0xbe, 0xed, 0xbf, 0x9d,
                ][..],
            ),
        ] {
            tweak = tweak15;
            let mut cts = [0u8; 19];
            aes_xts_encrypt(&mut cts[..len], &ptext15[..len], &mut tweak, &key, false);
            assert_eq!(&cts[..len], expected);
            tweak = tweak15;
            let mut plain = [0u8; 19];
            aes_xts_decrypt(&mut plain[..len], &cts[..len], &mut tweak, &key, false);
            assert_eq!(&plain[..len], &ptext15[..len]);
        }
    }

    #[test]
    fn aes_xts_weak_keys_fips_and_incremental() {
        let mut key = AesXtsKey::new();
        let weak = [0x5au8; 32];
        assert_eq!(
            aes_xts_preparekey(&mut key, &weak, XTS_FORBID_WEAK_KEYS),
            Err(Errno::Inval)
        );
        assert_eq!(key.main_key.enc.len, 0);
        assert_eq!(key.tweak_key.len, 0);
        aes_xts_preparekey(&mut key, &weak, 0).unwrap();

        let fips_key = [
            0x6b, 0x65, 0x79, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x6b, 0x65, 0x79, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        let fips_iv = *b"fips test iv\0\0\0\0";
        let fips_data = *b"fips test data\0\0";
        let fips_ctext = [
            0xd4, 0x51, 0x7f, 0x01, 0x14, 0x91, 0x16, 0x29, 0x26, 0xbe, 0xec, 0x9b, 0x90, 0xed,
            0x59, 0x30,
        ];
        aes_xts_preparekey(&mut key, &fips_key, 0).unwrap();
        let mut tweak = fips_iv;
        let mut out = [0u8; 16];
        aes_xts_encrypt(&mut out, &fips_data, &mut tweak, &key, false);
        assert_eq!(out, fips_ctext);
        tweak = fips_iv;
        let ctext = out;
        aes_xts_decrypt(&mut out, &ctext, &mut tweak, &key, false);
        assert_eq!(out, fips_data);

        let key2 = [
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
            0x22, 0x22, 0x22, 0x22,
        ];
        let tweak2 = [
            0x33, 0x33, 0x33, 0x33, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let ptext2 = [0x44u8; 32];
        aes_xts_preparekey(&mut key, &key2, 0).unwrap();
        tweak = tweak2;
        let mut oneshot = [0u8; 32];
        aes_xts_encrypt(&mut oneshot, &ptext2, &mut tweak, &key, false);
        tweak = tweak2;
        let mut streamed = [0u8; 32];
        aes_xts_encrypt(&mut streamed[..16], &ptext2[..16], &mut tweak, &key, false);
        aes_xts_encrypt(&mut streamed[16..], &ptext2[16..], &mut tweak, &key, true);
        assert_eq!(streamed, oneshot);
    }

    #[test]
    fn aes_xts_decrypt_in_place_handles_cts_over_64_bytes() {
        let raw_key = [
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
            0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c,
            0x2d, 0x2e, 0x2f, 0x30,
        ];
        let iv = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        let mut key = AesXtsKey::new();
        aes_xts_preparekey(&mut key, &raw_key, XTS_FORBID_WEAK_KEYS).unwrap();
        let plain_all = seq256();
        for len in [17usize, 33, 63, 65, 79, 81, 100, 127, 255] {
            let mut ct_ref = [0u8; 256];
            let mut tweak = iv;
            aes_xts_encrypt(
                &mut ct_ref[..len],
                &plain_all[..len],
                &mut tweak,
                &key,
                false,
            );

            let mut buf = [0u8; 256];
            buf[..len].copy_from_slice(&plain_all[..len]);
            tweak = iv;
            aes_xts_encrypt_in_place(&mut buf[..len], &mut tweak, &key, false);
            assert_eq!(&buf[..len], &ct_ref[..len], "encrypt in place len={len}");

            tweak = iv;
            aes_xts_decrypt_in_place(&mut buf[..len], &mut tweak, &key, false);
            assert_eq!(&buf[..len], &plain_all[..len], "decrypt in place len={len}");
        }
    }
}
