// SPDX-License-Identifier: GPL-2.0
//! AES-CBC and AES-CBC-CTS matching Linux `lib/crypto/aes.c`.
//!
//! CBC length is rounded down to a multiple of 16. The IV is updated to the
//! last ciphertext block. CBC-CTS is the CS3 variant and needs at least 16
//! bytes.

use crate::aes::{AES_BLOCK_SIZE, AesEnckey, AesKey, aes_decrypt, aes_encrypt};
use crate::memneq::memzero_explicit;

fn xor_block(dst: &mut [u8; AES_BLOCK_SIZE], a: &[u8], b: &[u8]) {
    for i in 0..AES_BLOCK_SIZE {
        dst[i] = a[i] ^ b[i];
    }
}

fn block_len(len: usize) -> usize {
    len - (len % AES_BLOCK_SIZE)
}

/// Linux `aes_cbc_encrypt`. Length is rounded down to a multiple of 16.
pub fn aes_cbc_encrypt(dst: &mut [u8], src: &[u8], iv: &mut [u8; AES_BLOCK_SIZE], key: &AesEnckey) {
    let len = block_len(dst.len().min(src.len()));
    if len == 0 {
        return;
    }
    let mut prev = *iv;
    let mut offset = 0;
    while offset < len {
        let mut block = [0u8; AES_BLOCK_SIZE];
        xor_block(&mut block, &src[offset..offset + AES_BLOCK_SIZE], &prev);
        let mut out = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut out, &block);
        dst[offset..offset + AES_BLOCK_SIZE].copy_from_slice(&out);
        prev = out;
        offset += AES_BLOCK_SIZE;
    }
    *iv = prev;
}

/// Linux `aes_cbc_decrypt`. Length is rounded down to a multiple of 16.
pub fn aes_cbc_decrypt(dst: &mut [u8], src: &[u8], iv: &mut [u8; AES_BLOCK_SIZE], key: &AesKey) {
    let len = block_len(dst.len().min(src.len()));
    if len == 0 {
        return;
    }
    let mut next_iv = [0u8; AES_BLOCK_SIZE];
    next_iv.copy_from_slice(&src[len - AES_BLOCK_SIZE..len]);
    let mut offset = len;
    while offset > 0 {
        offset -= AES_BLOCK_SIZE;
        let mut input = [0u8; AES_BLOCK_SIZE];
        input.copy_from_slice(&src[offset..offset + AES_BLOCK_SIZE]);
        let mut plain = [0u8; AES_BLOCK_SIZE];
        aes_decrypt(key, &mut plain, &input);
        let prev = if offset == 0 {
            *iv
        } else {
            let mut prev_ct = [0u8; AES_BLOCK_SIZE];
            prev_ct.copy_from_slice(&src[offset - AES_BLOCK_SIZE..offset]);
            prev_ct
        };
        let mut out = [0u8; AES_BLOCK_SIZE];
        xor_block(&mut out, &plain, &prev);
        dst[offset..offset + AES_BLOCK_SIZE].copy_from_slice(&out);
    }
    *iv = next_iv;
}

/// In-place Linux `aes_cbc_encrypt`.
pub fn aes_cbc_encrypt_in_place(buf: &mut [u8], iv: &mut [u8; AES_BLOCK_SIZE], key: &AesEnckey) {
    let len = block_len(buf.len());
    if len == 0 {
        return;
    }
    let mut prev = *iv;
    let mut offset = 0;
    while offset < len {
        let mut block = [0u8; AES_BLOCK_SIZE];
        xor_block(&mut block, &buf[offset..offset + AES_BLOCK_SIZE], &prev);
        let mut out = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut out, &block);
        buf[offset..offset + AES_BLOCK_SIZE].copy_from_slice(&out);
        prev = out;
        offset += AES_BLOCK_SIZE;
    }
    *iv = prev;
}

/// In-place Linux `aes_cbc_decrypt`.
pub fn aes_cbc_decrypt_in_place(buf: &mut [u8], iv: &mut [u8; AES_BLOCK_SIZE], key: &AesKey) {
    let len = block_len(buf.len());
    if len == 0 {
        return;
    }
    let mut next_iv = [0u8; AES_BLOCK_SIZE];
    next_iv.copy_from_slice(&buf[len - AES_BLOCK_SIZE..len]);
    let mut offset = len;
    while offset > 0 {
        offset -= AES_BLOCK_SIZE;
        let mut input = [0u8; AES_BLOCK_SIZE];
        input.copy_from_slice(&buf[offset..offset + AES_BLOCK_SIZE]);
        let mut plain = [0u8; AES_BLOCK_SIZE];
        aes_decrypt(key, &mut plain, &input);
        let prev = if offset == 0 {
            *iv
        } else {
            let mut prev_ct = [0u8; AES_BLOCK_SIZE];
            prev_ct.copy_from_slice(&buf[offset - AES_BLOCK_SIZE..offset]);
            prev_ct
        };
        let mut out = [0u8; AES_BLOCK_SIZE];
        xor_block(&mut out, &plain, &prev);
        buf[offset..offset + AES_BLOCK_SIZE].copy_from_slice(&out);
    }
    *iv = next_iv;
}

fn cts_len(dst_len: usize, src_len: usize) -> usize {
    dst_len.min(src_len)
}

/// Linux `aes_cbc_cts_encrypt`. Length must be at least 16.
pub fn aes_cbc_cts_encrypt(
    dst: &mut [u8],
    src: &[u8],
    iv: &mut [u8; AES_BLOCK_SIZE],
    key: &AesEnckey,
) {
    let len = cts_len(dst.len(), src.len());
    if len < AES_BLOCK_SIZE {
        return;
    }
    if len == AES_BLOCK_SIZE {
        aes_cbc_encrypt(&mut dst[..len], &src[..len], iv, key);
        return;
    }

    let pn_offset = (len - 1) & !(AES_BLOCK_SIZE - 1);
    let pn_len = len - pn_offset;
    let mut last = [0u8; AES_BLOCK_SIZE];
    last[..pn_len].copy_from_slice(&src[pn_offset..pn_offset + pn_len]);

    aes_cbc_encrypt(&mut dst[..pn_offset], &src[..pn_offset], iv, key);

    let mut tmp = [0u8; AES_BLOCK_SIZE];
    tmp.copy_from_slice(&dst[pn_offset - AES_BLOCK_SIZE..pn_offset]);
    for i in 0..pn_len {
        tmp[i] ^= last[i];
    }
    let mut stolen_head = [0u8; AES_BLOCK_SIZE];
    stolen_head.copy_from_slice(&dst[pn_offset - AES_BLOCK_SIZE..pn_offset]);
    dst[pn_offset..pn_offset + pn_len].copy_from_slice(&stolen_head[..pn_len]);
    let mut stolen = [0u8; AES_BLOCK_SIZE];
    aes_encrypt(key, &mut stolen, &tmp);
    dst[pn_offset - AES_BLOCK_SIZE..pn_offset].copy_from_slice(&stolen);
    memzero_explicit(&mut tmp);
}

/// Linux `aes_cbc_cts_decrypt`. Length must be at least 16.
pub fn aes_cbc_cts_decrypt(
    dst: &mut [u8],
    src: &[u8],
    iv: &mut [u8; AES_BLOCK_SIZE],
    key: &AesKey,
) {
    let len = cts_len(dst.len(), src.len());
    if len < AES_BLOCK_SIZE {
        return;
    }
    if len == AES_BLOCK_SIZE {
        aes_cbc_decrypt(&mut dst[..len], &src[..len], iv, key);
        return;
    }

    let pn_offset = (len - 1) & !(AES_BLOCK_SIZE - 1);
    let pn_len = len - pn_offset;
    let mut last = [0u8; AES_BLOCK_SIZE];
    last[..pn_len].copy_from_slice(&src[pn_offset..pn_offset + pn_len]);
    let mut stolen = [0u8; AES_BLOCK_SIZE];
    stolen.copy_from_slice(&src[pn_offset - AES_BLOCK_SIZE..pn_offset]);

    if pn_offset > AES_BLOCK_SIZE {
        aes_cbc_decrypt(
            &mut dst[..pn_offset - AES_BLOCK_SIZE],
            &src[..pn_offset - AES_BLOCK_SIZE],
            iv,
            key,
        );
    }

    let mut pad = [0u8; AES_BLOCK_SIZE];
    aes_decrypt(key, &mut pad, &stolen);
    for i in 0..pn_len {
        dst[pn_offset + i] = last[i] ^ pad[i];
        pad[i] ^= dst[pn_offset + i];
    }
    let recovered = pad;
    aes_decrypt(key, &mut pad, &recovered);
    for i in 0..AES_BLOCK_SIZE {
        dst[pn_offset - AES_BLOCK_SIZE + i] = pad[i] ^ iv[i];
    }
}

/// In-place Linux `aes_cbc_cts_encrypt`.
pub fn aes_cbc_cts_encrypt_in_place(
    buf: &mut [u8],
    iv: &mut [u8; AES_BLOCK_SIZE],
    key: &AesEnckey,
) {
    let len = buf.len();
    if len < AES_BLOCK_SIZE {
        return;
    }
    if len == AES_BLOCK_SIZE {
        aes_cbc_encrypt_in_place(buf, iv, key);
        return;
    }
    let pn_offset = (len - 1) & !(AES_BLOCK_SIZE - 1);
    let pn_len = len - pn_offset;
    let mut last = [0u8; AES_BLOCK_SIZE];
    last[..pn_len].copy_from_slice(&buf[pn_offset..pn_offset + pn_len]);
    aes_cbc_encrypt_in_place(&mut buf[..pn_offset], iv, key);
    let mut tmp = [0u8; AES_BLOCK_SIZE];
    tmp.copy_from_slice(&buf[pn_offset - AES_BLOCK_SIZE..pn_offset]);
    for i in 0..pn_len {
        tmp[i] ^= last[i];
    }
    let mut stolen_head = [0u8; AES_BLOCK_SIZE];
    stolen_head.copy_from_slice(&buf[pn_offset - AES_BLOCK_SIZE..pn_offset]);
    buf[pn_offset..pn_offset + pn_len].copy_from_slice(&stolen_head[..pn_len]);
    let mut stolen = [0u8; AES_BLOCK_SIZE];
    aes_encrypt(key, &mut stolen, &tmp);
    buf[pn_offset - AES_BLOCK_SIZE..pn_offset].copy_from_slice(&stolen);
    memzero_explicit(&mut tmp);
}

/// In-place Linux `aes_cbc_cts_decrypt`.
pub fn aes_cbc_cts_decrypt_in_place(buf: &mut [u8], iv: &mut [u8; AES_BLOCK_SIZE], key: &AesKey) {
    let len = buf.len();
    if len < AES_BLOCK_SIZE {
        return;
    }
    if len == AES_BLOCK_SIZE {
        aes_cbc_decrypt_in_place(buf, iv, key);
        return;
    }
    let pn_offset = (len - 1) & !(AES_BLOCK_SIZE - 1);
    let pn_len = len - pn_offset;
    let mut last = [0u8; AES_BLOCK_SIZE];
    last[..pn_len].copy_from_slice(&buf[pn_offset..pn_offset + pn_len]);
    let mut stolen = [0u8; AES_BLOCK_SIZE];
    stolen.copy_from_slice(&buf[pn_offset - AES_BLOCK_SIZE..pn_offset]);
    if pn_offset > AES_BLOCK_SIZE {
        aes_cbc_decrypt_in_place(&mut buf[..pn_offset - AES_BLOCK_SIZE], iv, key);
    }
    let mut pad = [0u8; AES_BLOCK_SIZE];
    aes_decrypt(key, &mut pad, &stolen);
    for i in 0..pn_len {
        buf[pn_offset + i] = last[i] ^ pad[i];
        pad[i] ^= buf[pn_offset + i];
    }
    let recovered = pad;
    aes_decrypt(key, &mut pad, &recovered);
    for i in 0..AES_BLOCK_SIZE {
        buf[pn_offset - AES_BLOCK_SIZE + i] = pad[i] ^ iv[i];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::{aes_prepareenckey, aes_preparekey};

    const KEY128: [u8; 16] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];
    const KEY192: [u8; 24] = [
        0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79,
        0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
    ];
    const KEY256: [u8; 32] = [
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77,
        0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14,
        0xdf, 0xf4,
    ];
    const IV: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const PTEXT: [u8; 64] = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17,
        0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
        0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a,
        0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b,
        0xe6, 0x6c, 0x37, 0x10,
    ];
    const CTEXT128: [u8; 64] = [
        0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19,
        0x7d, 0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76,
        0x78, 0xb2, 0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b, 0x71, 0x16, 0xe6, 0x9e, 0x22,
        0x22, 0x95, 0x16, 0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09, 0x12, 0x0e, 0xca, 0x30,
        0x75, 0x86, 0xe1, 0xa7,
    ];
    const CTEXT192: [u8; 64] = [
        0x4f, 0x02, 0x1d, 0xb2, 0x43, 0xbc, 0x63, 0x3d, 0x71, 0x78, 0x18, 0x3a, 0x9f, 0xa0, 0x71,
        0xe8, 0xb4, 0xd9, 0xad, 0xa9, 0xad, 0x7d, 0xed, 0xf4, 0xe5, 0xe7, 0x38, 0x76, 0x3f, 0x69,
        0x14, 0x5a, 0x57, 0x1b, 0x24, 0x20, 0x12, 0xfb, 0x7a, 0xe0, 0x7f, 0xa9, 0xba, 0xac, 0x3d,
        0xf1, 0x02, 0xe0, 0x08, 0xb0, 0xe2, 0x79, 0x88, 0x59, 0x88, 0x81, 0xd9, 0x20, 0xa9, 0xe6,
        0x4f, 0x56, 0x15, 0xcd,
    ];
    const CTEXT256: [u8; 64] = [
        0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba, 0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b, 0xfb,
        0xd6, 0x9c, 0xfc, 0x4e, 0x96, 0x7e, 0xdb, 0x80, 0x8d, 0x67, 0x9f, 0x77, 0x7b, 0xc6, 0x70,
        0x2c, 0x7d, 0x39, 0xf2, 0x33, 0x69, 0xa9, 0xd9, 0xba, 0xcf, 0xa5, 0x30, 0xe2, 0x63, 0x04,
        0x23, 0x14, 0x61, 0xb2, 0xeb, 0x05, 0xe2, 0xc3, 0x9b, 0xe9, 0xfc, 0xda, 0x6c, 0x19, 0x07,
        0x8c, 0x6a, 0x9d, 0x1b,
    ];

    #[test]
    fn aes_cbc_matches_linux_kunit_sp800_38a() {
        let cases: [(&[u8], &[u8; 64]); 3] = [
            (&KEY128, &CTEXT128),
            (&KEY192, &CTEXT192),
            (&KEY256, &CTEXT256),
        ];
        for (raw, expected) in cases {
            let mut key = AesKey::default();
            let mut enckey = AesEnckey::default();
            aes_preparekey(&mut key, raw).unwrap();
            aes_prepareenckey(&mut enckey, raw).unwrap();

            let mut iv = IV;
            let mut ctext = [0u8; 64];
            aes_cbc_encrypt(&mut ctext, &PTEXT, &mut iv, &enckey);
            assert_eq!(&ctext, expected);
            assert_eq!(&iv, &expected[48..]);

            iv = IV;
            let mut ptext = [0u8; 64];
            aes_cbc_decrypt(&mut ptext, &ctext, &mut iv, &key);
            assert_eq!(ptext, PTEXT);
            assert_eq!(&iv, &expected[48..]);

            iv = IV;
            let mut inplace = PTEXT;
            aes_cbc_encrypt_in_place(&mut inplace, &mut iv, &key.enc);
            assert_eq!(&inplace, expected);
            iv = IV;
            aes_cbc_decrypt_in_place(&mut inplace, &mut iv, &key);
            assert_eq!(inplace, PTEXT);
        }
    }

    #[test]
    fn aes_cbc_incremental_matches_oneshot_and_fips() {
        let mut key = AesKey::default();
        aes_preparekey(&mut key, &KEY128).unwrap();
        let mut iv = IV;
        let mut oneshot = [0u8; 64];
        aes_cbc_encrypt(&mut oneshot, &PTEXT, &mut iv, &key.enc);

        iv = IV;
        let mut streamed = [0u8; 64];
        aes_cbc_encrypt(&mut streamed[..32], &PTEXT[..32], &mut iv, &key.enc);
        aes_cbc_encrypt(&mut streamed[32..], &PTEXT[32..], &mut iv, &key.enc);
        assert_eq!(streamed, oneshot);

        let fips_key = *b"fips test key\0\0\0";
        let fips_iv = *b"fips test iv\0\0\0\0";
        let fips_data = *b"fips test data\0\0";
        let fips_ctext = [
            0xc8, 0x7d, 0x7c, 0x25, 0xba, 0x15, 0xf7, 0xe1, 0x08, 0xa0, 0xd0, 0x7a, 0x20, 0x37,
            0xaf, 0x5e,
        ];
        aes_preparekey(&mut key, &fips_key).unwrap();
        let mut iv = fips_iv;
        let mut out = [0u8; AES_BLOCK_SIZE];
        aes_cbc_encrypt(&mut out, &fips_data, &mut iv, &key.enc);
        assert_eq!(out, fips_ctext);
        iv = fips_iv;
        let ctext = out;
        aes_cbc_decrypt(&mut out, &ctext, &mut iv, &key);
        assert_eq!(out, fips_data);
    }

    #[test]
    fn aes_cbc_empty_leaves_iv_unchanged() {
        let mut key = AesKey::default();
        aes_preparekey(&mut key, &KEY128).unwrap();
        let mut iv = IV;
        let mut dst = [0u8; 0];
        aes_cbc_encrypt(&mut dst, &[], &mut iv, &key.enc);
        assert_eq!(iv, IV);
        aes_cbc_decrypt(&mut dst, &[], &mut iv, &key);
        assert_eq!(iv, IV);
    }

    const RFC3962_KEY: [u8; 16] = *b"chicken teriyaki";
    const RFC3962_IV: [u8; 16] = [0; 16];
    const RFC3962_PTEXT: [u8; 64] =
        *b"I would like the General Gau's Chicken, please, and wonton soup.";

    fn assert_cts_vector(len: usize, expected: &[u8]) {
        let mut key = AesKey::default();
        aes_preparekey(&mut key, &RFC3962_KEY).unwrap();
        let mut iv = RFC3962_IV;
        let mut ctext = [0u8; 64];
        aes_cbc_cts_encrypt(&mut ctext[..len], &RFC3962_PTEXT[..len], &mut iv, &key.enc);
        assert_eq!(&ctext[..len], expected);
        iv = RFC3962_IV;
        let mut ptext = [0u8; 64];
        aes_cbc_cts_decrypt(&mut ptext[..len], &ctext[..len], &mut iv, &key);
        assert_eq!(&ptext[..len], &RFC3962_PTEXT[..len]);

        iv = RFC3962_IV;
        let mut inplace = [0u8; 64];
        inplace[..len].copy_from_slice(&RFC3962_PTEXT[..len]);
        aes_cbc_cts_encrypt_in_place(&mut inplace[..len], &mut iv, &key.enc);
        assert_eq!(&inplace[..len], expected);
        iv = RFC3962_IV;
        aes_cbc_cts_decrypt_in_place(&mut inplace[..len], &mut iv, &key);
        assert_eq!(&inplace[..len], &RFC3962_PTEXT[..len]);
    }

    #[test]
    fn aes_cbc_cts_matches_linux_kunit_rfc3962() {
        assert_cts_vector(
            16,
            &[
                0x97, 0x68, 0x72, 0x68, 0xd6, 0xec, 0xcc, 0xc0, 0xc0, 0x7b, 0x25, 0xe2, 0x5e, 0xcf,
                0xe5, 0x84,
            ],
        );
        assert_cts_vector(
            17,
            &[
                0xc6, 0x35, 0x35, 0x68, 0xf2, 0xbf, 0x8c, 0xb4, 0xd8, 0xa5, 0x80, 0x36, 0x2d, 0xa7,
                0xff, 0x7f, 0x97,
            ],
        );
        assert_cts_vector(
            31,
            &[
                0xfc, 0x00, 0x78, 0x3e, 0x0e, 0xfd, 0xb2, 0xc1, 0xd4, 0x45, 0xd4, 0xc8, 0xef, 0xf7,
                0xed, 0x22, 0x97, 0x68, 0x72, 0x68, 0xd6, 0xec, 0xcc, 0xc0, 0xc0, 0x7b, 0x25, 0xe2,
                0x5e, 0xcf, 0xe5,
            ],
        );
        assert_cts_vector(
            32,
            &[
                0x39, 0x31, 0x25, 0x23, 0xa7, 0x86, 0x62, 0xd5, 0xbe, 0x7f, 0xcb, 0xcc, 0x98, 0xeb,
                0xf5, 0xa8, 0x97, 0x68, 0x72, 0x68, 0xd6, 0xec, 0xcc, 0xc0, 0xc0, 0x7b, 0x25, 0xe2,
                0x5e, 0xcf, 0xe5, 0x84,
            ],
        );
        assert_cts_vector(
            47,
            &[
                0x97, 0x68, 0x72, 0x68, 0xd6, 0xec, 0xcc, 0xc0, 0xc0, 0x7b, 0x25, 0xe2, 0x5e, 0xcf,
                0xe5, 0x84, 0xb3, 0xff, 0xfd, 0x94, 0x0c, 0x16, 0xa1, 0x8c, 0x1b, 0x55, 0x49, 0xd2,
                0xf8, 0x38, 0x02, 0x9e, 0x39, 0x31, 0x25, 0x23, 0xa7, 0x86, 0x62, 0xd5, 0xbe, 0x7f,
                0xcb, 0xcc, 0x98, 0xeb, 0xf5,
            ],
        );
        assert_cts_vector(
            48,
            &[
                0x97, 0x68, 0x72, 0x68, 0xd6, 0xec, 0xcc, 0xc0, 0xc0, 0x7b, 0x25, 0xe2, 0x5e, 0xcf,
                0xe5, 0x84, 0x9d, 0xad, 0x8b, 0xbb, 0x96, 0xc4, 0xcd, 0xc0, 0x3b, 0xc1, 0x03, 0xe1,
                0xa1, 0x94, 0xbb, 0xd8, 0x39, 0x31, 0x25, 0x23, 0xa7, 0x86, 0x62, 0xd5, 0xbe, 0x7f,
                0xcb, 0xcc, 0x98, 0xeb, 0xf5, 0xa8,
            ],
        );
        assert_cts_vector(
            64,
            &[
                0x97, 0x68, 0x72, 0x68, 0xd6, 0xec, 0xcc, 0xc0, 0xc0, 0x7b, 0x25, 0xe2, 0x5e, 0xcf,
                0xe5, 0x84, 0x39, 0x31, 0x25, 0x23, 0xa7, 0x86, 0x62, 0xd5, 0xbe, 0x7f, 0xcb, 0xcc,
                0x98, 0xeb, 0xf5, 0xa8, 0x48, 0x07, 0xef, 0xe8, 0x36, 0xee, 0x89, 0xa5, 0x26, 0x73,
                0x0d, 0xbc, 0x2f, 0x7b, 0xc8, 0x40, 0x9d, 0xad, 0x8b, 0xbb, 0x96, 0xc4, 0xcd, 0xc0,
                0x3b, 0xc1, 0x03, 0xe1, 0xa1, 0x94, 0xbb, 0xd8,
            ],
        );
    }

    #[test]
    fn aes_cbc_cts_matches_fips_and_cbc_reference() {
        let fips_key = *b"fips test key\0\0\0";
        let fips_iv = *b"fips test iv\0\0\0\0";
        let fips_block = *b"fips test data\0\0";
        let mut ptext = [0u8; 32];
        ptext[..16].copy_from_slice(&fips_block);
        ptext[16..].copy_from_slice(&fips_block);
        let fips_ctext = [
            0x36, 0x8e, 0x37, 0xb4, 0x78, 0xe2, 0x88, 0x59, 0xd5, 0xe8, 0x17, 0x65, 0x5c, 0xa1,
            0x25, 0xe6, 0xc8, 0x7d, 0x7c, 0x25, 0xba, 0x15, 0xf7, 0xe1, 0x08, 0xa0, 0xd0, 0x7a,
            0x20, 0x37, 0xaf, 0x5e,
        ];
        let mut key = AesKey::default();
        aes_preparekey(&mut key, &fips_key).unwrap();
        let mut iv = fips_iv;
        let mut out = [0u8; 32];
        aes_cbc_cts_encrypt(&mut out, &ptext, &mut iv, &key.enc);
        assert_eq!(out, fips_ctext);
        iv = fips_iv;
        let ctext = out;
        aes_cbc_cts_decrypt(&mut out, &ctext, &mut iv, &key);
        assert_eq!(out, ptext);

        aes_preparekey(&mut key, &RFC3962_KEY).unwrap();
        for len in [16usize, 17, 31, 32, 47, 48, 64] {
            let padded_len = len.div_ceil(AES_BLOCK_SIZE) * AES_BLOCK_SIZE;
            let mut padded = [0u8; 64];
            padded[..len].copy_from_slice(&RFC3962_PTEXT[..len]);
            let mut iv = RFC3962_IV;
            let mut ref_ct = [0u8; 64];
            aes_cbc_encrypt(
                &mut ref_ct[..padded_len],
                &padded[..padded_len],
                &mut iv,
                &key.enc,
            );
            if padded_len > AES_BLOCK_SIZE {
                let pn_offset = padded_len - AES_BLOCK_SIZE;
                let pn_len = len - pn_offset;
                let mut tmp = [0u8; AES_BLOCK_SIZE];
                tmp.copy_from_slice(&ref_ct[pn_offset - AES_BLOCK_SIZE..pn_offset]);
                ref_ct.copy_within(
                    pn_offset..pn_offset + AES_BLOCK_SIZE,
                    pn_offset - AES_BLOCK_SIZE,
                );
                ref_ct[pn_offset..pn_offset + pn_len].copy_from_slice(&tmp[..pn_len]);
            }
            iv = RFC3962_IV;
            let mut cts = [0u8; 64];
            aes_cbc_cts_encrypt(&mut cts[..len], &RFC3962_PTEXT[..len], &mut iv, &key.enc);
            assert_eq!(&cts[..len], &ref_ct[..len]);
        }
    }
}
