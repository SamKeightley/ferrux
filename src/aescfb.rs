// SPDX-License-Identifier: GPL-2.0
//! AES-CFB matching Linux `lib/crypto/aescfb.c`.
//!
//! CFB uses the AES encrypt key schedule for both directions. A partial final
//! block is allowed. The next feedback block is the previous ciphertext.

use crate::aes::{AES_BLOCK_SIZE, AesEnckey, aes_encrypt};
use crate::memneq::memzero_explicit;

fn xor_keystream(dst: &mut [u8], src: &[u8], ks: &[u8; AES_BLOCK_SIZE]) {
    for ((out, input), key) in dst.iter_mut().zip(src.iter()).zip(ks.iter()) {
        *out = *input ^ *key;
    }
}

/// Linux `aescfb_encrypt`.
pub fn aescfb_encrypt(key: &AesEnckey, dst: &mut [u8], src: &[u8], iv: &[u8; AES_BLOCK_SIZE]) {
    let len = dst.len().min(src.len());
    let mut feedback = *iv;
    let mut offset = 0;
    while offset < len {
        let mut ks = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut ks, &feedback);
        let n = (len - offset).min(AES_BLOCK_SIZE);
        xor_keystream(&mut dst[offset..offset + n], &src[offset..offset + n], &ks);
        if n == AES_BLOCK_SIZE {
            feedback.copy_from_slice(&dst[offset..offset + AES_BLOCK_SIZE]);
        }
        memzero_explicit(&mut ks);
        offset += AES_BLOCK_SIZE;
    }
}

/// Linux `aescfb_decrypt`.
pub fn aescfb_decrypt(key: &AesEnckey, dst: &mut [u8], src: &[u8], iv: &[u8; AES_BLOCK_SIZE]) {
    let len = dst.len().min(src.len());
    let mut ks = [[0u8; AES_BLOCK_SIZE]; 2];
    aes_encrypt(key, &mut ks[0], iv);
    let mut slot = 0usize;
    let mut offset = 0;
    while offset < len {
        if len - offset > AES_BLOCK_SIZE {
            let mut next = [0u8; AES_BLOCK_SIZE];
            next.copy_from_slice(&src[offset..offset + AES_BLOCK_SIZE]);
            aes_encrypt(key, &mut ks[1 - slot], &next);
        }
        let n = (len - offset).min(AES_BLOCK_SIZE);
        xor_keystream(
            &mut dst[offset..offset + n],
            &src[offset..offset + n],
            &ks[slot],
        );
        slot ^= 1;
        offset += AES_BLOCK_SIZE;
    }
    memzero_explicit(&mut ks[0]);
    memzero_explicit(&mut ks[1]);
}

/// In-place Linux `aescfb_encrypt`.
pub fn aescfb_encrypt_in_place(key: &AesEnckey, buf: &mut [u8], iv: &[u8; AES_BLOCK_SIZE]) {
    let mut feedback = *iv;
    let mut offset = 0;
    while offset < buf.len() {
        let mut ks = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut ks, &feedback);
        let n = (buf.len() - offset).min(AES_BLOCK_SIZE);
        for i in 0..n {
            buf[offset + i] ^= ks[i];
        }
        if n == AES_BLOCK_SIZE {
            feedback.copy_from_slice(&buf[offset..offset + AES_BLOCK_SIZE]);
        }
        memzero_explicit(&mut ks);
        offset += AES_BLOCK_SIZE;
    }
}

/// In-place Linux `aescfb_decrypt`.
pub fn aescfb_decrypt_in_place(key: &AesEnckey, buf: &mut [u8], iv: &[u8; AES_BLOCK_SIZE]) {
    let mut ks = [[0u8; AES_BLOCK_SIZE]; 2];
    aes_encrypt(key, &mut ks[0], iv);
    let mut slot = 0usize;
    let mut offset = 0;
    while offset < buf.len() {
        let n = (buf.len() - offset).min(AES_BLOCK_SIZE);
        let mut ctext = [0u8; AES_BLOCK_SIZE];
        ctext[..n].copy_from_slice(&buf[offset..offset + n]);
        if buf.len() - offset > AES_BLOCK_SIZE {
            aes_encrypt(key, &mut ks[1 - slot], &ctext);
        }
        for i in 0..n {
            buf[offset + i] ^= ks[slot][i];
        }
        slot ^= 1;
        offset += AES_BLOCK_SIZE;
    }
    memzero_explicit(&mut ks[0]);
    memzero_explicit(&mut ks[1]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::aes_prepareenckey;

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

    fn check(key_bytes: &[u8], ctext: &[u8], len: usize) {
        let mut key = AesEnckey::default();
        assert_eq!(aes_prepareenckey(&mut key, key_bytes), Ok(()));
        let mut buf = [0u8; 64];
        aescfb_encrypt(&key, &mut buf[..len], &PTEXT[..len], &IV);
        assert_eq!(&buf[..len], &ctext[..len]);
        aescfb_decrypt_in_place(&key, &mut buf[..len], &IV);
        assert_eq!(&buf[..len], &PTEXT[..len]);
        aescfb_encrypt_in_place(&key, &mut buf[..len], &IV);
        assert_eq!(&buf[..len], &ctext[..len]);
        let mut plain = [0u8; 64];
        aescfb_decrypt(&key, &mut plain[..len], &ctext[..len], &IV);
        assert_eq!(&plain[..len], &PTEXT[..len]);
    }

    #[test]
    fn aescfb_matches_linux_selftest_vectors() {
        check(
            &[
                0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
                0x4f, 0x3c,
            ],
            &[
                0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad, 0x20, 0x33, 0x34, 0x49, 0xf8, 0xe8, 0x3c,
                0xfb, 0x4a, 0xc8, 0xa6, 0x45, 0x37, 0xa0, 0xb3, 0xa9, 0x3f, 0xcd, 0xe3, 0xcd, 0xad,
                0x9f, 0x1c, 0xe5, 0x8b, 0x26, 0x75, 0x1f, 0x67, 0xa3, 0xcb, 0xb1, 0x40, 0xb1, 0x80,
                0x8c, 0xf1, 0x87, 0xa4, 0xf4, 0xdf, 0xc0, 0x4b, 0x05, 0x35, 0x7c, 0x5d, 0x1c, 0x0e,
                0xea, 0xc4, 0xc6, 0x6f, 0x9f, 0xf7, 0xf2, 0xe6,
            ],
            64,
        );
        check(
            &[
                0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90,
                0x79, 0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
            ],
            &[
                0xcd, 0xc8, 0x0d, 0x6f, 0xdd, 0xf1, 0x8c, 0xab, 0x34, 0xc2, 0x59, 0x09, 0xc9, 0x9a,
                0x41, 0x74, 0x67, 0xce, 0x7f, 0x7f, 0x81, 0x17, 0x36, 0x21, 0x96, 0x1a, 0x2b, 0x70,
                0x17, 0x1d, 0x3d, 0x7a, 0x2e, 0x1e, 0x8a, 0x1d, 0xd5, 0x9b, 0x88, 0xb1, 0xc8, 0xe6,
                0x0f, 0xed, 0x1e, 0xfa, 0xc4, 0xc9, 0xc0, 0x5f, 0x9f, 0x9c, 0xa9, 0x83, 0x4f, 0xa0,
                0x42, 0xae, 0x8f, 0xba, 0x58, 0x4b, 0x09, 0xff,
            ],
            64,
        );
        check(
            &[
                0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
                0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
                0x09, 0x14, 0xdf, 0xf4,
            ],
            &[
                0xdc, 0x7e, 0x84, 0xbf, 0xda, 0x79, 0x16, 0x4b, 0x7e, 0xcd, 0x84, 0x86, 0x98, 0x5d,
                0x38, 0x60, 0x39, 0xff, 0xed, 0x14, 0x3b, 0x28, 0xb1, 0xc8, 0x32, 0x11, 0x3c, 0x63,
                0x31, 0xe5, 0x40, 0x7b, 0xdf, 0x10, 0x13, 0x24, 0x15, 0xe5, 0x4b, 0x92, 0xa1, 0x3e,
                0xd0, 0xa8, 0x26, 0x7a, 0xe2, 0xf9, 0x75, 0xa3, 0x85, 0x74, 0x1a, 0xb9, 0xce, 0xf8,
                0x20, 0x31, 0x62, 0x3d, 0x55, 0xb1, 0xe4, 0x71,
            ],
            64,
        );
        check(
            &[
                0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
                0x4f, 0x3c,
            ],
            &[
                0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad, 0x20, 0x33, 0x34, 0x49, 0xf8, 0xe8, 0x3c,
                0xfb, 0x4a, 0xc8,
            ],
            17,
        );
        check(
            &[
                0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
                0x4f, 0x3c,
            ],
            &[0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad],
            7,
        );
    }

    #[test]
    fn aescfb_zero_length_is_a_noop() {
        let mut key = AesEnckey::default();
        assert_eq!(
            aes_prepareenckey(
                &mut key,
                &[
                    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09,
                    0xcf, 0x4f, 0x3c,
                ]
            ),
            Ok(())
        );
        let mut buf = [0x5au8; 4];
        aescfb_encrypt(&key, &mut buf, &[], &IV);
        aescfb_decrypt_in_place(&key, &mut [], &IV);
        assert_eq!(buf, [0x5a; 4]);
    }
}
