// SPDX-License-Identifier: GPL-2.0 OR MIT
//! ChaCha20-Poly1305 matching Linux `lib/crypto/chacha20poly1305.c`.
//!
//! Encrypt writes ciphertext followed by a 16-byte tag. Decrypt returns false
//! when the tag does not match. Scatterlist in-place helpers need an allocator
//! and are left for a later slice.

use crate::chacha::{
    CHACHA_BLOCK_SIZE, CHACHA_IV_SIZE, CHACHA_KEY_WORDS, CHACHA_STATE_WORDS, ChaChaState,
    chacha_init, chacha20_crypt, xchacha_init,
};
use crate::memneq::{crypto_memneq, memzero_explicit, memzero_explicit_u32};
use crate::poly1305::{
    POLY1305_DIGEST_SIZE, POLY1305_KEY_SIZE, poly1305_final, poly1305_init, poly1305_update,
};

/// Linux `XCHACHA20POLY1305_NONCE_SIZE`.
pub const XCHACHA20POLY1305_NONCE_SIZE: usize = 24;
/// Linux `CHACHA20POLY1305_KEY_SIZE`.
pub const CHACHA20POLY1305_KEY_SIZE: usize = 32;
/// Linux `CHACHA20POLY1305_AUTHTAG_SIZE`.
pub const CHACHA20POLY1305_AUTHTAG_SIZE: usize = 16;
/// RFC 8439 maximum plaintext length before the 32-bit ChaCha20 block counter wraps (`2^38 - 64`).
pub const CHACHA20POLY1305_MAX_DATA_LEN: u64 = (u32::MAX as u64) * (CHACHA_BLOCK_SIZE as u64);

const PAD0: [u8; 16] = [0; 16];

fn chacha_load_key(key: &[u8; CHACHA20POLY1305_KEY_SIZE]) -> [u32; CHACHA_KEY_WORDS] {
    let mut words = [0u32; CHACHA_KEY_WORDS];
    for (i, word) in words.iter_mut().enumerate() {
        let o = i * 4;
        *word = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    words
}

fn blocks_fit_u32_counter(start_ctr: u32, data_len: usize) -> bool {
    if (data_len as u64) > CHACHA20POLY1305_MAX_DATA_LEN {
        return false;
    }
    let data_blocks = (data_len as u64).div_ceil(CHACHA_BLOCK_SIZE as u64);
    let total_blocks = match 1u64.checked_add(data_blocks) {
        Some(v) => v,
        None => return false,
    };
    u64::from(start_ctr)
        .checked_add(total_blocks)
        .is_some_and(|end| end <= (u64::from(u32::MAX) + 1))
}

fn pad_len(len: usize) -> usize {
    (16 - (len & 0xf)) & 0xf
}

fn encrypt_with_state(dst: &mut [u8], src: &[u8], ad: &[u8], chacha_state: &mut ChaChaState) {
    if src.len().checked_add(POLY1305_DIGEST_SIZE) != Some(dst.len())
        || !blocks_fit_u32_counter(chacha_state.x[12], src.len())
    {
        chacha_state.zeroize();
        return;
    }

    let mut block0 = [0u8; POLY1305_KEY_SIZE];
    chacha20_crypt(chacha_state, &mut block0, &[0; POLY1305_KEY_SIZE]);
    let mut poly = poly1305_init(&block0);

    poly1305_update(&mut poly, ad);
    let ad_pad = pad_len(ad.len());
    if ad_pad != 0 {
        poly1305_update(&mut poly, &PAD0[..ad_pad]);
    }

    chacha20_crypt(chacha_state, &mut dst[..src.len()], src);
    poly1305_update(&mut poly, &dst[..src.len()]);
    let src_pad = pad_len(src.len());
    if src_pad != 0 {
        poly1305_update(&mut poly, &PAD0[..src_pad]);
    }

    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(ad.len() as u64).to_le_bytes());
    lens[8..].copy_from_slice(&(src.len() as u64).to_le_bytes());
    poly1305_update(&mut poly, &lens);

    let mut tag = [0u8; POLY1305_DIGEST_SIZE];
    poly1305_final(&mut poly, &mut tag);
    dst[src.len()..src.len() + POLY1305_DIGEST_SIZE].copy_from_slice(&tag);
    chacha_state.zeroize();
    memzero_explicit(&mut block0);
    memzero_explicit(&mut tag);
}

fn decrypt_with_state(
    dst: &mut [u8],
    src: &[u8],
    ad: &[u8],
    chacha_state: &mut ChaChaState,
) -> bool {
    if src.len() < POLY1305_DIGEST_SIZE {
        chacha_state.zeroize();
        return false;
    }
    let dst_len = src.len() - POLY1305_DIGEST_SIZE;
    if dst.len() != dst_len || !blocks_fit_u32_counter(chacha_state.x[12], dst_len) {
        chacha_state.zeroize();
        return false;
    }

    let mut block0 = [0u8; POLY1305_KEY_SIZE];
    chacha20_crypt(chacha_state, &mut block0, &[0; POLY1305_KEY_SIZE]);
    let mut poly = poly1305_init(&block0);

    poly1305_update(&mut poly, ad);
    let ad_pad = pad_len(ad.len());
    if ad_pad != 0 {
        poly1305_update(&mut poly, &PAD0[..ad_pad]);
    }

    poly1305_update(&mut poly, &src[..dst_len]);
    let src_pad = pad_len(dst_len);
    if src_pad != 0 {
        poly1305_update(&mut poly, &PAD0[..src_pad]);
    }

    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(ad.len() as u64).to_le_bytes());
    lens[8..].copy_from_slice(&(dst_len as u64).to_le_bytes());
    poly1305_update(&mut poly, &lens);

    let mut mac = [0u8; POLY1305_DIGEST_SIZE];
    poly1305_final(&mut poly, &mut mac);
    let ok = crypto_memneq(&mac, &src[dst_len..], POLY1305_DIGEST_SIZE) == 0;
    if ok {
        chacha20_crypt(chacha_state, dst, &src[..dst_len]);
    }
    chacha_state.zeroize();
    memzero_explicit(&mut block0);
    memzero_explicit(&mut mac);
    ok
}

fn chacha20_state(key: &[u8; CHACHA20POLY1305_KEY_SIZE], nonce: u64) -> ChaChaState {
    let mut words = chacha_load_key(key);
    let mut iv = [0u8; CHACHA_IV_SIZE];
    iv[8..].copy_from_slice(&nonce.to_le_bytes());
    let mut state = ChaChaState {
        x: [0; CHACHA_STATE_WORDS],
    };
    chacha_init(&mut state, &words, &iv);
    memzero_explicit_u32(&mut words);
    state
}

fn xchacha20_state(
    key: &[u8; CHACHA20POLY1305_KEY_SIZE],
    nonce: &[u8; XCHACHA20POLY1305_NONCE_SIZE],
) -> ChaChaState {
    let mut words = chacha_load_key(key);
    let mut state = ChaChaState {
        x: [0; CHACHA_STATE_WORDS],
    };
    xchacha_init(&mut state, &words, nonce, 20);
    memzero_explicit_u32(&mut words);
    state
}

/// Linux `chacha20poly1305_encrypt`. `dst` must be `src.len() + 16` bytes.
pub fn chacha20poly1305_encrypt(
    dst: &mut [u8],
    src: &[u8],
    ad: &[u8],
    nonce: u64,
    key: &[u8; CHACHA20POLY1305_KEY_SIZE],
) {
    let mut state = chacha20_state(key, nonce);
    encrypt_with_state(dst, src, ad, &mut state);
}

/// Linux `chacha20poly1305_decrypt`. `src` includes the 16-byte tag.
#[must_use]
pub fn chacha20poly1305_decrypt(
    dst: &mut [u8],
    src: &[u8],
    ad: &[u8],
    nonce: u64,
    key: &[u8; CHACHA20POLY1305_KEY_SIZE],
) -> bool {
    if src.len() < POLY1305_DIGEST_SIZE {
        return false;
    }
    let mut state = chacha20_state(key, nonce);
    decrypt_with_state(dst, src, ad, &mut state)
}

/// Linux `xchacha20poly1305_encrypt`. `dst` must be `src.len() + 16` bytes.
pub fn xchacha20poly1305_encrypt(
    dst: &mut [u8],
    src: &[u8],
    ad: &[u8],
    nonce: &[u8; XCHACHA20POLY1305_NONCE_SIZE],
    key: &[u8; CHACHA20POLY1305_KEY_SIZE],
) {
    let mut state = xchacha20_state(key, nonce);
    encrypt_with_state(dst, src, ad, &mut state);
}

/// Linux `xchacha20poly1305_decrypt`. `src` includes the 16-byte tag.
#[must_use]
pub fn xchacha20poly1305_decrypt(
    dst: &mut [u8],
    src: &[u8],
    ad: &[u8],
    nonce: &[u8; XCHACHA20POLY1305_NONCE_SIZE],
    key: &[u8; CHACHA20POLY1305_KEY_SIZE],
) -> bool {
    if src.len() < POLY1305_DIGEST_SIZE {
        return false;
    }
    let mut state = xchacha20_state(key, nonce);
    decrypt_with_state(dst, src, ad, &mut state)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PT: &[u8] = b"Internet-Drafts are draft documents valid for a maximum of six months and may be updated, replaced, or obsoleted by other documents at any time. It is inappropriate to use Internet-Drafts as reference material or to cite them other than as /\xe2\x80\x9cwork in progress./\xe2\x80\x9d";

    const KEY001: [u8; 32] = [
        0x1c, 0x92, 0x40, 0xa5, 0xeb, 0x55, 0xd3, 0x8a, 0xf3, 0x33, 0x88, 0x86, 0x04, 0xf6, 0xb5,
        0xf0, 0x47, 0x39, 0x17, 0xc1, 0x40, 0x2b, 0x80, 0x09, 0x9d, 0xca, 0x5c, 0xbc, 0x20, 0x70,
        0x75, 0xc0,
    ];
    const AD001: [u8; 12] = [
        0xf3, 0x33, 0x88, 0x86, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4e, 0x91,
    ];
    const NONCE001: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    const CT001: [u8; 281] = [
        0x64, 0xa0, 0x86, 0x15, 0x75, 0x86, 0x1a, 0xf4, 0x60, 0xf0, 0x62, 0xc7, 0x9b, 0xe6, 0x43,
        0xbd, 0x5e, 0x80, 0x5c, 0xfd, 0x34, 0x5c, 0xf3, 0x89, 0xf1, 0x08, 0x67, 0x0a, 0xc7, 0x6c,
        0x8c, 0xb2, 0x4c, 0x6c, 0xfc, 0x18, 0x75, 0x5d, 0x43, 0xee, 0xa0, 0x9e, 0xe9, 0x4e, 0x38,
        0x2d, 0x26, 0xb0, 0xbd, 0xb7, 0xb7, 0x3c, 0x32, 0x1b, 0x01, 0x00, 0xd4, 0xf0, 0x3b, 0x7f,
        0x35, 0x58, 0x94, 0xcf, 0x33, 0x2f, 0x83, 0x0e, 0x71, 0x0b, 0x97, 0xce, 0x98, 0xc8, 0xa8,
        0x4a, 0xbd, 0x0b, 0x94, 0x81, 0x14, 0xad, 0x17, 0x6e, 0x00, 0x8d, 0x33, 0xbd, 0x60, 0xf9,
        0x82, 0xb1, 0xff, 0x37, 0xc8, 0x55, 0x97, 0x97, 0xa0, 0x6e, 0xf4, 0xf0, 0xef, 0x61, 0xc1,
        0x86, 0x32, 0x4e, 0x2b, 0x35, 0x06, 0x38, 0x36, 0x06, 0x90, 0x7b, 0x6a, 0x7c, 0x02, 0xb0,
        0xf9, 0xf6, 0x15, 0x7b, 0x53, 0xc8, 0x67, 0xe4, 0xb9, 0x16, 0x6c, 0x76, 0x7b, 0x80, 0x4d,
        0x46, 0xa5, 0x9b, 0x52, 0x16, 0xcd, 0xe7, 0xa4, 0xe9, 0x90, 0x40, 0xc5, 0xa4, 0x04, 0x33,
        0x22, 0x5e, 0xe2, 0x82, 0xa1, 0xb0, 0xa0, 0x6c, 0x52, 0x3e, 0xaf, 0x45, 0x34, 0xd7, 0xf8,
        0x3f, 0xa1, 0x15, 0x5b, 0x00, 0x47, 0x71, 0x8c, 0xbc, 0x54, 0x6a, 0x0d, 0x07, 0x2b, 0x04,
        0xb3, 0x56, 0x4e, 0xea, 0x1b, 0x42, 0x22, 0x73, 0xf5, 0x48, 0x27, 0x1a, 0x0b, 0xb2, 0x31,
        0x60, 0x53, 0xfa, 0x76, 0x99, 0x19, 0x55, 0xeb, 0xd6, 0x31, 0x59, 0x43, 0x4e, 0xce, 0xbb,
        0x4e, 0x46, 0x6d, 0xae, 0x5a, 0x10, 0x73, 0xa6, 0x72, 0x76, 0x27, 0x09, 0x7a, 0x10, 0x49,
        0xe6, 0x17, 0xd9, 0x1d, 0x36, 0x10, 0x94, 0xfa, 0x68, 0xf0, 0xff, 0x77, 0x98, 0x71, 0x30,
        0x30, 0x5b, 0xea, 0xba, 0x2e, 0xda, 0x04, 0xdf, 0x99, 0x7b, 0x71, 0x4d, 0x6c, 0x6f, 0x2c,
        0x29, 0xa6, 0xad, 0x5c, 0xb4, 0x02, 0x2b, 0x02, 0x70, 0x9b, 0xee, 0xad, 0x9d, 0x67, 0x89,
        0x0c, 0xbb, 0x22, 0x39, 0x23, 0x36, 0xfe, 0xa1, 0x85, 0x1f, 0x38,
    ];

    fn nonce_u64(nonce: &[u8; 8]) -> u64 {
        u64::from_le_bytes(*nonce)
    }

    #[test]
    fn chacha20poly1305_matches_linux_kunit_vector001() {
        assert_eq!(PT.len() + 16, CT001.len());
        let mut out = [0u8; 281];
        chacha20poly1305_encrypt(&mut out, PT, &AD001, nonce_u64(&NONCE001), &KEY001);
        assert_eq!(out, CT001);

        let mut plain = [0u8; 265];
        assert!(chacha20poly1305_decrypt(
            &mut plain,
            &CT001,
            &AD001,
            nonce_u64(&NONCE001),
            &KEY001
        ));
        assert_eq!(&plain, PT);

        let mut bad = CT001;
        bad[280] ^= 1;
        assert!(!chacha20poly1305_decrypt(
            &mut plain,
            &bad,
            &AD001,
            nonce_u64(&NONCE001),
            &KEY001
        ));
    }

    #[test]
    fn chacha20poly1305_matches_linux_kunit_empty_and_short() {
        let key002 = [
            0x4c, 0xf5, 0x96, 0x83, 0x38, 0xe6, 0xae, 0x7f, 0x2d, 0x29, 0x25, 0x76, 0xd5, 0x75,
            0x27, 0x86, 0x91, 0x9a, 0x27, 0x7a, 0xfb, 0x46, 0xc5, 0xef, 0x94, 0x81, 0x79, 0x57,
            0x14, 0x59, 0x40, 0x68,
        ];
        let nonce002 = [0xca, 0xbf, 0x33, 0x71, 0x32, 0x45, 0x77, 0x8e];
        let mut tag = [0u8; 16];
        chacha20poly1305_encrypt(&mut tag, &[], &[], nonce_u64(&nonce002), &key002);
        assert_eq!(
            tag,
            [
                0xea, 0xe0, 0x1e, 0x9e, 0x2c, 0x91, 0xaa, 0xe1, 0xdb, 0x5d, 0x99, 0x3f, 0x8a, 0xf7,
                0x69, 0x92,
            ]
        );

        let key003 = [
            0x2d, 0xb0, 0x5d, 0x40, 0xc8, 0xed, 0x44, 0x88, 0x34, 0xd1, 0x13, 0xaf, 0x57, 0xa1,
            0xeb, 0x3a, 0x2a, 0x80, 0x51, 0x36, 0xec, 0x5b, 0xbc, 0x08, 0x93, 0x84, 0x21, 0xb5,
            0x13, 0x88, 0x3c, 0x0d,
        ];
        let nonce003 = [0x3d, 0x86, 0xb5, 0x6b, 0xc8, 0xa3, 0x1f, 0x1d];
        let ad003 = [0x33, 0x10, 0x41, 0x12, 0x1f, 0xf3, 0xd2, 0x6b];
        chacha20poly1305_encrypt(&mut tag, &[], &ad003, nonce_u64(&nonce003), &key003);
        assert_eq!(
            tag,
            [
                0xdd, 0x6b, 0x3b, 0x82, 0xce, 0x5a, 0xbd, 0xd6, 0xa9, 0x35, 0x83, 0xd8, 0x8c, 0x3d,
                0x85, 0x77,
            ]
        );

        let key004 = [
            0x4b, 0x28, 0x4b, 0xa3, 0x7b, 0xbe, 0xe9, 0xf8, 0x31, 0x80, 0x82, 0xd7, 0xd8, 0xe8,
            0xb5, 0xa1, 0xe2, 0x18, 0x18, 0x8a, 0x9c, 0xfa, 0xa3, 0x3d, 0x25, 0x71, 0x3e, 0x40,
            0xbc, 0x54, 0x7a, 0x3e,
        ];
        let nonce004 = [0xd2, 0x32, 0x1f, 0x29, 0x28, 0xc6, 0xc4, 0xc4];
        let ad004 = [0x6a, 0xe2, 0xad, 0x3f, 0x88, 0x39, 0x5a, 0x40];
        let mut out = [0u8; 17];
        chacha20poly1305_encrypt(&mut out, &[0xa4], &ad004, nonce_u64(&nonce004), &key004);
        assert_eq!(
            out,
            [
                0xb7, 0x1b, 0xb0, 0x73, 0x59, 0xb0, 0x84, 0xb2, 0x6d, 0x8e, 0xab, 0x94, 0x31, 0xa1,
                0xae, 0xac, 0x89,
            ]
        );

        let mut empty = [];
        assert!(!chacha20poly1305_decrypt(
            &mut empty,
            &[0; 8],
            &[],
            0,
            &key002
        ));
    }

    #[test]
    fn xchacha20poly1305_matches_linux_kunit_vector001() {
        let nonce = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        ];
        let expected = [
            0x1a, 0x6e, 0x3a, 0xd9, 0xfd, 0x41, 0x3f, 0x77, 0x54, 0x72, 0x0a, 0x70, 0x9a, 0xa0,
            0x29, 0x92, 0x2e, 0xed, 0x93, 0xcf, 0x0f, 0x71, 0x88, 0x18, 0x7a, 0x9d, 0x2d, 0x24,
            0xe0, 0xf5, 0xea, 0x3d, 0x55, 0x64, 0xd7, 0xad, 0x2a, 0x1a, 0x1f, 0x7e, 0x86, 0x6d,
            0xb0, 0xce, 0x80, 0x41, 0x72, 0x86, 0x26, 0xee, 0x84, 0xd7, 0xef, 0x82, 0x9e, 0xe2,
            0x60, 0x9d, 0x5a, 0xfc, 0xf0, 0xe4, 0x19, 0x85, 0xea, 0x09, 0xc6, 0xfb, 0xb3, 0xa9,
            0x50, 0x09, 0xec, 0x5e, 0x11, 0x90, 0xa1, 0xc5, 0x4e, 0x49, 0xef, 0x50, 0xd8, 0x8f,
            0xe0, 0x78, 0xd7, 0xfd, 0xb9, 0x3b, 0xc9, 0xf2, 0x91, 0xc8, 0x25, 0xc8, 0xa7, 0x63,
            0x60, 0xce, 0x10, 0xcd, 0xc6, 0x7f, 0xf8, 0x16, 0xf8, 0xe1, 0x0a, 0xd9, 0xde, 0x79,
            0x50, 0x33, 0xf2, 0x16, 0x0f, 0x17, 0xba, 0xb8, 0x5d, 0xd8, 0xdf, 0x4e, 0x51, 0xa8,
            0x39, 0xd0, 0x85, 0xca, 0x46, 0x6a, 0x10, 0xa7, 0xa3, 0x88, 0xef, 0x79, 0xb9, 0xf8,
            0x24, 0xf3, 0xe0, 0x71, 0x7b, 0x76, 0x28, 0x46, 0x3a, 0x3a, 0x1b, 0x91, 0xb6, 0xd4,
            0x3e, 0x23, 0xe5, 0x44, 0x15, 0xbf, 0x60, 0x43, 0x9d, 0xa4, 0xbb, 0xd5, 0x5f, 0x89,
            0xeb, 0xef, 0x8e, 0xfd, 0xdd, 0xb4, 0x0d, 0x46, 0xf0, 0x69, 0x23, 0x63, 0xae, 0x94,
            0xf5, 0x5e, 0xa5, 0xad, 0x13, 0x1c, 0x41, 0x76, 0xe6, 0x90, 0xd6, 0x6d, 0xa2, 0x8f,
            0x97, 0x4c, 0xa8, 0x0b, 0xcf, 0x8d, 0x43, 0x2b, 0x9c, 0x9b, 0xc5, 0x58, 0xa5, 0xb6,
            0x95, 0x9a, 0xbf, 0x81, 0xc6, 0x54, 0xc9, 0x66, 0x0c, 0xe5, 0x4f, 0x6a, 0x53, 0xa1,
            0xe5, 0x0c, 0xba, 0x31, 0xde, 0x34, 0x64, 0x73, 0x8a, 0x3b, 0xbd, 0x92, 0x01, 0xdb,
            0x71, 0x69, 0xf3, 0x58, 0x99, 0xbc, 0xd1, 0xcb, 0x4a, 0x05, 0xe2, 0x58, 0x9c, 0x25,
            0x17, 0xcd, 0xdc, 0x83, 0xb7, 0xff, 0xfb, 0x09, 0x61, 0xad, 0xbf, 0x13, 0x5b, 0x5e,
            0xed, 0x46, 0x82, 0x6f, 0x22, 0xd8, 0x93, 0xa6, 0x85, 0x5b, 0x40, 0x39, 0x5c, 0xc5,
            0x9c,
        ];
        assert_eq!(PT.len() + 16, expected.len());
        let mut out = [0u8; 281];
        xchacha20poly1305_encrypt(&mut out, PT, &AD001, &nonce, &KEY001);
        assert_eq!(out, expected);

        let mut plain = [0u8; 265];
        assert!(xchacha20poly1305_decrypt(
            &mut plain, &expected, &AD001, &nonce, &KEY001
        ));
        assert_eq!(&plain, PT);
    }

    #[test]
    fn chacha20poly1305_rejects_mismatched_dst_and_counter_overflow() {
        let mut short_dst = [0u8; 264];
        assert!(!chacha20poly1305_decrypt(
            &mut short_dst,
            &CT001,
            &AD001,
            nonce_u64(&NONCE001),
            &KEY001
        ));
        let mut long_dst = [0u8; 266];
        assert!(!chacha20poly1305_decrypt(
            &mut long_dst,
            &CT001,
            &AD001,
            nonce_u64(&NONCE001),
            &KEY001
        ));

        // Encrypt with mismatched dst length must not panic.
        let mut bad_out = [0x5au8; 8];
        chacha20poly1305_encrypt(&mut bad_out, PT, &AD001, nonce_u64(&NONCE001), &KEY001);
        assert_eq!(bad_out, [0x5a; 8]);

        // Counter overflow guard: at u32::MAX - 1, 64 bytes fit (block0 + 1 data block),
        // while 65 bytes would wrap the 32-bit block counter back to 0.
        assert!(blocks_fit_u32_counter(u32::MAX - 1, 64));
        assert!(!blocks_fit_u32_counter(u32::MAX - 1, 65));
        assert!(blocks_fit_u32_counter(u32::MAX, 0));
        assert!(!blocks_fit_u32_counter(u32::MAX, 1));

        let mut st = chacha20_state(&KEY001, nonce_u64(&NONCE001));
        st.x[12] = u32::MAX - 1;
        let mut ct = [0u8; 81];
        encrypt_with_state(&mut ct, &[0x11; 65], &[], &mut st);
        assert_eq!(ct, [0u8; 81]);

        let mut st = chacha20_state(&KEY001, nonce_u64(&NONCE001));
        st.x[12] = u32::MAX - 1;
        let mut plain = [0u8; 65];
        assert!(!decrypt_with_state(&mut plain, &[0u8; 81], &[], &mut st));
    }
}
