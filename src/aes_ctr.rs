// SPDX-License-Identifier: GPL-2.0
//! AES-CTR and AES-XCTR matching Linux `lib/crypto/aes.c`.
//!
//! CTR uses a 128-bit big-endian counter. XCTR XORs a host-endian block
//! counter into the first 8 bytes of the IV. Both increment the counter by
//! `ceil(len / 16)`, including a partial final block.

use crate::aes::{AES_BLOCK_SIZE, AesEnckey, aes_encrypt};
use crate::memneq::memzero_explicit;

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

/// Linux `aes_ctr`.
pub fn aes_ctr(dst: &mut [u8], src: &[u8], ctr: &mut [u8; AES_BLOCK_SIZE], key: &AesEnckey) {
    let mut len = dst.len().min(src.len());
    let mut offset = 0;
    while len >= AES_BLOCK_SIZE {
        let mut keystream = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut keystream, ctr);
        for i in 0..AES_BLOCK_SIZE {
            dst[offset + i] = src[offset + i] ^ keystream[i];
        }
        inc_be128_ctr(ctr);
        memzero_explicit(&mut keystream);
        offset += AES_BLOCK_SIZE;
        len -= AES_BLOCK_SIZE;
    }
    if len != 0 {
        let mut keystream = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut keystream, ctr);
        for i in 0..len {
            dst[offset + i] = src[offset + i] ^ keystream[i];
        }
        inc_be128_ctr(ctr);
        memzero_explicit(&mut keystream);
    }
}

/// In-place Linux `aes_ctr`.
pub fn aes_ctr_in_place(buf: &mut [u8], ctr: &mut [u8; AES_BLOCK_SIZE], key: &AesEnckey) {
    let mut len = buf.len();
    let mut offset = 0;
    while len >= AES_BLOCK_SIZE {
        let mut keystream = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut keystream, ctr);
        for i in 0..AES_BLOCK_SIZE {
            buf[offset + i] ^= keystream[i];
        }
        inc_be128_ctr(ctr);
        memzero_explicit(&mut keystream);
        offset += AES_BLOCK_SIZE;
        len -= AES_BLOCK_SIZE;
    }
    if len != 0 {
        let mut keystream = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut keystream, ctr);
        for i in 0..len {
            buf[offset + i] ^= keystream[i];
        }
        inc_be128_ctr(ctr);
        memzero_explicit(&mut keystream);
    }
}

fn xctr_block(iv: &[u8; AES_BLOCK_SIZE], ctr: u64) -> [u8; AES_BLOCK_SIZE] {
    let mut block = *iv;
    let iv0 = u64::from_le_bytes([iv[0], iv[1], iv[2], iv[3], iv[4], iv[5], iv[6], iv[7]]);
    block[..8].copy_from_slice(&(iv0 ^ ctr).to_le_bytes());
    block
}

/// Linux `aes_xctr`.
pub fn aes_xctr(
    dst: &mut [u8],
    src: &[u8],
    ctr: &mut u64,
    iv: &[u8; AES_BLOCK_SIZE],
    key: &AesEnckey,
) {
    let mut len = dst.len().min(src.len());
    let mut offset = 0;
    while len >= AES_BLOCK_SIZE {
        let input = xctr_block(iv, *ctr);
        *ctr = ctr.wrapping_add(1);
        let mut keystream = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut keystream, &input);
        for i in 0..AES_BLOCK_SIZE {
            dst[offset + i] = src[offset + i] ^ keystream[i];
        }
        memzero_explicit(&mut keystream);
        offset += AES_BLOCK_SIZE;
        len -= AES_BLOCK_SIZE;
    }
    if len != 0 {
        let input = xctr_block(iv, *ctr);
        *ctr = ctr.wrapping_add(1);
        let mut keystream = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut keystream, &input);
        for i in 0..len {
            dst[offset + i] = src[offset + i] ^ keystream[i];
        }
        memzero_explicit(&mut keystream);
    }
}

/// In-place Linux `aes_xctr`.
pub fn aes_xctr_in_place(
    buf: &mut [u8],
    ctr: &mut u64,
    iv: &[u8; AES_BLOCK_SIZE],
    key: &AesEnckey,
) {
    let mut len = buf.len();
    let mut offset = 0;
    while len >= AES_BLOCK_SIZE {
        let input = xctr_block(iv, *ctr);
        *ctr = ctr.wrapping_add(1);
        let mut keystream = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut keystream, &input);
        for i in 0..AES_BLOCK_SIZE {
            buf[offset + i] ^= keystream[i];
        }
        memzero_explicit(&mut keystream);
        offset += AES_BLOCK_SIZE;
        len -= AES_BLOCK_SIZE;
    }
    if len != 0 {
        let input = xctr_block(iv, *ctr);
        *ctr = ctr.wrapping_add(1);
        let mut keystream = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(key, &mut keystream, &input);
        for i in 0..len {
            buf[offset + i] ^= keystream[i];
        }
        memzero_explicit(&mut keystream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::{AesKey, aes_prepareenckey, aes_preparekey};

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
    const CTR_IV: [u8; 16] = [
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe,
        0xff,
    ];
    const CTR_NEXT: [u8; 16] = [
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xff,
        0x03,
    ];
    const PTEXT: [u8; 64] = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17,
        0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
        0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a,
        0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b,
        0xe6, 0x6c, 0x37, 0x10,
    ];
    const CTEXT128: [u8; 64] = [
        0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26, 0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6,
        0xce, 0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff, 0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff,
        0xfd, 0xff, 0x5a, 0xe4, 0xdf, 0x3e, 0xdb, 0xd5, 0xd3, 0x5e, 0x5b, 0x4f, 0x09, 0x02, 0x0d,
        0xb0, 0x3e, 0xab, 0x1e, 0x03, 0x1d, 0xda, 0x2f, 0xbe, 0x03, 0xd1, 0x79, 0x21, 0x70, 0xa0,
        0xf3, 0x00, 0x9c, 0xee,
    ];
    const CTEXT192: [u8; 64] = [
        0x1a, 0xbc, 0x93, 0x24, 0x17, 0x52, 0x1c, 0xa2, 0x4f, 0x2b, 0x04, 0x59, 0xfe, 0x7e, 0x6e,
        0x0b, 0x09, 0x03, 0x39, 0xec, 0x0a, 0xa6, 0xfa, 0xef, 0xd5, 0xcc, 0xc2, 0xc6, 0xf4, 0xce,
        0x8e, 0x94, 0x1e, 0x36, 0xb2, 0x6b, 0xd1, 0xeb, 0xc6, 0x70, 0xd1, 0xbd, 0x1d, 0x66, 0x56,
        0x20, 0xab, 0xf7, 0x4f, 0x78, 0xa7, 0xf6, 0xd2, 0x98, 0x09, 0x58, 0x5a, 0x97, 0xda, 0xec,
        0x58, 0xc6, 0xb0, 0x50,
    ];
    const CTEXT256: [u8; 64] = [
        0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2,
        0x28, 0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90, 0xca, 0xca,
        0xf5, 0xc5, 0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c, 0xe8, 0x70, 0x17, 0xba, 0x2d,
        0x84, 0x98, 0x8d, 0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6, 0x13, 0xc2, 0xdd, 0x08,
        0x45, 0x79, 0x41, 0xa6,
    ];

    #[test]
    fn aes_ctr_matches_linux_kunit_sp800_38a() {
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

            let mut ctr = CTR_IV;
            let mut ctext = [0u8; 64];
            aes_ctr(&mut ctext, &PTEXT, &mut ctr, &enckey);
            assert_eq!(&ctext, expected);
            assert_eq!(ctr, CTR_NEXT);

            ctr = CTR_IV;
            let mut ptext = [0u8; 64];
            aes_ctr(&mut ptext, &ctext, &mut ctr, &key.enc);
            assert_eq!(ptext, PTEXT);
            assert_eq!(ctr, CTR_NEXT);

            ctr = CTR_IV;
            let mut inplace = PTEXT;
            aes_ctr_in_place(&mut inplace, &mut ctr, &key.enc);
            assert_eq!(&inplace, expected);
            ctr = CTR_IV;
            aes_ctr_in_place(&mut inplace, &mut ctr, &key.enc);
            assert_eq!(inplace, PTEXT);
        }
    }

    #[test]
    fn aes_ctr_partial_incremental_overflow_and_fips() {
        let mut key = AesKey::default();
        aes_preparekey(&mut key, &KEY128).unwrap();

        let mut ctr = CTR_IV;
        let mut oneshot = [0u8; 64];
        aes_ctr(&mut oneshot, &PTEXT, &mut ctr, &key.enc);

        ctr = CTR_IV;
        let mut streamed = [0u8; 64];
        aes_ctr(&mut streamed[..32], &PTEXT[..32], &mut ctr, &key.enc);
        aes_ctr(&mut streamed[32..], &PTEXT[32..], &mut ctr, &key.enc);
        assert_eq!(streamed, oneshot);
        assert_eq!(ctr, CTR_NEXT);

        ctr = CTR_IV;
        let mut partial = [0u8; 17];
        aes_ctr(&mut partial, &PTEXT[..17], &mut ctr, &key.enc);
        assert_eq!(&partial[..16], &CTEXT128[..16]);
        assert_eq!(
            partial[16],
            PTEXT[16] ^ {
                let mut ks = [0u8; 16];
                let mut next = CTR_IV;
                inc_be128_ctr(&mut next);
                aes_encrypt(&key.enc, &mut ks, &next);
                ks[0]
            }
        );
        let mut expected_ctr = CTR_IV;
        inc_be128_ctr(&mut expected_ctr);
        inc_be128_ctr(&mut expected_ctr);
        assert_eq!(ctr, expected_ctr);

        let mut overflow = [0xffu8; 16];
        overflow[15] = 0xfe;
        let start = overflow;
        let src = [0u8; 48];
        let mut dst = [0u8; 48];
        aes_ctr(&mut dst, &src, &mut overflow, &key.enc);
        let mut ref_ctr = start;
        let mut ref_dst = [0u8; 48];
        for chunk in 0..3 {
            let mut ks = [0u8; 16];
            aes_encrypt(&key.enc, &mut ks, &ref_ctr);
            ref_dst[chunk * 16..chunk * 16 + 16].copy_from_slice(&ks);
            inc_be128_ctr(&mut ref_ctr);
        }
        assert_eq!(dst, ref_dst);
        assert_eq!(overflow, ref_ctr);
        assert_eq!(overflow[14], 0x00);
        assert_eq!(overflow[15], 0x01);

        let fips_key = *b"fips test key\0\0\0";
        let fips_iv = *b"fips test iv\0\0\0\0";
        let fips_data = *b"fips test data\0\0";
        let fips_ctext = [
            0x95, 0xf4, 0xf4, 0x7a, 0xc8, 0xa2, 0x53, 0x73, 0x53, 0x8f, 0x95, 0xfc, 0x18, 0xfe,
            0x58, 0x2f,
        ];
        aes_preparekey(&mut key, &fips_key).unwrap();
        let mut ctr = fips_iv;
        let mut out = [0u8; AES_BLOCK_SIZE];
        aes_ctr(&mut out, &fips_data, &mut ctr, &key.enc);
        assert_eq!(out, fips_ctext);
        ctr = fips_iv;
        let ctext = out;
        aes_ctr(&mut out, &ctext, &mut ctr, &key.enc);
        assert_eq!(out, fips_data);
    }

    fn assert_xctr_vector(key_bytes: &[u8], iv: [u8; 16], ptext: &[u8], ctext: &[u8]) {
        let mut key = AesKey::default();
        aes_preparekey(&mut key, key_bytes).unwrap();
        let mut ctr = 1u64;
        let mut out = [0u8; 32];
        aes_xctr(&mut out[..ptext.len()], ptext, &mut ctr, &iv, &key.enc);
        assert_eq!(&out[..ctext.len()], ctext);
        assert_eq!(ctr, 3);
        ctr = 1;
        let mut plain = [0u8; 32];
        aes_xctr(&mut plain[..ctext.len()], ctext, &mut ctr, &iv, &key.enc);
        assert_eq!(&plain[..ptext.len()], ptext);
        assert_eq!(ctr, 3);

        ctr = 1;
        let mut inplace = [0u8; 32];
        inplace[..ptext.len()].copy_from_slice(ptext);
        aes_xctr_in_place(&mut inplace[..ptext.len()], &mut ctr, &iv, &key.enc);
        assert_eq!(&inplace[..ctext.len()], ctext);
        ctr = 1;
        aes_xctr_in_place(&mut inplace[..ctext.len()], &mut ctr, &iv, &key.enc);
        assert_eq!(&inplace[..ptext.len()], ptext);
    }

    #[test]
    fn aes_xctr_matches_linux_kunit_hctr2() {
        assert_xctr_vector(
            &[
                0x44, 0x03, 0xbf, 0x4c, 0x30, 0xf0, 0xa7, 0xd6, 0xbd, 0x54, 0xbb, 0x66, 0x8e, 0xa6,
                0x0e, 0x8a,
            ],
            [
                0xe6, 0xf7, 0x26, 0xdf, 0x8c, 0x3c, 0xaa, 0x88, 0xce, 0xc1, 0xbd, 0x43, 0x3b, 0x09,
                0x62, 0xad,
            ],
            &[
                0x3c, 0xe3, 0x46, 0xb9, 0x8f, 0x9d, 0x3f, 0x8d, 0xef, 0xf2, 0x53, 0xab, 0x24, 0xe2,
                0x29, 0x08, 0xf8, 0x7e, 0x1d, 0xa6, 0x6d, 0x86, 0x7d, 0x60, 0x97, 0x63, 0x93, 0x29,
                0x71, 0x94, 0xb4,
            ],
            &[
                0xd4, 0xa3, 0xc6, 0xb8, 0xc1, 0x6f, 0x70, 0x1a, 0x52, 0x0c, 0xed, 0x4c, 0xaf, 0x51,
                0x56, 0x23, 0x48, 0x45, 0x07, 0x10, 0x34, 0xc5, 0xba, 0x71, 0xe5, 0xf8, 0x1e, 0xd8,
                0xcb, 0xa6, 0xe7,
            ],
        );
        assert_xctr_vector(
            &[
                0xc8, 0xa0, 0x27, 0x67, 0x04, 0x3f, 0xed, 0xa5, 0xb4, 0x0c, 0x51, 0x91, 0x2d, 0x27,
                0x77, 0x33, 0xa5, 0xfc, 0x2a, 0x9f, 0x78, 0xd8, 0x1c, 0x68,
            ],
            [
                0x83, 0x99, 0x1a, 0xe2, 0x84, 0xca, 0xa9, 0x16, 0x8d, 0xc4, 0x2d, 0x1b, 0x67, 0xc8,
                0x86, 0x21,
            ],
            &[
                0xd6, 0x22, 0x85, 0xb8, 0x5d, 0x7e, 0x26, 0x2e, 0xbe, 0x04, 0x9d, 0x0c, 0x03, 0x91,
                0x45, 0x4a, 0x36,
            ],
            &[
                0x0f, 0x44, 0xa9, 0x62, 0x72, 0xec, 0x12, 0x26, 0x3a, 0xc6, 0x83, 0x26, 0x62, 0x5e,
                0xb7, 0x13, 0x05,
            ],
        );
        assert_xctr_vector(
            &[
                0x77, 0x5c, 0xc0, 0x73, 0x9a, 0x64, 0x97, 0x91, 0x2f, 0xee, 0xe0, 0x20, 0xc2, 0x04,
                0x59, 0x2e, 0x97, 0xd2, 0xa7, 0x70, 0xb3, 0xb0, 0x21, 0x6b, 0x8f, 0xbf, 0xb8, 0x51,
                0xa8, 0xea, 0x0f, 0x62,
            ],
            [
                0x31, 0x8e, 0x1f, 0xcd, 0xfd, 0x23, 0xeb, 0x7f, 0x8a, 0x1f, 0x1b, 0x23, 0x53, 0x27,
                0x44, 0xe5,
            ],
            &[
                0xcd, 0xff, 0x8c, 0x9b, 0x94, 0x5a, 0x51, 0x3f, 0x40, 0x93, 0x56, 0x93, 0x66, 0x39,
                0x63, 0x1f, 0xbf, 0xe6, 0xa4, 0xfa, 0xbe, 0x79, 0x93, 0x03, 0xf5, 0x66, 0x74, 0x16,
                0xfc, 0xe4, 0xce,
            ],
            &[
                0x8b, 0xd3, 0xc3, 0xce, 0x66, 0xf8, 0x66, 0x4c, 0xad, 0xd6, 0xf5, 0x0f, 0xd8, 0x99,
                0x5a, 0x75, 0xa1, 0x3c, 0xab, 0x0b, 0x21, 0x36, 0x57, 0x72, 0x88, 0x29, 0xe9, 0xea,
                0x4a, 0x8d, 0xe9,
            ],
        );
    }

    #[test]
    fn aes_xctr_incremental_matches_oneshot() {
        let mut key = AesKey::default();
        aes_preparekey(
            &mut key,
            &[
                0x44, 0x03, 0xbf, 0x4c, 0x30, 0xf0, 0xa7, 0xd6, 0xbd, 0x54, 0xbb, 0x66, 0x8e, 0xa6,
                0x0e, 0x8a,
            ],
        )
        .unwrap();
        let iv = [
            0xe6, 0xf7, 0x26, 0xdf, 0x8c, 0x3c, 0xaa, 0x88, 0xce, 0xc1, 0xbd, 0x43, 0x3b, 0x09,
            0x62, 0xad,
        ];
        let ptext = [
            0x3c, 0xe3, 0x46, 0xb9, 0x8f, 0x9d, 0x3f, 0x8d, 0xef, 0xf2, 0x53, 0xab, 0x24, 0xe2,
            0x29, 0x08, 0xf8, 0x7e, 0x1d, 0xa6, 0x6d, 0x86, 0x7d, 0x60, 0x97, 0x63, 0x93, 0x29,
            0x71, 0x94, 0xb4,
        ];
        let mut ctr = 1u64;
        let mut oneshot = [0u8; 31];
        aes_xctr(&mut oneshot, &ptext, &mut ctr, &iv, &key.enc);

        ctr = 1;
        let mut streamed = [0u8; 31];
        aes_xctr(&mut streamed[..16], &ptext[..16], &mut ctr, &iv, &key.enc);
        aes_xctr(&mut streamed[16..], &ptext[16..], &mut ctr, &iv, &key.enc);
        assert_eq!(streamed, oneshot);
        assert_eq!(ctr, 3);
    }
}
