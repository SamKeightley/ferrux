// SPDX-License-Identifier: GPL-2.0-or-later
//! ChaCha stream cipher matching Linux `lib/crypto/chacha.c`.
//!
//! Blocks are 64 bytes. Keys are 32 bytes. The IV is a 32-bit counter followed
//! by a 96-bit nonce. Linux allows 20 or 12 rounds.

use core::fmt;

use crate::memneq::{memzero_explicit, memzero_explicit_u32};

/// Linux `CHACHA_IV_SIZE`.
pub const CHACHA_IV_SIZE: usize = 16;
/// Linux `CHACHA_KEY_SIZE`.
pub const CHACHA_KEY_SIZE: usize = 32;
/// Linux `CHACHA_BLOCK_SIZE`.
pub const CHACHA_BLOCK_SIZE: usize = 64;
/// Linux `CHACHAPOLY_IV_SIZE`.
pub const CHACHAPOLY_IV_SIZE: usize = 12;
/// Linux `CHACHA_KEY_WORDS`.
pub const CHACHA_KEY_WORDS: usize = 8;
/// Linux `CHACHA_STATE_WORDS`.
pub const CHACHA_STATE_WORDS: usize = 16;
/// Linux `HCHACHA_OUT_WORDS`.
pub const HCHACHA_OUT_WORDS: usize = 8;
/// Linux `XCHACHA_IV_SIZE`.
pub const XCHACHA_IV_SIZE: usize = 32;
/// Linux `XCHACHA_NONCE_SIZE`.
pub const XCHACHA_NONCE_SIZE: usize = 24;

const CHACHA_CONSTANT_EXPA: u32 = 0x6170_7865;
const CHACHA_CONSTANT_ND_3: u32 = 0x3320_646e;
const CHACHA_CONSTANT_2_BY: u32 = 0x7962_2d32;
const CHACHA_CONSTANT_TE_K: u32 = 0x6b20_6574;

/// Linux `chacha_state`.
#[derive(Clone)]
pub struct ChaChaState {
    /// Linux `chacha_state.x`.
    pub x: [u32; CHACHA_STATE_WORDS],
}

impl fmt::Debug for ChaChaState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChaChaState")
            .field("x", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ChaChaState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ChaChaState {
    /// Linux `chacha_zeroize_state`.
    pub fn zeroize(&mut self) {
        memzero_explicit_u32(&mut self.x);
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

fn put_le32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn chacha_permute(state: &mut ChaChaState, nrounds: u32) {
    let x = &mut state.x;
    let mut i = 0;
    while i < nrounds {
        x[0] = x[0].wrapping_add(x[4]);
        x[12] = (x[12] ^ x[0]).rotate_left(16);
        x[1] = x[1].wrapping_add(x[5]);
        x[13] = (x[13] ^ x[1]).rotate_left(16);
        x[2] = x[2].wrapping_add(x[6]);
        x[14] = (x[14] ^ x[2]).rotate_left(16);
        x[3] = x[3].wrapping_add(x[7]);
        x[15] = (x[15] ^ x[3]).rotate_left(16);

        x[8] = x[8].wrapping_add(x[12]);
        x[4] = (x[4] ^ x[8]).rotate_left(12);
        x[9] = x[9].wrapping_add(x[13]);
        x[5] = (x[5] ^ x[9]).rotate_left(12);
        x[10] = x[10].wrapping_add(x[14]);
        x[6] = (x[6] ^ x[10]).rotate_left(12);
        x[11] = x[11].wrapping_add(x[15]);
        x[7] = (x[7] ^ x[11]).rotate_left(12);

        x[0] = x[0].wrapping_add(x[4]);
        x[12] = (x[12] ^ x[0]).rotate_left(8);
        x[1] = x[1].wrapping_add(x[5]);
        x[13] = (x[13] ^ x[1]).rotate_left(8);
        x[2] = x[2].wrapping_add(x[6]);
        x[14] = (x[14] ^ x[2]).rotate_left(8);
        x[3] = x[3].wrapping_add(x[7]);
        x[15] = (x[15] ^ x[3]).rotate_left(8);

        x[8] = x[8].wrapping_add(x[12]);
        x[4] = (x[4] ^ x[8]).rotate_left(7);
        x[9] = x[9].wrapping_add(x[13]);
        x[5] = (x[5] ^ x[9]).rotate_left(7);
        x[10] = x[10].wrapping_add(x[14]);
        x[6] = (x[6] ^ x[10]).rotate_left(7);
        x[11] = x[11].wrapping_add(x[15]);
        x[7] = (x[7] ^ x[11]).rotate_left(7);

        x[0] = x[0].wrapping_add(x[5]);
        x[15] = (x[15] ^ x[0]).rotate_left(16);
        x[1] = x[1].wrapping_add(x[6]);
        x[12] = (x[12] ^ x[1]).rotate_left(16);
        x[2] = x[2].wrapping_add(x[7]);
        x[13] = (x[13] ^ x[2]).rotate_left(16);
        x[3] = x[3].wrapping_add(x[4]);
        x[14] = (x[14] ^ x[3]).rotate_left(16);

        x[10] = x[10].wrapping_add(x[15]);
        x[5] = (x[5] ^ x[10]).rotate_left(12);
        x[11] = x[11].wrapping_add(x[12]);
        x[6] = (x[6] ^ x[11]).rotate_left(12);
        x[8] = x[8].wrapping_add(x[13]);
        x[7] = (x[7] ^ x[8]).rotate_left(12);
        x[9] = x[9].wrapping_add(x[14]);
        x[4] = (x[4] ^ x[9]).rotate_left(12);

        x[0] = x[0].wrapping_add(x[5]);
        x[15] = (x[15] ^ x[0]).rotate_left(8);
        x[1] = x[1].wrapping_add(x[6]);
        x[12] = (x[12] ^ x[1]).rotate_left(8);
        x[2] = x[2].wrapping_add(x[7]);
        x[13] = (x[13] ^ x[2]).rotate_left(8);
        x[3] = x[3].wrapping_add(x[4]);
        x[14] = (x[14] ^ x[3]).rotate_left(8);

        x[10] = x[10].wrapping_add(x[15]);
        x[5] = (x[5] ^ x[10]).rotate_left(7);
        x[11] = x[11].wrapping_add(x[12]);
        x[6] = (x[6] ^ x[11]).rotate_left(7);
        x[8] = x[8].wrapping_add(x[13]);
        x[7] = (x[7] ^ x[8]).rotate_left(7);
        x[9] = x[9].wrapping_add(x[14]);
        x[4] = (x[4] ^ x[9]).rotate_left(7);

        i += 2;
    }
}

/// Linux `chacha_init_consts`.
pub fn chacha_init_consts(state: &mut ChaChaState) {
    state.x[0] = CHACHA_CONSTANT_EXPA;
    state.x[1] = CHACHA_CONSTANT_ND_3;
    state.x[2] = CHACHA_CONSTANT_2_BY;
    state.x[3] = CHACHA_CONSTANT_TE_K;
}

/// Linux `chacha_init`.
pub fn chacha_init(
    state: &mut ChaChaState,
    key: &[u32; CHACHA_KEY_WORDS],
    iv: &[u8; CHACHA_IV_SIZE],
) {
    chacha_init_consts(state);
    state.x[4..12].copy_from_slice(key);
    state.x[12] = le32_at(iv, 0);
    state.x[13] = le32_at(iv, 4);
    state.x[14] = le32_at(iv, 8);
    state.x[15] = le32_at(iv, 12);
}

/// Initialize from a 32-byte key and 16-byte IV.
pub fn chacha_init_bytes(
    state: &mut ChaChaState,
    key: &[u8; CHACHA_KEY_SIZE],
    iv: &[u8; CHACHA_IV_SIZE],
) {
    let mut words = [0u32; CHACHA_KEY_WORDS];
    for (i, word) in words.iter_mut().enumerate() {
        *word = le32_at(key, i * 4);
    }
    chacha_init(state, &words, iv);
    memzero_explicit_u32(&mut words);
}

/// Linux `chacha_block_generic`.
pub fn chacha_block_generic(
    state: &mut ChaChaState,
    out: &mut [u8; CHACHA_BLOCK_SIZE],
    nrounds: u32,
) {
    let mut permuted = state.clone();
    chacha_permute(&mut permuted, nrounds);
    for i in 0..CHACHA_STATE_WORDS {
        put_le32(out, i * 4, permuted.x[i].wrapping_add(state.x[i]));
    }
    state.x[12] = state.x[12].wrapping_add(1);
    permuted.zeroize();
}

/// Linux `chacha20_block`.
pub fn chacha20_block(state: &mut ChaChaState, out: &mut [u8; CHACHA_BLOCK_SIZE]) {
    chacha_block_generic(state, out, 20);
}

/// Linux `hchacha_block_generic`.
pub fn hchacha_block_generic(
    state: &ChaChaState,
    out: &mut [u32; HCHACHA_OUT_WORDS],
    nrounds: u32,
) {
    let mut permuted = state.clone();
    chacha_permute(&mut permuted, nrounds);
    out[..4].copy_from_slice(&permuted.x[..4]);
    out[4..].copy_from_slice(&permuted.x[12..]);
    permuted.zeroize();
}

/// Linux `hchacha_block`.
pub fn hchacha_block(state: &ChaChaState, out: &mut [u32; HCHACHA_OUT_WORDS], nrounds: u32) {
    hchacha_block_generic(state, out, nrounds);
}

/// Linux `xchacha_init`.
pub fn xchacha_init(
    state: &mut ChaChaState,
    key: &[u32; CHACHA_KEY_WORDS],
    nonce: &[u8; XCHACHA_NONCE_SIZE],
    nrounds: u32,
) {
    let mut iv = [0u8; CHACHA_IV_SIZE];
    iv.copy_from_slice(&nonce[..CHACHA_IV_SIZE]);
    chacha_init(state, key, &iv);
    let mut subkey = [0u32; HCHACHA_OUT_WORDS];
    hchacha_block(state, &mut subkey, nrounds);
    state.x[4..12].copy_from_slice(&subkey);
    state.x[12] = 0;
    state.x[13] = 0;
    state.x[14] = le32_at(nonce, 16);
    state.x[15] = le32_at(nonce, 20);
    memzero_explicit_u32(&mut subkey);
}

fn xor_keystream(dst: &mut [u8], src: &[u8], stream: &[u8]) {
    for ((d, s), k) in dst.iter_mut().zip(src.iter()).zip(stream.iter()) {
        *d = *s ^ *k;
    }
}

/// Linux `chacha_crypt`. Processes `dst.len().min(src.len())` bytes.
pub fn chacha_crypt(state: &mut ChaChaState, dst: &mut [u8], src: &[u8], nrounds: u32) {
    let mut stream = [0u8; CHACHA_BLOCK_SIZE];
    let mut offset = 0;
    let mut bytes = dst.len().min(src.len());
    while bytes >= CHACHA_BLOCK_SIZE {
        chacha_block_generic(state, &mut stream, nrounds);
        xor_keystream(
            &mut dst[offset..offset + CHACHA_BLOCK_SIZE],
            &src[offset..offset + CHACHA_BLOCK_SIZE],
            &stream,
        );
        bytes -= CHACHA_BLOCK_SIZE;
        offset += CHACHA_BLOCK_SIZE;
    }
    if bytes != 0 {
        chacha_block_generic(state, &mut stream, nrounds);
        xor_keystream(
            &mut dst[offset..offset + bytes],
            &src[offset..offset + bytes],
            &stream[..bytes],
        );
    }
    memzero_explicit(&mut stream);
}

/// In-place Linux `chacha_crypt`.
pub fn chacha_crypt_in_place(state: &mut ChaChaState, buf: &mut [u8], nrounds: u32) {
    let mut stream = [0u8; CHACHA_BLOCK_SIZE];
    let mut offset = 0;
    let mut bytes = buf.len();
    while bytes >= CHACHA_BLOCK_SIZE {
        chacha_block_generic(state, &mut stream, nrounds);
        for i in 0..CHACHA_BLOCK_SIZE {
            buf[offset + i] ^= stream[i];
        }
        bytes -= CHACHA_BLOCK_SIZE;
        offset += CHACHA_BLOCK_SIZE;
    }
    if bytes != 0 {
        chacha_block_generic(state, &mut stream, nrounds);
        for i in 0..bytes {
            buf[offset + i] ^= stream[i];
        }
    }
    memzero_explicit(&mut stream);
}

/// Linux `chacha20_crypt`.
pub fn chacha20_crypt(state: &mut ChaChaState, dst: &mut [u8], src: &[u8]) {
    chacha_crypt(state, dst, src, 20);
}

/// In-place Linux `chacha20_crypt`.
pub fn chacha20_crypt_in_place(state: &mut ChaChaState, buf: &mut [u8]) {
    chacha_crypt_in_place(state, buf, 20);
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC7539_KEY: [u8; CHACHA_KEY_SIZE] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    const RFC7539_IV: [u8; CHACHA_IV_SIZE] = [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00,
        0x00,
    ];
    const RFC7539_PT: &[u8] =
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const RFC7539_CT: [u8; 114] = [
        0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69,
        0x81, 0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f,
        0xae, 0x0b, 0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab, 0x8f, 0x59, 0x3d, 0xab, 0xcd,
        0x62, 0xb3, 0x57, 0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab, 0x8f, 0x53, 0x0c, 0x35,
        0x9f, 0x08, 0x61, 0xd8, 0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61, 0x56, 0xa3, 0x8e,
        0x08, 0x8a, 0x22, 0xb6, 0x5e, 0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c,
        0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36, 0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6, 0xb4,
        0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42, 0x87, 0x4d,
    ];

    fn rand_bytes_seeded_from_len(out: &mut [u8]) {
        let mut seed = out.len() as u64;
        for byte in out.iter_mut() {
            seed = seed.wrapping_mul(25_214_903_917).wrapping_add(11) & ((1u64 << 48) - 1);
            *byte = (seed >> 16) as u8;
        }
    }

    #[test]
    fn chacha20_matches_linux_kunit_rfc7539() {
        let mut state = ChaChaState {
            x: [0; CHACHA_STATE_WORDS],
        };
        chacha_init_bytes(&mut state, &RFC7539_KEY, &RFC7539_IV);
        let mut out = [0u8; 114];
        chacha20_crypt(&mut state, &mut out, RFC7539_PT);
        assert_eq!(out, RFC7539_CT);

        chacha_init_bytes(&mut state, &RFC7539_KEY, &RFC7539_IV);
        chacha20_crypt_in_place(&mut state, &mut out);
        assert_eq!(&out, RFC7539_PT);
    }

    #[test]
    fn chacha_block_matches_rfc7539() {
        let iv = [
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00,
            0x00, 0x00,
        ];
        let mut state = ChaChaState {
            x: [0; CHACHA_STATE_WORDS],
        };
        chacha_init_bytes(&mut state, &RFC7539_KEY, &iv);
        let mut block = [0u8; CHACHA_BLOCK_SIZE];
        chacha20_block(&mut state, &mut block);
        assert_eq!(
            block,
            [
                0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
                0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
                0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
                0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
                0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
            ]
        );
        assert_eq!(state.x[12], 2);
    }

    #[test]
    fn chacha_lengths_roundtrip_and_counter_wrap() {
        let mut key = [0u8; CHACHA_KEY_SIZE];
        let mut iv = [0u8; CHACHA_IV_SIZE];
        rand_bytes_seeded_from_len(&mut key);
        rand_bytes_seeded_from_len(&mut iv);
        for nrounds in [20u32, 12] {
            for len in [0usize, 1, 63, 64, 65, 200, 4096, 4100] {
                let mut src = [0u8; 4100];
                rand_bytes_seeded_from_len(&mut src[..len]);
                let mut state = ChaChaState {
                    x: [0; CHACHA_STATE_WORDS],
                };
                chacha_init_bytes(&mut state, &key, &iv);
                let mut enc = [0u8; 4100];
                chacha_crypt(&mut state, &mut enc[..len], &src[..len], nrounds);
                chacha_init_bytes(&mut state, &key, &iv);
                let mut dec = [0u8; 4100];
                chacha_crypt(&mut state, &mut dec[..len], &enc[..len], nrounds);
                assert_eq!(&dec[..len], &src[..len]);
            }
        }

        let mut state = ChaChaState {
            x: [0; CHACHA_STATE_WORDS],
        };
        chacha_init_bytes(&mut state, &key, &iv);
        state.x[12] = u32::MAX;
        let mut buf = [0u8; 80];
        chacha20_crypt_in_place(&mut state, &mut buf);
        assert_eq!(state.x[12], 1);
    }

    #[test]
    fn hchacha_and_xchacha_init() {
        let nonce = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41,
            0x59, 0x27,
        ];
        let mut iv = [0u8; CHACHA_IV_SIZE];
        iv.copy_from_slice(&nonce);
        let mut state = ChaChaState {
            x: [0; CHACHA_STATE_WORDS],
        };
        chacha_init_bytes(&mut state, &RFC7539_KEY, &iv);
        let mut out = [0u32; HCHACHA_OUT_WORDS];
        hchacha_block(&state, &mut out, 20);
        assert_eq!(
            out,
            [
                0x423b_4182,
                0xfe7b_b227,
                0x5042_0ed3,
                0x737d_878a,
                0xd5e4_f9a0,
                0x53a8_748a,
                0x13c4_2ec1,
                0xdcec_d326,
            ]
        );

        let mut key_words = [0u32; CHACHA_KEY_WORDS];
        for (i, word) in key_words.iter_mut().enumerate() {
            *word = le32_at(&RFC7539_KEY, i * 4);
        }
        let xnonce = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        ];
        xchacha_init(&mut state, &key_words, &xnonce, 20);
        assert_eq!(state.x[12], 0);
        assert_eq!(state.x[13], 0);
        let mut buf = [0x5au8; 70];
        let orig = buf;
        chacha20_crypt_in_place(&mut state, &mut buf);
        xchacha_init(&mut state, &key_words, &xnonce, 20);
        chacha20_crypt_in_place(&mut state, &mut buf);
        assert_eq!(buf, orig);
    }
}
