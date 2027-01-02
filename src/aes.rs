// SPDX-License-Identifier: GPL-2.0
//! AES matching Linux `lib/crypto/aes.c`.
//!
//! Blocks are 16 bytes. Keys are 16, 24, or 32 bytes. ECB encrypts and
//! decrypts whole blocks. CBC lives in [`crate::aes_cbc`].

use core::fmt;

use crate::errno::Errno;
use crate::memneq::{memzero_explicit, memzero_explicit_u32};

/// Linux `AES_MIN_KEY_SIZE`.
pub const AES_MIN_KEY_SIZE: usize = 16;
/// Linux `AES_MAX_KEY_SIZE`.
pub const AES_MAX_KEY_SIZE: usize = 32;
/// Linux `AES_KEYSIZE_128`.
pub const AES_KEYSIZE_128: usize = 16;
/// Linux `AES_KEYSIZE_192`.
pub const AES_KEYSIZE_192: usize = 24;
/// Linux `AES_KEYSIZE_256`.
pub const AES_KEYSIZE_256: usize = 32;
/// Linux `AES_BLOCK_SIZE`.
pub const AES_BLOCK_SIZE: usize = 16;
/// Linux `AES_MAX_KEYLENGTH`.
pub const AES_MAX_KEYLENGTH: usize = 15 * 16;
/// Linux `AES_MAX_KEYLENGTH_U32`.
pub const AES_MAX_KEYLENGTH_U32: usize = AES_MAX_KEYLENGTH / 4;

/// Linux `crypto_aes_sbox`.
pub const CRYPTO_AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// Linux `crypto_aes_inv_sbox`.
pub const CRYPTO_AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const fn xtime(x: u8) -> u8 {
    let doubled = (x as u16) << 1;
    if x & 0x80 != 0 {
        (doubled ^ 0x1b) as u8
    } else {
        doubled as u8
    }
}

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
        i += 1;
    }
    p
}

const fn enc_tab_entry(i: usize) -> u32 {
    let s = CRYPTO_AES_SBOX[i];
    let s2 = xtime(s);
    u32::from_le_bytes([s2, s, s, s2 ^ s])
}

const fn dec_tab_entry(i: usize) -> u32 {
    let s = CRYPTO_AES_INV_SBOX[i];
    u32::from_le_bytes([
        gf_mul(s, 0x0e),
        gf_mul(s, 0x09),
        gf_mul(s, 0x0d),
        gf_mul(s, 0x0b),
    ])
}

const fn build_enc_tab() -> [u32; 256] {
    let mut tab = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        tab[i] = enc_tab_entry(i);
        i += 1;
    }
    tab
}

const fn build_dec_tab() -> [u32; 256] {
    let mut tab = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        tab[i] = dec_tab_entry(i);
        i += 1;
    }
    tab
}

/// Linux `aes_enc_tab`.
pub const AES_ENC_TAB: [u32; 256] = build_enc_tab();
/// Linux `aes_dec_tab`.
pub const AES_DEC_TAB: [u32; 256] = build_dec_tab();

#[repr(align(64))]
struct AlignedU8Table([u8; 256]);

#[repr(align(64))]
struct AlignedU32Table([u32; 256]);

static ALIGNED_SBOX: AlignedU8Table = AlignedU8Table(CRYPTO_AES_SBOX);
static ALIGNED_INV_SBOX: AlignedU8Table = AlignedU8Table(CRYPTO_AES_INV_SBOX);
static ALIGNED_ENC_TAB: AlignedU32Table = AlignedU32Table(AES_ENC_TAB);
static ALIGNED_DEC_TAB: AlignedU32Table = AlignedU32Table(AES_DEC_TAB);

/// Linux `aes_enckey`.
#[derive(Clone)]
pub struct AesEnckey {
    /// Key length in bytes.
    pub len: u32,
    /// Number of rounds.
    pub nrounds: u32,
    rndkeys: [u32; AES_MAX_KEYLENGTH_U32],
}

/// Linux `aes_key`.
#[derive(Clone)]
pub struct AesKey {
    /// Encryption half of the prepared key.
    pub enc: AesEnckey,
    inv_rndkeys: [u32; AES_MAX_KEYLENGTH_U32],
}

/// Linux `crypto_aes_ctx`.
#[derive(Clone)]
pub struct CryptoAesCtx {
    /// Encryption round keys.
    pub key_enc: [u32; AES_MAX_KEYLENGTH_U32],
    /// Equivalent Inverse Cipher round keys.
    pub key_dec: [u32; AES_MAX_KEYLENGTH_U32],
    /// Key length in bytes.
    pub key_length: u32,
}

impl fmt::Debug for AesEnckey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesEnckey")
            .field("len", &self.len)
            .field("nrounds", &self.nrounds)
            .field("rndkeys", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for AesKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesKey")
            .field("enc", &"[REDACTED]")
            .field("inv_rndkeys", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for CryptoAesCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CryptoAesCtx")
            .field("key_enc", &"[REDACTED]")
            .field("key_dec", &"[REDACTED]")
            .field("key_length", &self.key_length)
            .finish()
    }
}

impl Drop for AesEnckey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for AesKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for CryptoAesCtx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl AesEnckey {
    /// An all-zero encryption key, ready for `aes_prepareenckey`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            len: 0,
            nrounds: 0,
            rndkeys: [0; AES_MAX_KEYLENGTH_U32],
        }
    }

    /// Zeroize encryption round keys explicitly.
    pub fn zeroize(&mut self) {
        self.len = 0;
        self.nrounds = 0;
        memzero_explicit_u32(&mut self.rndkeys);
    }
}

impl Default for AesEnckey {
    fn default() -> Self {
        Self::new()
    }
}

impl AesKey {
    /// An all-zero bidirectional key, ready for `aes_preparekey`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            enc: AesEnckey::new(),
            inv_rndkeys: [0; AES_MAX_KEYLENGTH_U32],
        }
    }

    /// Linux `aes_zeroize_key`.
    pub fn zeroize(&mut self) {
        self.enc.zeroize();
        memzero_explicit_u32(&mut self.inv_rndkeys);
    }
}

impl Default for AesKey {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoAesCtx {
    /// Linux `aes_zeroize_ctx`.
    pub fn zeroize(&mut self) {
        memzero_explicit_u32(&mut self.key_enc);
        memzero_explicit_u32(&mut self.key_dec);
        self.key_length = 0;
    }
}

/// Linux `aes_check_keylen`.
pub fn aes_check_keylen(keylen: usize) -> Result<(), Errno> {
    match keylen {
        AES_KEYSIZE_128 | AES_KEYSIZE_192 | AES_KEYSIZE_256 => Ok(()),
        _ => Err(Errno::Inval),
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

fn mul_by_x(w: u32) -> u32 {
    let x = w & 0x7f7f_7f7f;
    let y = w & 0x8080_8080;
    (x << 1) ^ (y >> 7).wrapping_mul(0x1b)
}

fn mul_by_x2(w: u32) -> u32 {
    let x = w & 0x3f3f_3f3f;
    let y = w & 0x8080_8080;
    let z = w & 0x4040_4040;
    (x << 2) ^ (y >> 7).wrapping_mul(0x36) ^ (z >> 6).wrapping_mul(0x1b)
}

fn mix_columns(x: u32) -> u32 {
    let y = mul_by_x(x) ^ x.rotate_right(16);
    y ^ (x ^ y).rotate_right(8)
}

fn inv_mix_columns(x: u32) -> u32 {
    let y = mul_by_x2(x);
    mix_columns(x ^ y ^ y.rotate_right(16))
}

fn subw(input: u32) -> u32 {
    u32::from(ALIGNED_SBOX.0[(input & 0xff) as usize])
        ^ (u32::from(ALIGNED_SBOX.0[((input >> 8) & 0xff) as usize]) << 8)
        ^ (u32::from(ALIGNED_SBOX.0[((input >> 16) & 0xff) as usize]) << 16)
        ^ (u32::from(ALIGNED_SBOX.0[((input >> 24) & 0xff) as usize]) << 24)
}

fn aes_expandkey_generic(
    rndkeys: &mut [u32; AES_MAX_KEYLENGTH_U32],
    inv_rndkeys: Option<&mut [u32; AES_MAX_KEYLENGTH_U32]>,
    in_key: &[u8],
) {
    let key_len = in_key.len();
    let kwords = key_len / 4;
    memzero_explicit_u32(rndkeys);
    for (i, word) in rndkeys.iter_mut().enumerate().take(kwords) {
        *word = le32_at(in_key, i * 4);
    }

    let mut rc = 1u32;
    for i in 0..10 {
        let rki = i * kwords;
        let rko = rki + kwords;
        rndkeys[rko] = subw(rndkeys[rki + kwords - 1]).rotate_right(8) ^ rc ^ rndkeys[rki];
        rndkeys[rko + 1] = rndkeys[rko] ^ rndkeys[rki + 1];
        rndkeys[rko + 2] = rndkeys[rko + 1] ^ rndkeys[rki + 2];
        rndkeys[rko + 3] = rndkeys[rko + 2] ^ rndkeys[rki + 3];

        if key_len == AES_KEYSIZE_192 {
            if i >= 7 {
                break;
            }
            rndkeys[rko + 4] = rndkeys[rko + 3] ^ rndkeys[rki + 4];
            rndkeys[rko + 5] = rndkeys[rko + 4] ^ rndkeys[rki + 5];
        } else if key_len == AES_KEYSIZE_256 {
            if i >= 6 {
                break;
            }
            rndkeys[rko + 4] = subw(rndkeys[rko + 3]) ^ rndkeys[rki + 4];
            rndkeys[rko + 5] = rndkeys[rko + 4] ^ rndkeys[rki + 5];
            rndkeys[rko + 6] = rndkeys[rko + 5] ^ rndkeys[rki + 6];
            rndkeys[rko + 7] = rndkeys[rko + 6] ^ rndkeys[rki + 7];
        }
        rc = mul_by_x(rc);
    }

    if let Some(inv) = inv_rndkeys {
        memzero_explicit_u32(inv);
        inv[0] = rndkeys[key_len + 24];
        inv[1] = rndkeys[key_len + 25];
        inv[2] = rndkeys[key_len + 26];
        inv[3] = rndkeys[key_len + 27];

        let mut i = 4;
        let mut j = key_len + 20;
        while j > 0 {
            inv[i] = inv_mix_columns(rndkeys[j]);
            inv[i + 1] = inv_mix_columns(rndkeys[j + 1]);
            inv[i + 2] = inv_mix_columns(rndkeys[j + 2]);
            inv[i + 3] = inv_mix_columns(rndkeys[j + 3]);
            i += 4;
            j -= 4;
        }

        inv[i] = rndkeys[0];
        inv[i + 1] = rndkeys[1];
        inv[i + 2] = rndkeys[2];
        inv[i + 3] = rndkeys[3];
    }
}

fn enc_quarterround(w: &[u32; 4], i: usize, rk: u32) -> u32 {
    rk ^ ALIGNED_ENC_TAB.0[(w[i] as u8) as usize]
        ^ ALIGNED_ENC_TAB.0[((w[(i + 1) % 4] >> 8) as u8) as usize].rotate_left(8)
        ^ ALIGNED_ENC_TAB.0[((w[(i + 2) % 4] >> 16) as u8) as usize].rotate_left(16)
        ^ ALIGNED_ENC_TAB.0[((w[(i + 3) % 4] >> 24) as u8) as usize].rotate_left(24)
}

fn enclast_quarterround(w: &[u32; 4], i: usize, rk: u32) -> u32 {
    rk ^ ((ALIGNED_ENC_TAB.0[(w[i] as u8) as usize] & 0x0000_ff00) >> 8)
        ^ (ALIGNED_ENC_TAB.0[((w[(i + 1) % 4] >> 8) as u8) as usize] & 0x0000_ff00)
        ^ ((ALIGNED_ENC_TAB.0[((w[(i + 2) % 4] >> 16) as u8) as usize] & 0x0000_ff00) << 8)
        ^ ((ALIGNED_ENC_TAB.0[((w[(i + 3) % 4] >> 24) as u8) as usize] & 0x0000_ff00) << 16)
}

fn dec_quarterround(w: &[u32; 4], i: usize, rk: u32) -> u32 {
    rk ^ ALIGNED_DEC_TAB.0[(w[i] as u8) as usize]
        ^ ALIGNED_DEC_TAB.0[((w[(i + 3) % 4] >> 8) as u8) as usize].rotate_left(8)
        ^ ALIGNED_DEC_TAB.0[((w[(i + 2) % 4] >> 16) as u8) as usize].rotate_left(16)
        ^ ALIGNED_DEC_TAB.0[((w[(i + 1) % 4] >> 24) as u8) as usize].rotate_left(24)
}

fn declast_quarterround(w: &[u32; 4], i: usize, rk: u32) -> u32 {
    rk ^ u32::from(ALIGNED_INV_SBOX.0[(w[i] as u8) as usize])
        ^ (u32::from(ALIGNED_INV_SBOX.0[((w[(i + 3) % 4] >> 8) as u8) as usize]) << 8)
        ^ (u32::from(ALIGNED_INV_SBOX.0[((w[(i + 2) % 4] >> 16) as u8) as usize]) << 16)
        ^ (u32::from(ALIGNED_INV_SBOX.0[((w[(i + 1) % 4] >> 24) as u8) as usize]) << 24)
}

fn aes_encrypt_generic(
    rndkeys: &[u32; AES_MAX_KEYLENGTH_U32],
    nrounds: u32,
    out: &mut [u8; AES_BLOCK_SIZE],
    input: &[u8; AES_BLOCK_SIZE],
) {
    if !(2..=14).contains(&nrounds) {
        out.fill(0);
        return;
    }
    let mut rkp = 0;
    let mut w = [
        le32_at(input, 0) ^ rndkeys[rkp],
        le32_at(input, 4) ^ rndkeys[rkp + 1],
        le32_at(input, 8) ^ rndkeys[rkp + 2],
        le32_at(input, 12) ^ rndkeys[rkp + 3],
    ];
    rkp += 4;
    let mut n = nrounds - 1;
    loop {
        w = [
            enc_quarterround(&w, 0, rndkeys[rkp]),
            enc_quarterround(&w, 1, rndkeys[rkp + 1]),
            enc_quarterround(&w, 2, rndkeys[rkp + 2]),
            enc_quarterround(&w, 3, rndkeys[rkp + 3]),
        ];
        rkp += 4;
        n -= 1;
        if n == 0 {
            break;
        }
    }
    put_le32(out, 0, enclast_quarterround(&w, 0, rndkeys[rkp]));
    put_le32(out, 4, enclast_quarterround(&w, 1, rndkeys[rkp + 1]));
    put_le32(out, 8, enclast_quarterround(&w, 2, rndkeys[rkp + 2]));
    put_le32(out, 12, enclast_quarterround(&w, 3, rndkeys[rkp + 3]));
}

fn aes_decrypt_generic(
    inv_rndkeys: &[u32; AES_MAX_KEYLENGTH_U32],
    nrounds: u32,
    out: &mut [u8; AES_BLOCK_SIZE],
    input: &[u8; AES_BLOCK_SIZE],
) {
    if !(2..=14).contains(&nrounds) {
        out.fill(0);
        return;
    }
    let mut rkp = 0;
    let mut w = [
        le32_at(input, 0) ^ inv_rndkeys[rkp],
        le32_at(input, 4) ^ inv_rndkeys[rkp + 1],
        le32_at(input, 8) ^ inv_rndkeys[rkp + 2],
        le32_at(input, 12) ^ inv_rndkeys[rkp + 3],
    ];
    rkp += 4;
    let mut n = nrounds - 1;
    loop {
        w = [
            dec_quarterround(&w, 0, inv_rndkeys[rkp]),
            dec_quarterround(&w, 1, inv_rndkeys[rkp + 1]),
            dec_quarterround(&w, 2, inv_rndkeys[rkp + 2]),
            dec_quarterround(&w, 3, inv_rndkeys[rkp + 3]),
        ];
        rkp += 4;
        n -= 1;
        if n == 0 {
            break;
        }
    }
    put_le32(out, 0, declast_quarterround(&w, 0, inv_rndkeys[rkp]));
    put_le32(out, 4, declast_quarterround(&w, 1, inv_rndkeys[rkp + 1]));
    put_le32(out, 8, declast_quarterround(&w, 2, inv_rndkeys[rkp + 2]));
    put_le32(out, 12, declast_quarterround(&w, 3, inv_rndkeys[rkp + 3]));
}

/// Linux `aes_expandkey`.
pub fn aes_expandkey(ctx: &mut CryptoAesCtx, in_key: &[u8]) -> Result<(), Errno> {
    aes_check_keylen(in_key.len())?;
    ctx.key_length = in_key.len() as u32;
    aes_expandkey_generic(&mut ctx.key_enc, Some(&mut ctx.key_dec), in_key);
    Ok(())
}

/// Linux `aes_preparekey`.
pub fn aes_preparekey(key: &mut AesKey, in_key: &[u8]) -> Result<(), Errno> {
    aes_check_keylen(in_key.len())?;
    key.enc.len = in_key.len() as u32;
    key.enc.nrounds = 6 + (in_key.len() as u32) / 4;
    aes_expandkey_generic(&mut key.enc.rndkeys, Some(&mut key.inv_rndkeys), in_key);
    Ok(())
}

/// Linux `aes_prepareenckey`.
pub fn aes_prepareenckey(key: &mut AesEnckey, in_key: &[u8]) -> Result<(), Errno> {
    aes_check_keylen(in_key.len())?;
    key.len = in_key.len() as u32;
    key.nrounds = 6 + (in_key.len() as u32) / 4;
    aes_expandkey_generic(&mut key.rndkeys, None, in_key);
    Ok(())
}

/// Linux `aes_encrypt`.
pub fn aes_encrypt(key: &AesEnckey, out: &mut [u8; AES_BLOCK_SIZE], input: &[u8; AES_BLOCK_SIZE]) {
    let mut block = *input;
    aes_encrypt_generic(&key.rndkeys, key.nrounds, out, &block);
    memzero_explicit(&mut block);
}

/// Linux `aes_decrypt`.
pub fn aes_decrypt(key: &AesKey, out: &mut [u8; AES_BLOCK_SIZE], input: &[u8; AES_BLOCK_SIZE]) {
    let mut block = *input;
    aes_decrypt_generic(&key.inv_rndkeys, key.enc.nrounds, out, &block);
    memzero_explicit(&mut block);
}

fn block_len(len: usize) -> usize {
    len - (len % AES_BLOCK_SIZE)
}

/// Linux `aes_ecb_encrypt`. Length is rounded down to a multiple of 16.
pub fn aes_ecb_encrypt(dst: &mut [u8], src: &[u8], key: &AesEnckey) {
    let len = block_len(dst.len().min(src.len()));
    let mut offset = 0;
    while offset < len {
        let mut input = [0u8; AES_BLOCK_SIZE];
        let mut output = [0u8; AES_BLOCK_SIZE];
        input.copy_from_slice(&src[offset..offset + AES_BLOCK_SIZE]);
        aes_encrypt(key, &mut output, &input);
        dst[offset..offset + AES_BLOCK_SIZE].copy_from_slice(&output);
        offset += AES_BLOCK_SIZE;
    }
}

/// Linux `aes_ecb_decrypt`. Length is rounded down to a multiple of 16.
pub fn aes_ecb_decrypt(dst: &mut [u8], src: &[u8], key: &AesKey) {
    let len = block_len(dst.len().min(src.len()));
    let mut offset = 0;
    while offset < len {
        let mut input = [0u8; AES_BLOCK_SIZE];
        let mut output = [0u8; AES_BLOCK_SIZE];
        input.copy_from_slice(&src[offset..offset + AES_BLOCK_SIZE]);
        aes_decrypt(key, &mut output, &input);
        dst[offset..offset + AES_BLOCK_SIZE].copy_from_slice(&output);
        offset += AES_BLOCK_SIZE;
    }
}

/// In-place Linux `aes_ecb_encrypt`.
pub fn aes_ecb_encrypt_in_place(buf: &mut [u8], key: &AesEnckey) {
    let len = block_len(buf.len());
    let mut offset = 0;
    while offset < len {
        let mut input = [0u8; AES_BLOCK_SIZE];
        let mut output = [0u8; AES_BLOCK_SIZE];
        input.copy_from_slice(&buf[offset..offset + AES_BLOCK_SIZE]);
        aes_encrypt(key, &mut output, &input);
        buf[offset..offset + AES_BLOCK_SIZE].copy_from_slice(&output);
        offset += AES_BLOCK_SIZE;
    }
}

/// In-place Linux `aes_ecb_decrypt`.
pub fn aes_ecb_decrypt_in_place(buf: &mut [u8], key: &AesKey) {
    let len = block_len(buf.len());
    let mut offset = 0;
    while offset < len {
        let mut input = [0u8; AES_BLOCK_SIZE];
        let mut output = [0u8; AES_BLOCK_SIZE];
        input.copy_from_slice(&buf[offset..offset + AES_BLOCK_SIZE]);
        aes_decrypt(key, &mut output, &input);
        buf[offset..offset + AES_BLOCK_SIZE].copy_from_slice(&output);
        offset += AES_BLOCK_SIZE;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    const PTEXT: [u8; 64] = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17,
        0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
        0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a,
        0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b,
        0xe6, 0x6c, 0x37, 0x10,
    ];
    const CTEXT128: [u8; 64] = [
        0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef,
        0x97, 0xf5, 0xd3, 0xd5, 0x85, 0x03, 0xb9, 0x69, 0x9d, 0xe7, 0x85, 0x89, 0x5a, 0x96, 0xfd,
        0xba, 0xaf, 0x43, 0xb1, 0xcd, 0x7f, 0x59, 0x8e, 0xce, 0x23, 0x88, 0x1b, 0x00, 0xe3, 0xed,
        0x03, 0x06, 0x88, 0x7b, 0x0c, 0x78, 0x5e, 0x27, 0xe8, 0xad, 0x3f, 0x82, 0x23, 0x20, 0x71,
        0x04, 0x72, 0x5d, 0xd4,
    ];
    const CTEXT192: [u8; 64] = [
        0xbd, 0x33, 0x4f, 0x1d, 0x6e, 0x45, 0xf2, 0x5f, 0xf7, 0x12, 0xa2, 0x14, 0x57, 0x1f, 0xa5,
        0xcc, 0x97, 0x41, 0x04, 0x84, 0x6d, 0x0a, 0xd3, 0xad, 0x77, 0x34, 0xec, 0xb3, 0xec, 0xee,
        0x4e, 0xef, 0xef, 0x7a, 0xfd, 0x22, 0x70, 0xe2, 0xe6, 0x0a, 0xdc, 0xe0, 0xba, 0x2f, 0xac,
        0xe6, 0x44, 0x4e, 0x9a, 0x4b, 0x41, 0xba, 0x73, 0x8d, 0x6c, 0x72, 0xfb, 0x16, 0x69, 0x16,
        0x03, 0xc1, 0x8e, 0x0e,
    ];
    const CTEXT256: [u8; 64] = [
        0xf3, 0xee, 0xd1, 0xbd, 0xb5, 0xd2, 0xa0, 0x3c, 0x06, 0x4b, 0x5a, 0x7e, 0x3d, 0xb1, 0x81,
        0xf8, 0x59, 0x1c, 0xcb, 0x10, 0xd4, 0x10, 0xed, 0x26, 0xdc, 0x5b, 0xa7, 0x4a, 0x31, 0x36,
        0x28, 0x70, 0xb6, 0xed, 0x21, 0xb9, 0x9c, 0xa6, 0xf4, 0xf9, 0xf1, 0x53, 0xe7, 0xb1, 0xbe,
        0xaf, 0xed, 0x1d, 0x23, 0x30, 0x4b, 0x7a, 0x39, 0xf9, 0xf3, 0xff, 0x06, 0x7d, 0x8d, 0x8f,
        0x9e, 0x24, 0xec, 0xc7,
    ];

    fn empty_enckey() -> AesEnckey {
        AesEnckey {
            len: 0,
            nrounds: 0,
            rndkeys: [0; AES_MAX_KEYLENGTH_U32],
        }
    }

    fn empty_key() -> AesKey {
        AesKey {
            enc: empty_enckey(),
            inv_rndkeys: [0; AES_MAX_KEYLENGTH_U32],
        }
    }

    #[test]
    fn aes_tables_match_linux() {
        assert_eq!(AES_ENC_TAB[0], 0xa563_63c6);
        assert_eq!(AES_ENC_TAB[255], 0x3a16_162c);
        assert_eq!(AES_DEC_TAB[0], 0x50a7_f451);
        assert_eq!(AES_DEC_TAB[255], 0x4257_b8d0);
        assert_eq!(CRYPTO_AES_SBOX[0], 0x63);
        assert_eq!(CRYPTO_AES_INV_SBOX[0x63], 0x00);
    }

    #[test]
    fn aes_ecb_matches_linux_kunit_sp800_38a() {
        let cases: [(&[u8], &[u8; 64]); 3] = [
            (&KEY128, &CTEXT128),
            (&KEY192, &CTEXT192),
            (&KEY256, &CTEXT256),
        ];
        for (raw, expected) in cases {
            let mut key = empty_key();
            let mut enckey = empty_enckey();
            aes_preparekey(&mut key, raw).unwrap();
            aes_prepareenckey(&mut enckey, raw).unwrap();
            let mut ctext = [0u8; 64];
            aes_ecb_encrypt(&mut ctext, &PTEXT, &enckey);
            assert_eq!(&ctext, expected);
            let mut ptext = [0u8; 64];
            aes_ecb_decrypt(&mut ptext, &ctext, &key);
            assert_eq!(ptext, PTEXT);

            let mut inplace = PTEXT;
            aes_ecb_encrypt_in_place(&mut inplace, &key.enc);
            assert_eq!(&inplace, expected);
            aes_ecb_decrypt_in_place(&mut inplace, &key);
            assert_eq!(inplace, PTEXT);
        }
    }

    #[test]
    fn aes_block_cipher_matches_fips_and_nist() {
        let fips_key = *b"fips test key\0\0\0";
        let fips_data = *b"fips test data\0\0";
        let fips_ctext = [
            0x47, 0x76, 0x48, 0xaf, 0x1b, 0xd8, 0x4c, 0xe6, 0xb5, 0xa7, 0x20, 0x8d, 0x64, 0x88,
            0xbc, 0x3f,
        ];
        let mut key = empty_key();
        aes_preparekey(&mut key, &fips_key).unwrap();
        let mut out = [0u8; AES_BLOCK_SIZE];
        aes_encrypt(&key.enc, &mut out, &fips_data);
        assert_eq!(out, fips_ctext);
        let ctext = out;
        aes_decrypt(&key, &mut out, &ctext);
        assert_eq!(out, fips_data);

        let nist_pt = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let nist_ct = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];
        aes_preparekey(&mut key, &KEY128).unwrap();
        aes_encrypt(&key.enc, &mut out, &nist_pt);
        assert_eq!(out, nist_ct);
        let ctext = out;
        aes_decrypt(&key, &mut out, &ctext);
        assert_eq!(out, nist_pt);
    }

    #[test]
    fn aes_rejects_bad_key_lengths_and_expandkey_matches() {
        let mut key = empty_key();
        assert_eq!(aes_preparekey(&mut key, &[0; 15]), Err(Errno::Inval));
        assert_eq!(aes_preparekey(&mut key, &[0; 20]), Err(Errno::Inval));
        let mut ctx = CryptoAesCtx {
            key_enc: [0; AES_MAX_KEYLENGTH_U32],
            key_dec: [0; AES_MAX_KEYLENGTH_U32],
            key_length: 0,
        };
        aes_expandkey(&mut ctx, &KEY128).unwrap();
        aes_preparekey(&mut key, &KEY128).unwrap();
        assert_eq!(ctx.key_enc, key.enc.rndkeys);
        assert_eq!(ctx.key_dec, key.inv_rndkeys);
        assert_eq!(ctx.key_length, 16);
        ctx.zeroize();
        key.zeroize();
        assert_eq!(ctx.key_length, 0);
        assert_eq!(key.enc.nrounds, 0);
    }

    #[test]
    fn aes_lookup_tables_are_64_byte_aligned() {
        assert_eq!((core::ptr::from_ref(&ALIGNED_SBOX.0) as usize) % 64, 0);
        assert_eq!((core::ptr::from_ref(&ALIGNED_INV_SBOX.0) as usize) % 64, 0);
        assert_eq!((core::ptr::from_ref(&ALIGNED_ENC_TAB.0) as usize) % 64, 0);
        assert_eq!((core::ptr::from_ref(&ALIGNED_DEC_TAB.0) as usize) % 64, 0);
    }

    #[test]
    fn aes_redacted_debug_hides_key_material() {
        struct Buf {
            data: [u8; 128],
            len: usize,
        }
        impl core::fmt::Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                let n = bytes.len().min(self.data.len() - self.len);
                self.data[self.len..self.len + n].copy_from_slice(&bytes[..n]);
                self.len += n;
                Ok(())
            }
        }
        let mut key = AesKey::new();
        aes_preparekey(&mut key, &KEY128).unwrap();
        let mut buf = Buf {
            data: [0; 128],
            len: 0,
        };
        let _ = core::fmt::write(&mut buf, format_args!("{key:?}"));
        let text = core::str::from_utf8(&buf.data[..buf.len]).unwrap();
        assert!(text.contains("[REDACTED]"));
        let mut word_buf = Buf {
            data: [0; 128],
            len: 0,
        };
        let _ = core::fmt::write(&mut word_buf, format_args!("{}", key.enc.rndkeys[0]));
        let leaked = core::str::from_utf8(&word_buf.data[..word_buf.len]).unwrap();
        assert!(!text.contains(leaked));
    }
}
