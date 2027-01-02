// SPDX-License-Identifier: GPL-2.0-or-later
//! DES and Triple DES EDE matching Linux `lib/crypto/des.c`.
//!
//! DES keys are 8 bytes and DES3-EDE keys are 24 bytes. Blocks are 8 bytes.
//! `des_expand_key` returns `ENOKEY` for a weak key after filling the schedule.
//! This port has no FIPS mode, so DES3 weak keys also return `ENOKEY`.

use core::fmt;

use crate::errno::Errno;
use crate::memneq::memzero_explicit_u32;

include!("des_tables.rs");

/// Linux `DES_KEY_SIZE`.
pub const DES_KEY_SIZE: usize = 8;
/// Linux `DES_BLOCK_SIZE`.
pub const DES_BLOCK_SIZE: usize = 8;
/// Linux `DES_EXPKEY_WORDS`.
pub const DES_EXPKEY_WORDS: usize = 32;
/// Linux `DES3_EDE_KEY_SIZE`.
pub const DES3_EDE_KEY_SIZE: usize = 24;
/// Linux `DES3_EDE_EXPKEY_WORDS`.
pub const DES3_EDE_EXPKEY_WORDS: usize = 96;

/// Linux `des_ctx`.
#[derive(Clone)]
pub struct DesCtx {
    /// Expanded key schedule.
    pub expkey: [u32; DES_EXPKEY_WORDS],
}

/// Linux `des3_ede_ctx`.
#[derive(Clone)]
pub struct Des3EdeCtx {
    /// Expanded key schedule.
    pub expkey: [u32; DES3_EDE_EXPKEY_WORDS],
}

impl fmt::Debug for DesCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesCtx")
            .field("expkey", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for Des3EdeCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Des3EdeCtx")
            .field("expkey", &"[REDACTED]")
            .finish()
    }
}

impl DesCtx {
    /// Explicitly zeroize the DES expanded key schedule.
    pub fn zeroize(&mut self) {
        memzero_explicit_u32(&mut self.expkey);
    }
}

impl Des3EdeCtx {
    /// Explicitly zeroize the 3DES expanded key schedule.
    pub fn zeroize(&mut self) {
        memzero_explicit_u32(&mut self.expkey);
    }
}

impl Drop for DesCtx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for Des3EdeCtx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn rol32(x: u32, r: u32) -> u32 {
    x.rotate_left(r)
}

fn ror32(x: u32, r: u32) -> u32 {
    x.rotate_right(r)
}

fn le32(src: &[u8]) -> u32 {
    u32::from_le_bytes([src[0], src[1], src[2], src[3]])
}

fn put_le32(dst: &mut [u8], value: u32) {
    dst[..4].copy_from_slice(&value.to_le_bytes());
}

fn ip(l: &mut u32, r: &mut u32) {
    *r = rol32(*r, 4);
    let mut t = *l;
    *l ^= *r;
    *l &= 0xf0f0_f0f0;
    *r ^= *l;
    *l ^= t;
    *r = rol32(*r, 12);
    t = *l;
    *l ^= *r;
    *l &= 0xffff_0000;
    *r ^= *l;
    *l ^= t;
    *r = ror32(*r, 14);
    t = *l;
    *l ^= *r;
    *l &= 0xcccc_cccc;
    *r ^= *l;
    *l ^= t;
    *r = rol32(*r, 6);
    t = *l;
    *l ^= *r;
    *l &= 0xff00_ff00;
    *r ^= *l;
    *l ^= t;
    *r = ror32(*r, 7);
    t = *l;
    *l ^= *r;
    *l &= 0xaaaa_aaaa;
    *r ^= *l;
    *l ^= t;
    *l = rol32(*l, 1);
}

fn fp(l: &mut u32, r: &mut u32) {
    *l = ror32(*l, 1);
    let mut t = *l;
    *l ^= *r;
    *l &= 0xaaaa_aaaa;
    *r ^= *l;
    *l ^= t;
    *r = rol32(*r, 7);
    t = *l;
    *l ^= *r;
    *l &= 0xff00_ff00;
    *r ^= *l;
    *l ^= t;
    *r = ror32(*r, 6);
    t = *l;
    *l ^= *r;
    *l &= 0xcccc_cccc;
    *r ^= *l;
    *l ^= t;
    *r = rol32(*r, 14);
    t = *l;
    *l ^= *r;
    *l &= 0xffff_0000;
    *r ^= *l;
    *l ^= t;
    *r = ror32(*r, 12);
    t = *l;
    *l ^= *r;
    *l &= 0xf0f0_f0f0;
    *r ^= *l;
    *l ^= t;
    *r = ror32(*r, 4);
}

fn round(l: &mut u32, r: u32, key: &[u32], k: &mut isize, step: isize) {
    let idx = *k as usize;
    let mut b = key[idx];
    let mut a = key[idx + 1];
    *k += step;
    b ^= r;
    a ^= r;
    b &= 0x3f3f_3f3f;
    a = ror32(a, 4);
    *l ^= S8[(b & 0xff) as usize];
    a &= 0x3f3f_3f3f;
    *l ^= S6[((b >> 8) & 0xff) as usize];
    b >>= 16;
    *l ^= S7[(a & 0xff) as usize];
    *l ^= S5[((a >> 8) & 0xff) as usize];
    a >>= 16;
    *l ^= S4[(b & 0xff) as usize];
    *l ^= S2[((b >> 8) & 0xff) as usize];
    *l ^= S3[(a & 0xff) as usize];
    *l ^= S1[((a >> 8) & 0xff) as usize];
}

fn des_pc2(base: usize, a: usize, b: usize, c: usize, d: usize) -> u32 {
    PC2[base + 2 * d + 3] | PC2[base + 2 * c + 2] | PC2[base + 2 * b + 1] | PC2[base + 2 * a]
}

fn des_ekey(pe: &mut [u32], key: &[u8]) -> bool {
    let mut d = usize::from(key[4]);
    d &= 0x0e;
    d <<= 4;
    d |= usize::from(key[0] & 0x1e);
    d = usize::from(PC1[d]);
    let mut c = usize::from(key[5]);
    c &= 0x0e;
    c <<= 4;
    c |= usize::from(key[1] & 0x1e);
    c = usize::from(PC1[c]);
    let mut b = usize::from(key[6]);
    b &= 0x0e;
    b <<= 4;
    b |= usize::from(key[2] & 0x1e);
    b = usize::from(PC1[b]);
    let mut a = usize::from(key[7]);
    a &= 0x0e;
    a <<= 4;
    a |= usize::from(key[3] & 0x1e);
    a = usize::from(PC1[a]);

    pe[15 * 2] = des_pc2(0, a, b, c, d);
    d = usize::from(RS[d]);
    pe[14 * 2] = des_pc2(0, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[13 * 2] = des_pc2(0, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[12 * 2] = des_pc2(0, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[11 * 2] = des_pc2(0, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[10 * 2] = des_pc2(0, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[9 * 2] = des_pc2(0, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[8 * 2] = des_pc2(0, d, a, b, c);
    c = usize::from(RS[c]);
    pe[7 * 2] = des_pc2(0, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[6 * 2] = des_pc2(0, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[5 * 2] = des_pc2(0, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[4 * 2] = des_pc2(0, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[3 * 2] = des_pc2(0, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[2 * 2] = des_pc2(0, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[2] = des_pc2(0, c, d, a, b);
    b = usize::from(RS[b]);
    pe[0] = des_pc2(0, b, c, d, a);

    let mut w = (a ^ c) | (b ^ d) | (usize::from(RS[a]) ^ c) | (b ^ usize::from(RS[d]));

    d = usize::from(key[0]);
    d &= 0xe0;
    d >>= 4;
    d |= usize::from(key[4] & 0xf0);
    d = usize::from(PC1[d + 1]);
    c = usize::from(key[1]);
    c &= 0xe0;
    c >>= 4;
    c |= usize::from(key[5] & 0xf0);
    c = usize::from(PC1[c + 1]);
    b = usize::from(key[2]);
    b &= 0xe0;
    b >>= 4;
    b |= usize::from(key[6] & 0xf0);
    b = usize::from(PC1[b + 1]);
    a = usize::from(key[3]);
    a &= 0xe0;
    a >>= 4;
    a |= usize::from(key[7] & 0xf0);
    a = usize::from(PC1[a + 1]);

    w |= (a ^ c) | (b ^ d) | (usize::from(RS[a]) ^ c) | (b ^ usize::from(RS[d]));

    pe[15 * 2 + 1] = des_pc2(512, a, b, c, d);
    d = usize::from(RS[d]);
    pe[14 * 2 + 1] = des_pc2(512, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[13 * 2 + 1] = des_pc2(512, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[12 * 2 + 1] = des_pc2(512, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[11 * 2 + 1] = des_pc2(512, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[10 * 2 + 1] = des_pc2(512, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[9 * 2 + 1] = des_pc2(512, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[8 * 2 + 1] = des_pc2(512, d, a, b, c);
    c = usize::from(RS[c]);
    pe[7 * 2 + 1] = des_pc2(512, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[6 * 2 + 1] = des_pc2(512, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[5 * 2 + 1] = des_pc2(512, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[4 * 2 + 1] = des_pc2(512, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[3 * 2 + 1] = des_pc2(512, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[2 * 2 + 1] = des_pc2(512, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[3] = des_pc2(512, c, d, a, b);
    b = usize::from(RS[b]);
    pe[1] = des_pc2(512, b, c, d, a);

    for round_i in 0..16 {
        let mut left = pe[2 * round_i];
        let mut right = pe[2 * round_i + 1];
        let mut mix = left ^ right;
        mix &= 0xffff_0000;
        left ^= mix;
        right ^= mix;
        right = rol32(right, 18);
        pe[2 * round_i] = left;
        pe[2 * round_i + 1] = right;
    }
    w != 0
}

fn dkey(pe: &mut [u32], key: &[u8]) {
    let mut d = usize::from(key[4]);
    d &= 0x0e;
    d <<= 4;
    d |= usize::from(key[0] & 0x1e);
    d = usize::from(PC1[d]);
    let mut c = usize::from(key[5]);
    c &= 0x0e;
    c <<= 4;
    c |= usize::from(key[1] & 0x1e);
    c = usize::from(PC1[c]);
    let mut b = usize::from(key[6]);
    b &= 0x0e;
    b <<= 4;
    b |= usize::from(key[2] & 0x1e);
    b = usize::from(PC1[b]);
    let mut a = usize::from(key[7]);
    a &= 0x0e;
    a <<= 4;
    a |= usize::from(key[3] & 0x1e);
    a = usize::from(PC1[a]);

    pe[0] = des_pc2(0, a, b, c, d);
    d = usize::from(RS[d]);
    pe[2] = des_pc2(0, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[4] = des_pc2(0, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[6] = des_pc2(0, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[8] = des_pc2(0, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[10] = des_pc2(0, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[12] = des_pc2(0, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[14] = des_pc2(0, d, a, b, c);
    c = usize::from(RS[c]);
    pe[16] = des_pc2(0, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[18] = des_pc2(0, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[20] = des_pc2(0, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[22] = des_pc2(0, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[24] = des_pc2(0, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[26] = des_pc2(0, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[28] = des_pc2(0, c, d, a, b);
    b = usize::from(RS[b]);
    pe[30] = des_pc2(0, b, c, d, a);

    d = usize::from(key[0]);
    d &= 0xe0;
    d >>= 4;
    d |= usize::from(key[4] & 0xf0);
    d = usize::from(PC1[d + 1]);
    c = usize::from(key[1]);
    c &= 0xe0;
    c >>= 4;
    c |= usize::from(key[5] & 0xf0);
    c = usize::from(PC1[c + 1]);
    b = usize::from(key[2]);
    b &= 0xe0;
    b >>= 4;
    b |= usize::from(key[6] & 0xf0);
    b = usize::from(PC1[b + 1]);
    a = usize::from(key[3]);
    a &= 0xe0;
    a >>= 4;
    a |= usize::from(key[7] & 0xf0);
    a = usize::from(PC1[a + 1]);

    pe[1] = des_pc2(512, a, b, c, d);
    d = usize::from(RS[d]);
    pe[3] = des_pc2(512, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[5] = des_pc2(512, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[7] = des_pc2(512, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[9] = des_pc2(512, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[11] = des_pc2(512, d, a, b, c);
    c = usize::from(RS[c]);
    b = usize::from(RS[b]);
    pe[13] = des_pc2(512, b, c, d, a);
    a = usize::from(RS[a]);
    d = usize::from(RS[d]);
    pe[15] = des_pc2(512, d, a, b, c);
    c = usize::from(RS[c]);
    pe[17] = des_pc2(512, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[19] = des_pc2(512, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[21] = des_pc2(512, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[23] = des_pc2(512, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[25] = des_pc2(512, c, d, a, b);
    b = usize::from(RS[b]);
    a = usize::from(RS[a]);
    pe[27] = des_pc2(512, a, b, c, d);
    d = usize::from(RS[d]);
    c = usize::from(RS[c]);
    pe[29] = des_pc2(512, c, d, a, b);
    b = usize::from(RS[b]);
    pe[31] = des_pc2(512, b, c, d, a);

    for round_i in 0..16 {
        let mut left = pe[2 * round_i];
        let mut right = pe[2 * round_i + 1];
        let mut mix = left ^ right;
        mix &= 0xffff_0000;
        left ^= mix;
        right ^= mix;
        right = rol32(right, 18);
        pe[2 * round_i] = left;
        pe[2 * round_i + 1] = right;
    }
}

fn des3_ede_verify_key(key: &[u8]) -> Result<(), Errno> {
    let k0 = le32(&key[0..4]);
    let k1 = le32(&key[4..8]);
    let k2 = le32(&key[8..12]);
    let k3 = le32(&key[12..16]);
    let k4 = le32(&key[16..20]);
    let k5 = le32(&key[20..24]);
    if (k0 ^ k2) | (k1 ^ k3) == 0 || (k2 ^ k4) | (k3 ^ k5) == 0 {
        return Err(Errno::Nokey);
    }
    Ok(())
}

/// Linux `des_expand_key`.
pub fn des_expand_key(ctx: &mut DesCtx, key: &[u8]) -> Result<(), Errno> {
    if key.len() != DES_KEY_SIZE {
        return Err(Errno::Inval);
    }
    if des_ekey(&mut ctx.expkey, key) {
        Ok(())
    } else {
        Err(Errno::Nokey)
    }
}

/// Linux `des_encrypt`.
pub fn des_encrypt(ctx: &DesCtx, dst: &mut [u8; DES_BLOCK_SIZE], src: &[u8; DES_BLOCK_SIZE]) {
    let mut l = le32(src);
    let mut r = le32(&src[4..]);
    ip(&mut l, &mut r);
    let mut k = 0isize;
    for _ in 0..8 {
        round(&mut l, r, &ctx.expkey, &mut k, 2);
        round(&mut r, l, &ctx.expkey, &mut k, 2);
    }
    fp(&mut r, &mut l);
    put_le32(dst, r);
    put_le32(&mut dst[4..], l);
}

/// Linux `des_decrypt`.
pub fn des_decrypt(ctx: &DesCtx, dst: &mut [u8; DES_BLOCK_SIZE], src: &[u8; DES_BLOCK_SIZE]) {
    let mut l = le32(src);
    let mut r = le32(&src[4..]);
    ip(&mut l, &mut r);
    let mut k = (DES_EXPKEY_WORDS - 2) as isize;
    for _ in 0..8 {
        round(&mut l, r, &ctx.expkey, &mut k, -2);
        round(&mut r, l, &ctx.expkey, &mut k, -2);
    }
    fp(&mut r, &mut l);
    put_le32(dst, r);
    put_le32(&mut dst[4..], l);
}

/// Linux `des3_ede_expand_key`.
pub fn des3_ede_expand_key(ctx: &mut Des3EdeCtx, key: &[u8]) -> Result<(), Errno> {
    if key.len() != DES3_EDE_KEY_SIZE {
        return Err(Errno::Inval);
    }
    let verified = des3_ede_verify_key(key);
    des_ekey(&mut ctx.expkey[..DES_EXPKEY_WORDS], &key[..DES_KEY_SIZE]);
    dkey(
        &mut ctx.expkey[DES_EXPKEY_WORDS..2 * DES_EXPKEY_WORDS],
        &key[DES_KEY_SIZE..2 * DES_KEY_SIZE],
    );
    des_ekey(
        &mut ctx.expkey[2 * DES_EXPKEY_WORDS..],
        &key[2 * DES_KEY_SIZE..],
    );
    verified
}

/// Linux `des3_ede_encrypt`.
pub fn des3_ede_encrypt(
    ctx: &Des3EdeCtx,
    dst: &mut [u8; DES_BLOCK_SIZE],
    src: &[u8; DES_BLOCK_SIZE],
) {
    let mut l = le32(src);
    let mut r = le32(&src[4..]);
    ip(&mut l, &mut r);
    let mut k = 0isize;
    for _ in 0..8 {
        round(&mut l, r, &ctx.expkey, &mut k, 2);
        round(&mut r, l, &ctx.expkey, &mut k, 2);
    }
    for _ in 0..8 {
        round(&mut r, l, &ctx.expkey, &mut k, 2);
        round(&mut l, r, &ctx.expkey, &mut k, 2);
    }
    for _ in 0..8 {
        round(&mut l, r, &ctx.expkey, &mut k, 2);
        round(&mut r, l, &ctx.expkey, &mut k, 2);
    }
    fp(&mut r, &mut l);
    put_le32(dst, r);
    put_le32(&mut dst[4..], l);
}

/// Linux `des3_ede_decrypt`.
pub fn des3_ede_decrypt(
    ctx: &Des3EdeCtx,
    dst: &mut [u8; DES_BLOCK_SIZE],
    src: &[u8; DES_BLOCK_SIZE],
) {
    let mut l = le32(src);
    let mut r = le32(&src[4..]);
    ip(&mut l, &mut r);
    let mut k = (DES3_EDE_EXPKEY_WORDS - 2) as isize;
    for _ in 0..8 {
        round(&mut l, r, &ctx.expkey, &mut k, -2);
        round(&mut r, l, &ctx.expkey, &mut k, -2);
    }
    for _ in 0..8 {
        round(&mut r, l, &ctx.expkey, &mut k, -2);
        round(&mut l, r, &ctx.expkey, &mut k, -2);
    }
    for _ in 0..8 {
        round(&mut l, r, &ctx.expkey, &mut k, -2);
        round(&mut r, l, &ctx.expkey, &mut k, -2);
    }
    fp(&mut r, &mut l);
    put_le32(dst, r);
    put_le32(&mut dst[4..], l);
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("des_kunit_data.rs");

    fn ecb_matches(mut crypt: impl FnMut(&mut [u8; 8], &[u8; 8]), input: &[u8], expect: &[u8]) {
        assert_eq!(input.len(), expect.len());
        for (src, want) in input
            .as_chunks::<8>()
            .0
            .iter()
            .zip(expect.as_chunks::<8>().0.iter())
        {
            let mut block_in = [0u8; 8];
            let mut block_out = [0u8; 8];
            block_in.copy_from_slice(src);
            crypt(&mut block_out, &block_in);
            assert_eq!(&block_out, want);
        }
    }

    #[test]
    fn des_matches_linux_testmgr_vectors() {
        for vec in DES_VECS {
            let mut ctx = DesCtx {
                expkey: [0; DES_EXPKEY_WORDS],
            };
            let err = des_expand_key(&mut ctx, vec.key);
            if vec.weak {
                assert_eq!(err, Err(Errno::Nokey));
                continue;
            }
            assert_eq!(err, Ok(()));
            ecb_matches(|dst, src| des_encrypt(&ctx, dst, src), vec.ptext, vec.ctext);
            ecb_matches(|dst, src| des_decrypt(&ctx, dst, src), vec.ctext, vec.ptext);
        }
    }

    #[test]
    fn des3_matches_linux_testmgr_vectors() {
        for vec in DES3_VECS {
            let mut ctx = Des3EdeCtx {
                expkey: [0; DES3_EDE_EXPKEY_WORDS],
            };
            assert_eq!(des3_ede_expand_key(&mut ctx, vec.key), Ok(()));
            ecb_matches(
                |dst, src| des3_ede_encrypt(&ctx, dst, src),
                vec.ptext,
                vec.ctext,
            );
            ecb_matches(
                |dst, src| des3_ede_decrypt(&ctx, dst, src),
                vec.ctext,
                vec.ptext,
            );
        }
    }

    #[test]
    fn des_rejects_bad_key_lengths() {
        let mut ctx = DesCtx {
            expkey: [0; DES_EXPKEY_WORDS],
        };
        assert_eq!(des_expand_key(&mut ctx, &[0; 7]), Err(Errno::Inval));
        let mut ctx3 = Des3EdeCtx {
            expkey: [0; DES3_EDE_EXPKEY_WORDS],
        };
        assert_eq!(des3_ede_expand_key(&mut ctx3, &[0; 16]), Err(Errno::Inval));
    }

    #[test]
    fn des_pcbc_matches_rxrpc_kunit() {
        let mut key = [0u8; 8];
        let mut iv = [0u8; 8];
        let mut data = [0u8; 24];
        for i in 0..8 {
            key[i] = i as u8;
            iv[i] = 255 - i as u8;
        }
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let mut ctx = DesCtx {
            expkey: [0; DES_EXPKEY_WORDS],
        };
        assert_eq!(des_expand_key(&mut ctx, &key), Ok(()));
        for chunk in data.as_chunks_mut::<8>().0 {
            let mut ctext = [0u8; 8];
            ctext.copy_from_slice(chunk);
            let mut ptext = [0u8; 8];
            des_decrypt(&ctx, &mut ptext, &ctext);
            for i in 0..8 {
                ptext[i] ^= iv[i];
                chunk[i] = ptext[i];
                iv[i] = ptext[i] ^ ctext[i];
            }
        }
        assert_eq!(
            data,
            [
                0xc8, 0xe2, 0x3c, 0xdf, 0x80, 0x61, 0x8a, 0xad, 0xa5, 0x52, 0xb4, 0x20, 0x74, 0x32,
                0x1f, 0xe4, 0x2c, 0x15, 0x7d, 0x21, 0x57, 0xda, 0x3f, 0x31,
            ]
        );
    }
}
