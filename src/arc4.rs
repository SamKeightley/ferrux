// SPDX-License-Identifier: GPL-2.0-or-later
//! ARC4 matching Linux `lib/crypto/arc4.c`.
//!
//! Keys are 1 to 256 bytes. Encryption and decryption are the same XOR
//! keystream. A zero-length crypt call leaves the context unchanged.

use core::fmt;

use crate::errno::Errno;
use crate::memneq::memzero_explicit;

/// Linux `ARC4_MIN_KEY_SIZE`.
pub const ARC4_MIN_KEY_SIZE: usize = 1;
/// Linux `ARC4_MAX_KEY_SIZE`.
pub const ARC4_MAX_KEY_SIZE: usize = 256;

/// Linux `arc4_ctx`.
#[derive(Clone)]
pub struct Arc4Ctx {
    s: [u8; 256],
    x: u32,
    y: u32,
}

impl fmt::Debug for Arc4Ctx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Arc4Ctx")
            .field("s", &"[REDACTED]")
            .field("x", &"[REDACTED]")
            .field("y", &"[REDACTED]")
            .finish()
    }
}

impl Drop for Arc4Ctx {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Arc4Ctx {
    /// An all-zero ARC4 context, ready for `arc4_setkey`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            s: [0; 256],
            x: 0,
            y: 0,
        }
    }

    /// Explicitly zeroize the ARC4 S-box and indices.
    pub fn zeroize(&mut self) {
        memzero_explicit(&mut self.s);
        self.x = 0;
        self.y = 0;
    }
}

impl Default for Arc4Ctx {
    fn default() -> Self {
        Self::new()
    }
}

/// Linux `arc4_setkey`.
pub fn arc4_setkey(ctx: &mut Arc4Ctx, in_key: &[u8]) -> Result<(), Errno> {
    if in_key.len() < ARC4_MIN_KEY_SIZE || in_key.len() > ARC4_MAX_KEY_SIZE {
        return Err(Errno::Inval);
    }
    ctx.x = 1;
    ctx.y = 0;
    for (i, slot) in ctx.s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0usize;
    let mut k = 0usize;
    for i in 0..256 {
        let a = ctx.s[i];
        j = (j + in_key[k] as usize + a as usize) & 0xff;
        ctx.s[i] = ctx.s[j];
        ctx.s[j] = a;
        k += 1;
        if k >= in_key.len() {
            k = 0;
        }
    }
    Ok(())
}

/// Linux `arc4_crypt`.
pub fn arc4_crypt(ctx: &mut Arc4Ctx, out: &mut [u8], input: &[u8]) {
    let len = out.len().min(input.len());
    if len == 0 {
        return;
    }
    let mut x = ctx.x;
    let mut y = ctx.y;
    let mut a = ctx.s[x as usize];
    y = (y + u32::from(a)) & 0xff;
    let mut b = ctx.s[y as usize];

    for i in 0..len {
        ctx.s[y as usize] = a;
        a = a.wrapping_add(b);
        ctx.s[x as usize] = b;
        x = (x + 1) & 0xff;
        let ta = ctx.s[x as usize];
        let ty = (y + u32::from(ta)) & 0xff;
        let tb = ctx.s[ty as usize];
        out[i] = input[i] ^ ctx.s[a as usize];
        if i + 1 == len {
            break;
        }
        y = ty;
        a = ta;
        b = tb;
    }

    ctx.x = x;
    ctx.y = y;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_vec(key: &[u8], ptext: &[u8], ctext: &[u8]) {
        let mut ctx = Arc4Ctx::new();
        let mut out = [0u8; 32];
        arc4_setkey(&mut ctx, key).unwrap();
        arc4_crypt(&mut ctx, &mut out[..ptext.len()], ptext);
        assert_eq!(&out[..ctext.len()], ctext);

        arc4_setkey(&mut ctx, key).unwrap();
        arc4_crypt(&mut ctx, &mut out[..ctext.len()], ctext);
        assert_eq!(&out[..ptext.len()], ptext);

        out[..ptext.len()].copy_from_slice(ptext);
        arc4_setkey(&mut ctx, key).unwrap();
        let inplace = out;
        arc4_crypt(&mut ctx, &mut out[..ptext.len()], &inplace[..ptext.len()]);
        assert_eq!(&out[..ctext.len()], ctext);
        arc4_setkey(&mut ctx, key).unwrap();
        let inplace = out;
        arc4_crypt(&mut ctx, &mut out[..ctext.len()], &inplace[..ctext.len()]);
        assert_eq!(&out[..ptext.len()], ptext);
    }

    #[test]
    fn arc4_matches_linux_kunit_vectors() {
        run_vec(
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            &[0x75, 0xb7, 0x87, 0x80, 0x99, 0xe0, 0xc5, 0x96],
        );
        run_vec(
            &[0; 8],
            &[0; 8],
            &[0xde, 0x18, 0x89, 0x41, 0xa3, 0x37, 0x5d, 0x3a],
        );
        run_vec(
            &[0xef, 0x01, 0x23, 0x45],
            &[0; 20],
            &[
                0xd6, 0xa1, 0x41, 0xa7, 0xec, 0x3c, 0x38, 0xdf, 0xbd, 0x61, 0x5a, 0x11, 0x62, 0xe1,
                0xc7, 0xba, 0x36, 0xb6, 0x78, 0x58,
            ],
        );
        run_vec(
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            &[
                0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
                0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78,
            ],
            &[
                0x66, 0xa0, 0x94, 0x9f, 0x8a, 0xf7, 0xd6, 0x89, 0x1f, 0x7f, 0x83, 0x2b, 0xa8, 0x33,
                0xc0, 0x0c, 0x89, 0x2e, 0xbe, 0x30, 0x14, 0x3c, 0xe2, 0x87, 0x40, 0x01, 0x1e, 0xcf,
            ],
        );
        run_vec(
            &[
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            &[0x69, 0x72, 0x36, 0x59, 0x1b, 0x52, 0x42, 0xb1],
        );
        run_vec(
            &[0x01],
            &[0; 16],
            &[
                0x06, 0x08, 0x0e, 0x0e, 0x18, 0x20, 0x29, 0x29, 0x39, 0x33, 0x49, 0x57, 0x66, 0x76,
                0x87, 0x83,
            ],
        );
        run_vec(
            &[0x01, 0x02, 0x03, 0x04, 0x05],
            &[0; 16],
            &[
                0xb2, 0x39, 0x63, 0x05, 0xf0, 0x3d, 0xc0, 0x27, 0xcc, 0xc3, 0x52, 0x4a, 0x0a, 0x11,
                0x18, 0xa8,
            ],
        );

        let rfc6229_key = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        let mut ctx = Arc4Ctx::new();
        let mut buf = [0u8; 4112];
        arc4_setkey(&mut ctx, &rfc6229_key).unwrap();
        let zeros = buf;
        arc4_crypt(&mut ctx, &mut buf, &zeros);
        assert_eq!(
            &buf[..16],
            &[
                0x9a, 0xc7, 0xcc, 0x9a, 0x60, 0x9d, 0x1e, 0xf7, 0xb2, 0x93, 0x28, 0x99, 0xcd, 0xe4,
                0x1b, 0x97,
            ]
        );
        assert_eq!(
            &buf[4096..],
            &[
                0xa3, 0x6a, 0x4c, 0x30, 0x1a, 0xe8, 0xac, 0x13, 0x61, 0x0c, 0xcb, 0xc1, 0x22, 0x56,
                0xca, 0xcc,
            ]
        );

        let mut max_key = [0u8; 256];
        for (i, byte) in max_key.iter_mut().enumerate() {
            *byte = i as u8;
        }
        arc4_setkey(&mut ctx, &max_key).unwrap();
        let mut out = [0u8; 16];
        let zeros16 = out;
        arc4_crypt(&mut ctx, &mut out, &zeros16);
        assert_eq!(
            out,
            [
                0x5e, 0x2e, 0xb7, 0xb2, 0x0d, 0x86, 0x86, 0x4f, 0x73, 0xd3, 0x9d, 0xd9, 0x5c, 0x5a,
                0x15, 0x25,
            ]
        );
        assert_eq!(arc4_setkey(&mut ctx, &[]), Err(Errno::Inval));
    }

    #[test]
    fn arc4_streaming_matches_oneshot() {
        let key = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x66, 0x77,
        ];
        let mut src = [0u8; 512];
        for (i, byte) in src.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        let mut ctx_full = Arc4Ctx::new();
        arc4_setkey(&mut ctx_full, &key).unwrap();
        let mut ctx_stream = ctx_full.clone();
        let mut expected = [0u8; 512];
        arc4_crypt(&mut ctx_full, &mut expected, &src);

        let mut empty_out = [];
        let empty_in = [];
        arc4_crypt(&mut ctx_stream, &mut empty_out, &empty_in);
        let mut out = [0u8; 512];
        for i in 0..512 {
            arc4_crypt(&mut ctx_stream, &mut out[i..i + 1], &src[i..i + 1]);
        }
        arc4_crypt(&mut ctx_stream, &mut empty_out, &empty_in);
        assert_eq!(out, expected);
        assert_eq!(ctx_stream.s, ctx_full.s);
        assert_eq!(ctx_stream.x, ctx_full.x);
        assert_eq!(ctx_stream.y, ctx_full.y);

        arc4_setkey(&mut ctx_stream, &key).unwrap();
        let mut chunked = [0u8; 512];
        arc4_crypt(&mut ctx_stream, &mut chunked[..7], &src[..7]);
        arc4_crypt(&mut ctx_stream, &mut chunked[7..256], &src[7..256]);
        arc4_crypt(&mut ctx_stream, &mut chunked[256..], &src[256..]);
        assert_eq!(chunked, expected);
    }
}
