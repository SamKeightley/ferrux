// SPDX-License-Identifier: GPL-2.0 OR MIT
//! Curve25519 matching Linux `lib/crypto/curve25519-hacl64.c`.
//!
//! Keys are 32 bytes. `curve25519` and `curve25519_generate_public` return
//! false when the result is the all-zero point. Secret generation needs an RNG
//! and is left for a later slice.

use crate::memneq::{crypto_memneq, memzero_explicit, memzero_explicit_u64};

/// Linux `CURVE25519_KEY_SIZE`.
pub const CURVE25519_KEY_SIZE: usize = 32;

const MASK51: u64 = 0x7_ffff_ffff_ffff;

type Fe = [u64; 5];
type FeWide = [u128; 5];
type Point = [u64; 10];

fn u64_eq_mask(a: u64, b: u64) -> u64 {
    let x = a ^ b;
    let minus_x = (!x).wrapping_add(1);
    let x_or_minus_x = x | minus_x;
    let xnx = x_or_minus_x >> 63;
    xnx.wrapping_sub(1)
}

fn u64_gte_mask(a: u64, b: u64) -> u64 {
    let x_xor_y = a ^ b;
    let x_sub_y = a.wrapping_sub(b);
    let x_sub_y_xor_y = x_sub_y ^ b;
    let q = x_xor_y | x_sub_y_xor_y;
    let x_xor_q = a ^ q;
    (x_xor_q >> 63).wrapping_sub(1)
}

fn modulo_carry_top(b: &mut Fe) {
    let b4 = b[4];
    let b0 = b[0];
    b[4] = b4 & MASK51;
    b[0] = b0.wrapping_add(19 * (b4 >> 51));
}

fn fproduct_carry_wide(tmp: &mut FeWide) {
    for ctr in 0..4 {
        let tctr = tmp[ctr];
        let tctrp1 = tmp[ctr + 1];
        let r0 = (tctr as u64) & MASK51;
        let c = tctr >> 51;
        tmp[ctr] = u128::from(r0);
        tmp[ctr + 1] = tctrp1 + c;
    }
}

fn carry_and_reduce(tmp: &mut FeWide, output: &mut Fe) {
    fproduct_carry_wide(tmp);
    let b4 = tmp[4];
    let b0 = tmp[0];
    tmp[4] = b4 & u128::from(MASK51);
    tmp[0] = b0 + 19u128 * u128::from((b4 >> 51) as u64);
    for (dst, src) in output.iter_mut().zip(tmp.iter()) {
        *dst = *src as u64;
    }
    let i0 = output[0];
    let i1 = output[1];
    output[0] = i0 & MASK51;
    output[1] = i1.wrapping_add(i0 >> 51);
}

fn fmul_shift_reduce(output: &mut Fe) {
    let tmp = output[4];
    output[4] = output[3];
    output[3] = output[2];
    output[2] = output[1];
    output[1] = output[0];
    output[0] = 19 * tmp;
}

fn fmul(output: &mut Fe, input: &Fe, input21: &Fe) {
    let mut tmp = *input;
    let mut t = [0u128; 5];
    for s in input21.iter().take(4) {
        for (acc, limb) in t.iter_mut().zip(tmp.iter()) {
            *acc += u128::from(*limb) * u128::from(*s);
        }
        fmul_shift_reduce(&mut tmp);
    }
    let s = input21[4];
    for (acc, limb) in t.iter_mut().zip(tmp.iter()) {
        *acc += u128::from(*limb) * u128::from(s);
    }
    carry_and_reduce(&mut t, output);
}

fn fsquare_once(output: &mut Fe) {
    let r0 = output[0];
    let r1 = output[1];
    let r2 = output[2];
    let r3 = output[3];
    let r4 = output[4];
    let d0 = r0.wrapping_mul(2);
    let d1 = r1.wrapping_mul(2);
    let d2 = r2.wrapping_mul(2).wrapping_mul(19);
    let d419 = r4.wrapping_mul(19);
    let d4 = d419.wrapping_mul(2);
    let mut tmp = [
        (u128::from(r0) * u128::from(r0))
            .wrapping_add(u128::from(d4) * u128::from(r1))
            .wrapping_add(u128::from(d2) * u128::from(r3)),
        (u128::from(d0) * u128::from(r1))
            .wrapping_add(u128::from(d4) * u128::from(r2))
            .wrapping_add(u128::from(r3.wrapping_mul(19)) * u128::from(r3)),
        (u128::from(d0) * u128::from(r2))
            .wrapping_add(u128::from(r1) * u128::from(r1))
            .wrapping_add(u128::from(d4) * u128::from(r3)),
        (u128::from(d0) * u128::from(r3))
            .wrapping_add(u128::from(d1) * u128::from(r2))
            .wrapping_add(u128::from(r4) * u128::from(d419)),
        (u128::from(d0) * u128::from(r4))
            .wrapping_add(u128::from(d1) * u128::from(r3))
            .wrapping_add(u128::from(r2) * u128::from(r2)),
    ];
    carry_and_reduce(&mut tmp, output);
}

fn fsquare_times(output: &mut Fe, input: &Fe, count: u32) {
    *output = *input;
    for _ in 0..count {
        fsquare_once(output);
    }
}

fn fsquare_times_inplace(output: &mut Fe, count: u32) {
    for _ in 0..count {
        fsquare_once(output);
    }
}

fn crecip(out: &mut Fe, z: &Fe) {
    let mut a = [0u64; 5];
    let mut t0 = [0u64; 5];
    let mut b = [0u64; 5];
    let mut c = [0u64; 5];
    fsquare_times(&mut a, z, 1);
    fsquare_times(&mut t0, &a, 2);
    fmul(&mut b, &t0, z);
    let a_saved = a;
    fmul(&mut a, &b, &a_saved);
    fsquare_times(&mut t0, &a, 1);
    let b_saved = b;
    fmul(&mut b, &t0, &b_saved);
    fsquare_times(&mut t0, &b, 5);
    let t0_saved = t0;
    let b_saved = b;
    fmul(&mut b, &t0_saved, &b_saved);
    fsquare_times(&mut t0, &b, 10);
    let t0_saved = t0;
    let b_saved = b;
    fmul(&mut c, &t0_saved, &b_saved);
    fsquare_times(&mut t0, &c, 20);
    let t0_saved = t0;
    fmul(&mut t0, &t0_saved, &c);
    fsquare_times_inplace(&mut t0, 10);
    let t0_saved = t0;
    let b_saved = b;
    fmul(&mut b, &t0_saved, &b_saved);
    fsquare_times(&mut t0, &b, 50);
    let t0_saved = t0;
    let b_saved = b;
    fmul(&mut c, &t0_saved, &b_saved);
    fsquare_times(&mut t0, &c, 100);
    let t0_saved = t0;
    fmul(&mut t0, &t0_saved, &c);
    fsquare_times_inplace(&mut t0, 50);
    let t0_saved = t0;
    fmul(&mut t0, &t0_saved, &b);
    fsquare_times_inplace(&mut t0, 5);
    fmul(out, &t0, &a);
}

fn fsum(a: &mut Fe, b: &Fe) {
    for (dst, src) in a.iter_mut().zip(b.iter()) {
        *dst = dst.wrapping_add(*src);
    }
}

fn fdifference(a: &mut Fe, b: &Fe) {
    let mut tmp = *b;
    tmp[0] = tmp[0].wrapping_add(0x3fffffffffff68);
    tmp[1] = tmp[1].wrapping_add(0x3ffffffffffff8);
    tmp[2] = tmp[2].wrapping_add(0x3ffffffffffff8);
    tmp[3] = tmp[3].wrapping_add(0x3ffffffffffff8);
    tmp[4] = tmp[4].wrapping_add(0x3ffffffffffff8);
    for (dst, src) in a.iter_mut().zip(tmp.iter()) {
        *dst = src.wrapping_sub(*dst);
    }
}

fn fscalar(output: &mut Fe, b: &Fe, s: u64) {
    let mut tmp = [0u128; 5];
    for (dst, src) in tmp.iter_mut().zip(b.iter()) {
        *dst = u128::from(*src) * u128::from(s);
    }
    fproduct_carry_wide(&mut tmp);
    let b4 = tmp[4];
    let b0 = tmp[0];
    tmp[4] = b4 & u128::from(MASK51);
    tmp[0] = b0 + 19u128 * u128::from((b4 >> 51) as u64);
    for (dst, src) in output.iter_mut().zip(tmp.iter()) {
        *dst = *src as u64;
    }
}

fn fe_of(point: &Point, hi: bool) -> Fe {
    let mut out = [0u64; 5];
    if hi {
        out.copy_from_slice(&point[5..]);
    } else {
        out.copy_from_slice(&point[..5]);
    }
    out
}

fn set_fe(point: &mut Point, hi: bool, fe: &Fe) {
    if hi {
        point[5..].copy_from_slice(fe);
    } else {
        point[..5].copy_from_slice(fe);
    }
}

fn point_swap_conditional(a: &mut Point, b: &mut Point, iswap: u64) {
    let swap1 = 0u64.wrapping_sub(iswap);
    for (left, right) in a.iter_mut().zip(b.iter_mut()) {
        let x = swap1 & (*left ^ *right);
        *left ^= x;
        *right ^= x;
    }
}

fn addanddouble(pp: &mut Point, ppq: &mut Point, p: &mut Point, pq: &mut Point, qmqp: &Fe) {
    let origx = fe_of(p, false);
    let mut x = fe_of(p, false);
    let mut z = fe_of(p, true);
    fsum(&mut x, &z);
    fdifference(&mut z, &origx);
    set_fe(p, false, &x);
    set_fe(p, true, &z);

    let origxprime0 = fe_of(pq, false);
    let mut xprime = fe_of(pq, false);
    let mut zprime = fe_of(pq, true);
    fsum(&mut xprime, &zprime);
    fdifference(&mut zprime, &origxprime0);
    set_fe(pq, false, &xprime);
    set_fe(pq, true, &zprime);

    let mut xxprime = [0u64; 5];
    let mut zzprime = [0u64; 5];
    fmul(&mut xxprime, &xprime, &z);
    fmul(&mut zzprime, &x, &zprime);
    let origxprime = xxprime;
    fsum(&mut xxprime, &zzprime);
    fdifference(&mut zzprime, &origxprime);
    let mut x3 = [0u64; 5];
    fsquare_times(&mut x3, &xxprime, 1);
    let mut zzzprime = [0u64; 5];
    fsquare_times(&mut zzzprime, &zzprime, 1);
    let mut z3 = [0u64; 5];
    fmul(&mut z3, &zzzprime, qmqp);
    set_fe(ppq, false, &x3);
    set_fe(ppq, true, &z3);

    let mut xx0 = [0u64; 5];
    let mut zz0 = [0u64; 5];
    fsquare_times(&mut xx0, &x, 1);
    fsquare_times(&mut zz0, &z, 1);
    let mut x2 = [0u64; 5];
    fmul(&mut x2, &xx0, &zz0);
    fdifference(&mut zz0, &xx0);
    let mut zzz = [0u64; 5];
    fscalar(&mut zzz, &zz0, 121665);
    fsum(&mut zzz, &xx0);
    let mut z2 = [0u64; 5];
    fmul(&mut z2, &zzz, &zz0);
    set_fe(pp, false, &x2);
    set_fe(pp, true, &z2);
}

fn ladder_step(
    nq: &mut Point,
    nqpq: &mut Point,
    nq2: &mut Point,
    nqpq2: &mut Point,
    q: &Point,
    byt: u8,
) {
    let bit0 = u64::from(byt >> 7);
    point_swap_conditional(nq, nqpq, bit0);
    let qx = fe_of(q, false);
    addanddouble(nq2, nqpq2, nq, nqpq, &qx);
    let bit = u64::from(byt >> 7);
    point_swap_conditional(nq2, nqpq2, bit);
}

fn ladder_cmult(result: &mut Point, n1: &[u8; 32], q: &Point) {
    let mut nq = [0u64; 10];
    let mut nqpq = [0u64; 10];
    let mut nq2 = [0u64; 10];
    let mut nqpq2 = [0u64; 10];
    nqpq.copy_from_slice(q);
    nq[0] = 1;
    for i in (0..32).rev() {
        let mut byt = n1[i];
        for _ in 0..4 {
            ladder_step(&mut nq, &mut nqpq, &mut nq2, &mut nqpq2, q, byt);
            byt <<= 1;
            ladder_step(&mut nq2, &mut nqpq2, &mut nq, &mut nqpq, q, byt);
            byt <<= 1;
        }
    }
    result.copy_from_slice(&nq);
}

fn le64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

fn fexpand(output: &mut Fe, input: &[u8; 32]) {
    let i0 = le64_at(input, 0);
    let i1 = le64_at(input, 6);
    let i2 = le64_at(input, 12);
    let i3 = le64_at(input, 19);
    let i4 = le64_at(input, 24);
    output[0] = i0 & MASK51;
    output[1] = (i1 >> 3) & MASK51;
    output[2] = (i2 >> 6) & MASK51;
    output[3] = (i3 >> 1) & MASK51;
    output[4] = (i4 >> 12) & MASK51;
}

fn format_carry(input: &mut Fe) {
    let t0 = input[0];
    let t1 = input[1];
    let t2 = input[2];
    let t3 = input[3];
    let t4 = input[4];
    let t1_ = t1.wrapping_add(t0 >> 51);
    let t0_ = t0 & MASK51;
    let t2_ = t2.wrapping_add(t1_ >> 51);
    let t1__ = t1_ & MASK51;
    let t3_ = t3.wrapping_add(t2_ >> 51);
    let t2__ = t2_ & MASK51;
    let t4_ = t4.wrapping_add(t3_ >> 51);
    let t3__ = t3_ & MASK51;
    input[0] = t0_;
    input[1] = t1__;
    input[2] = t2__;
    input[3] = t3__;
    input[4] = t4_;
}

fn fcontract(output: &mut [u8; 32], input: &mut Fe) {
    format_carry(input);
    modulo_carry_top(input);
    format_carry(input);
    modulo_carry_top(input);
    let i0 = input[0];
    let i1 = input[1];
    input[0] = i0 & MASK51;
    input[1] = i1.wrapping_add(i0 >> 51);

    let mask0 = u64_gte_mask(input[0], 0x7_ffff_ffff_ffed);
    let mask1 = u64_eq_mask(input[1], MASK51);
    let mask2 = u64_eq_mask(input[2], MASK51);
    let mask3 = u64_eq_mask(input[3], MASK51);
    let mask4 = u64_eq_mask(input[4], MASK51);
    let mask = mask0 & mask1 & mask2 & mask3 & mask4;
    input[0] = input[0].wrapping_sub(0x7_ffff_ffff_ffed & mask);
    input[1] = input[1].wrapping_sub(MASK51 & mask);
    input[2] = input[2].wrapping_sub(MASK51 & mask);
    input[3] = input[3].wrapping_sub(MASK51 & mask);
    input[4] = input[4].wrapping_sub(MASK51 & mask);

    let o0 = (input[1] << 51) | input[0];
    let o1 = (input[2] << 38) | (input[1] >> 13);
    let o2 = (input[3] << 25) | (input[2] >> 26);
    let o3 = (input[4] << 12) | (input[3] >> 39);
    output[..8].copy_from_slice(&o0.to_le_bytes());
    output[8..16].copy_from_slice(&o1.to_le_bytes());
    output[16..24].copy_from_slice(&o2.to_le_bytes());
    output[24..].copy_from_slice(&o3.to_le_bytes());
}

fn memneq_zero(data: &[u8; 32]) -> bool {
    const ZEROS: [u8; 32] = [0u8; 32];
    crypto_memneq(data, &ZEROS, 32) != 0
}

/// Linux `curve25519_clamp_secret`.
pub fn curve25519_clamp_secret(secret: &mut [u8; CURVE25519_KEY_SIZE]) {
    secret[0] &= 248;
    secret[31] = (secret[31] & 127) | 64;
}

/// Linux `curve25519_generic`.
pub fn curve25519_generic(
    out: &mut [u8; CURVE25519_KEY_SIZE],
    scalar: &[u8; CURVE25519_KEY_SIZE],
    point: &[u8; CURVE25519_KEY_SIZE],
) {
    let mut x0 = [0u64; 5];
    fexpand(&mut x0, point);
    let mut q = [0u64; 10];
    q[..5].copy_from_slice(&x0);
    q[5] = 1;
    let mut e = *scalar;
    curve25519_clamp_secret(&mut e);
    let mut nq = [0u64; 10];
    ladder_cmult(&mut nq, &e, &q);
    let mut x = fe_of(&nq, false);
    let mut z = fe_of(&nq, true);
    let mut zmone = [0u64; 5];
    crecip(&mut zmone, &z);
    let mut sc = [0u64; 5];
    fmul(&mut sc, &x, &zmone);
    fcontract(out, &mut sc);
    memzero_explicit(&mut e);
    memzero_explicit_u64(&mut nq);
    memzero_explicit_u64(&mut x);
    memzero_explicit_u64(&mut z);
    memzero_explicit_u64(&mut zmone);
    memzero_explicit_u64(&mut sc);
}

/// Linux `curve25519`. Returns false if the result is the all-zero point.
#[must_use]
pub fn curve25519(
    mypublic: &mut [u8; CURVE25519_KEY_SIZE],
    secret: &[u8; CURVE25519_KEY_SIZE],
    basepoint: &[u8; CURVE25519_KEY_SIZE],
) -> bool {
    curve25519_generic(mypublic, secret, basepoint);
    memneq_zero(mypublic)
}

/// Linux `curve25519_generate_public`.
#[must_use]
pub fn curve25519_generate_public(
    public: &mut [u8; CURVE25519_KEY_SIZE],
    secret: &[u8; CURVE25519_KEY_SIZE],
) -> bool {
    if !memneq_zero(secret) {
        return false;
    }
    let mut base = [0u8; 32];
    base[0] = 9;
    curve25519(public, secret, &base)
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("curve25519_kunit_data.rs");

    #[test]
    fn curve25519_matches_linux_kunit_vectors() {
        let vectors = VECTORS;
        for (i, (private, public, result, valid)) in vectors.iter().enumerate() {
            let mut out = [0u8; 32];
            let ret = curve25519(&mut out, private, public);
            assert_eq!(ret, *valid, "vector {i}");
            assert_eq!(&out, result, "vector {i}");
        }
    }

    #[test]
    fn curve25519_expand_contract_round_trip() {
        let mut base = [0u8; 32];
        base[0] = 9;
        let mut fe = [0u64; 5];
        fexpand(&mut fe, &base);
        let mut out = [0u8; 32];
        fcontract(&mut out, &mut fe);
        assert_eq!(out, base);

        let mut nine = [0u64; 5];
        nine[0] = 9;
        let mut sq = [0u64; 5];
        fmul(&mut sq, &nine, &nine);
        fcontract(&mut out, &mut sq);
        let mut expect = [0u8; 32];
        expect[0] = 81;
        assert_eq!(out, expect);

        let mut inv = [0u64; 5];
        crecip(&mut inv, &nine);
        let mut one = [0u64; 5];
        fmul(&mut one, &nine, &inv);
        fcontract(&mut out, &mut one);
        expect[0] = 1;
        assert_eq!(out, expect);

        let big = [
            0x3f_ffff_ffff_ff00,
            0x3f_ffff_ffff_ff11,
            0x3f_ffff_ffff_ff22,
            0x3f_ffff_ffff_ff33,
            0x3f_ffff_ffff_ff44,
        ];
        let mut prod = [0u64; 5];
        fmul(&mut prod, &big, &big);
        assert!(prod.iter().all(|limb| *limb < (1u64 << 52)), "mul {prod:?}");
        let mut sqr = big;
        fsquare_once(&mut sqr);
        assert!(sqr.iter().all(|limb| *limb < (1u64 << 52)), "sqr {sqr:?}");
    }

    #[test]
    fn curve25519_generate_public_matches_basepoint() {
        let secret = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let mut out = [0u8; 32];
        let mut out2 = [0u8; 32];
        let mut base = [0u8; 32];
        base[0] = 9;
        let ret = curve25519_generate_public(&mut out, &secret);
        let ret2 = curve25519(&mut out2, &secret, &base);
        assert_eq!(ret, ret2);
        assert_eq!(out, out2);
        assert!(!curve25519_generate_public(&mut out, &[0; 32]));
        let mut alice = [0u8; 32];
        assert!(curve25519_generate_public(&mut alice, &secret));
        assert_eq!(
            alice,
            [
                0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
                0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
                0xaa, 0x9b, 0x4e, 0x6a,
            ]
        );
        let bob_pub = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
            0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
            0x6f, 0x88, 0x2b, 0x4f,
        ];
        let mut shared = [0u8; 32];
        assert!(curve25519(&mut shared, &secret, &bob_pub));
        assert_eq!(
            shared,
            [
                0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35,
                0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c,
                0x1e, 0x16, 0x17, 0x42,
            ]
        );
    }
}
