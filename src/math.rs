// SPDX-License-Identifier: GPL-2.0
//! Linux integer math helpers.
//!
//! `int_sqrt` returns `floor(sqrt(x))` with the shift-and-subtract algorithm
//! from `lib/math/int_sqrt.c`. This port sets `BITS_PER_LONG = 64`, so
//! `int_sqrt64` is the same computation narrowed to `u32`.
//! `int_pow` raises a `u64` base to an unsigned exponent. Overflow wraps.
//! `gcd` returns the greatest common divisor with the Linux binary algorithm.
//! `lcm` returns the least common multiple. Overflow wraps.
//! `intlog2` returns `log2(value) * 2^24` with the Linux lookup table.
//! `intlog10` converts that result with `log10(2)`.
//! `reciprocal_value` builds the multiplier used by `reciprocal_divide`.
//! `reciprocal_value_adv` builds the advanced multiplier used by JIT divide.
//! `rational_best_approximation` finds a bounded continued-fraction convergent.
//! `mul_u64_u64_div_u64` multiplies two `u64` values and divides the 128-bit product.
//! `div64_u64` divides two `u64` values.
//! `div64_s64` divides two `i64` values.
//! `div_u64` divides a `u64` dividend by a `u32` divisor.
//! `div_s64` divides an `i64` dividend by an `i32` divisor.
//! `iter_div_u64_rem` divides a `u64` by a `u32` and returns a `u32` quotient.
//! `mul_u64_u32_div` multiplies a `u64` by a `u32` and divides by a `u32`.
//! `mul_u64_u64_shr` multiplies two `u64` values and shifts the 128-bit product.
//! `mul_u64_u32_shr` multiplies a `u64` by a `u32` and shifts the product.
//! `mul_s64_u64_shr` multiplies a signed `i64` by a `u64` and shifts the product.
//! `mul_u64_u32_add_u64_shr` multiplies, adds, and shifts a 128-bit sum.
//! `polynomial_calc` evaluates an integer polynomial with redistributed dividers.

const LOGTABLE: [u16; 256] = [
    0x0000, 0x0171, 0x02e0, 0x044e, 0x05ba, 0x0725, 0x088e, 0x09f7, 0x0b5d, 0x0cc3, 0x0e27, 0x0f8a,
    0x10eb, 0x124b, 0x13aa, 0x1508, 0x1664, 0x17bf, 0x1919, 0x1a71, 0x1bc8, 0x1d1e, 0x1e73, 0x1fc6,
    0x2119, 0x226a, 0x23ba, 0x2508, 0x2656, 0x27a2, 0x28ed, 0x2a37, 0x2b80, 0x2cc8, 0x2e0f, 0x2f54,
    0x3098, 0x31dc, 0x331e, 0x345f, 0x359f, 0x36de, 0x381b, 0x3958, 0x3a94, 0x3bce, 0x3d08, 0x3e41,
    0x3f78, 0x40af, 0x41e4, 0x4319, 0x444c, 0x457f, 0x46b0, 0x47e1, 0x4910, 0x4a3f, 0x4b6c, 0x4c99,
    0x4dc5, 0x4eef, 0x5019, 0x5142, 0x526a, 0x5391, 0x54b7, 0x55dc, 0x5700, 0x5824, 0x5946, 0x5a68,
    0x5b89, 0x5ca8, 0x5dc7, 0x5ee5, 0x6003, 0x611f, 0x623a, 0x6355, 0x646f, 0x6588, 0x66a0, 0x67b7,
    0x68ce, 0x69e4, 0x6af8, 0x6c0c, 0x6d20, 0x6e32, 0x6f44, 0x7055, 0x7165, 0x7274, 0x7383, 0x7490,
    0x759d, 0x76aa, 0x77b5, 0x78c0, 0x79ca, 0x7ad3, 0x7bdb, 0x7ce3, 0x7dea, 0x7ef0, 0x7ff6, 0x80fb,
    0x81ff, 0x8302, 0x8405, 0x8507, 0x8608, 0x8709, 0x8809, 0x8908, 0x8a06, 0x8b04, 0x8c01, 0x8cfe,
    0x8dfa, 0x8ef5, 0x8fef, 0x90e9, 0x91e2, 0x92db, 0x93d2, 0x94ca, 0x95c0, 0x96b6, 0x97ab, 0x98a0,
    0x9994, 0x9a87, 0x9b7a, 0x9c6c, 0x9d5e, 0x9e4f, 0x9f3f, 0xa02e, 0xa11e, 0xa20c, 0xa2fa, 0xa3e7,
    0xa4d4, 0xa5c0, 0xa6ab, 0xa796, 0xa881, 0xa96a, 0xaa53, 0xab3c, 0xac24, 0xad0c, 0xadf2, 0xaed9,
    0xafbe, 0xb0a4, 0xb188, 0xb26c, 0xb350, 0xb433, 0xb515, 0xb5f7, 0xb6d9, 0xb7ba, 0xb89a, 0xb97a,
    0xba59, 0xbb38, 0xbc16, 0xbcf4, 0xbdd1, 0xbead, 0xbf8a, 0xc065, 0xc140, 0xc21b, 0xc2f5, 0xc3cf,
    0xc4a8, 0xc580, 0xc658, 0xc730, 0xc807, 0xc8de, 0xc9b4, 0xca8a, 0xcb5f, 0xcc34, 0xcd08, 0xcddc,
    0xceaf, 0xcf82, 0xd054, 0xd126, 0xd1f7, 0xd2c8, 0xd399, 0xd469, 0xd538, 0xd607, 0xd6d6, 0xd7a4,
    0xd872, 0xd93f, 0xda0c, 0xdad9, 0xdba5, 0xdc70, 0xdd3b, 0xde06, 0xded0, 0xdf9a, 0xe063, 0xe12c,
    0xe1f5, 0xe2bd, 0xe385, 0xe44c, 0xe513, 0xe5d9, 0xe69f, 0xe765, 0xe82a, 0xe8ef, 0xe9b3, 0xea77,
    0xeb3b, 0xebfe, 0xecc1, 0xed83, 0xee45, 0xef06, 0xefc8, 0xf088, 0xf149, 0xf209, 0xf2c8, 0xf387,
    0xf446, 0xf505, 0xf5c3, 0xf680, 0xf73e, 0xf7fb, 0xf8b7, 0xf973, 0xfa2f, 0xfaea, 0xfba5, 0xfc60,
    0xfd1a, 0xfdd4, 0xfe8e, 0xff47,
];

/// Linux `intlog2`. Returns `log2(value) * 2^24`. `value == 0` returns 0.
#[must_use]
pub fn intlog2(value: u32) -> u32 {
    if value == 0 {
        return 0;
    }
    let msb = 31 - value.leading_zeros();
    let significand = value << (31 - msb);
    let logentry = ((significand >> 23) % 256) as usize;
    let next = LOGTABLE[(logentry + 1) % 256];
    let delta = u32::from(next.wrapping_sub(LOGTABLE[logentry]));
    let interpolation = (significand & 0x7fffff).wrapping_mul(delta) >> 15;
    (msb << 24)
        .wrapping_add(u32::from(LOGTABLE[logentry]) << 8)
        .wrapping_add(interpolation)
}

/// Linux `struct reciprocal_value`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReciprocalValue {
    /// Reciprocal multiplier.
    pub m: u32,
    /// First shift.
    pub sh1: u8,
    /// Second shift.
    pub sh2: u8,
}

/// Linux `reciprocal_value`. `d == 0` returns a zeroed value.
#[must_use]
pub fn reciprocal_value(d: u32) -> ReciprocalValue {
    if d == 0 {
        return ReciprocalValue::default();
    }
    let l = fls(d - 1);
    let mut m = (1u64 << 32).wrapping_mul((1u64 << l).wrapping_sub(u64::from(d)));
    m /= u64::from(d);
    m += 1;
    ReciprocalValue {
        m: m as u32,
        sh1: l.min(1) as u8,
        sh2: l.saturating_sub(1) as u8,
    }
}

/// Linux `reciprocal_divide`.
#[must_use]
pub fn reciprocal_divide(a: u32, r: ReciprocalValue) -> u32 {
    let t = ((u64::from(a) * u64::from(r.m)) >> 32) as u32;
    (t + ((a - t) >> r.sh1)) >> r.sh2
}

/// Linux `struct reciprocal_value_adv`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReciprocalValueAdv {
    /// Reciprocal multiplier.
    pub m: u32,
    /// Post shift.
    pub sh: u8,
    /// `ceil(log2(d))`.
    pub exp: u8,
    /// True when the untruncated multiplier does not fit in `u32`.
    pub is_wide_m: bool,
}

/// Linux `reciprocal_value_adv`. `d == 0` returns a zeroed value.
///
/// Intermediate products use 128-bit arithmetic so `ceil(log2(d)) == 32`
/// stays defined. Linux callers still special-case `d > 1 << 31`.
#[must_use]
pub fn reciprocal_value_adv(d: u32, prec: u8) -> ReciprocalValueAdv {
    if d == 0 {
        return ReciprocalValueAdv::default();
    }
    let l = fls(d - 1);
    let mut post_shift = l;
    let width = 32 + l;
    let base = 1u128 << width;
    let mut mlow = base / u128::from(d);
    let extra = width.saturating_sub(u32::from(prec));
    let mut mhigh = (base + (1u128 << extra)) / u128::from(d);

    while post_shift > 0 {
        let lo = mlow >> 1;
        let hi = mhigh >> 1;
        if lo >= hi {
            break;
        }
        mlow = lo;
        mhigh = hi;
        post_shift -= 1;
    }

    ReciprocalValueAdv {
        m: mhigh as u32,
        sh: post_shift as u8,
        exp: l as u8,
        is_wide_m: mhigh > u128::from(u32::MAX),
    }
}

/// Divide `n` by `d` with the Linux `reciprocal_value_adv` sequence.
/// `d == 0` returns 0.
#[must_use]
pub fn reciprocal_divide_adv(n: u32, d: u32) -> u32 {
    if d == 0 {
        return 0;
    }
    if d >= (1 << 31) {
        return u32::from(n >= d);
    }

    let mut rvalue = reciprocal_value_adv(d, 32);
    let exp = rvalue.exp;
    let pre_shift = if rvalue.is_wide_m && d & 1 == 0 {
        let shift = fls(d.isolate_lowest_one()) - 1;
        rvalue = reciprocal_value_adv(d >> shift, 32 - shift as u8);
        shift
    } else {
        0
    };

    if d == 1u32 << exp {
        n >> exp
    } else if rvalue.is_wide_m {
        let t = ((u64::from(n) * u64::from(rvalue.m)) >> 32) as u32;
        let mut result = n.wrapping_sub(t);
        result >>= 1;
        result = result.wrapping_add(t);
        result >> rvalue.sh.saturating_sub(1)
    } else {
        let mut result = if pre_shift != 0 { n >> pre_shift } else { n };
        result = ((u64::from(result) * u64::from(rvalue.m)) >> 32) as u32;
        result >> rvalue.sh
    }
}

/// Linux `rational_best_approximation`.
///
/// Returns `(best_numerator, best_denominator)` for `given_numerator /
/// given_denominator` with both terms at most the given maxima. This port
/// sets `BITS_PER_LONG = 64`. Arithmetic wraps like Linux `unsigned long`.
#[must_use]
pub fn rational_best_approximation(
    given_numerator: u64,
    given_denominator: u64,
    max_numerator: u64,
    max_denominator: u64,
) -> (u64, u64) {
    let mut n = given_numerator;
    let mut d = given_denominator;
    let mut n0 = 0u64;
    let mut d1 = 0u64;
    let mut n1 = 1u64;
    let mut d0 = 1u64;

    loop {
        if d == 0 {
            break;
        }
        let dp = d;
        let a = n / d;
        d = n % d;
        n = dp;

        let n2 = n0.wrapping_add(a.wrapping_mul(n1));
        let d2 = d0.wrapping_add(a.wrapping_mul(d1));

        if n2 > max_numerator || d2 > max_denominator {
            let mut t = u64::MAX;
            if let Some(limit) = max_denominator.wrapping_sub(d0).checked_div(d1) {
                t = limit;
            }
            if let Some(limit) = max_numerator.wrapping_sub(n0).checked_div(n1) {
                t = t.min(limit);
            }
            if d1 == 0
                || 2u64.wrapping_mul(t) > a
                || (2u64.wrapping_mul(t) == a && d0.wrapping_mul(dp) > d1.wrapping_mul(d))
            {
                n1 = n0.wrapping_add(t.wrapping_mul(n1));
                d1 = d0.wrapping_add(t.wrapping_mul(d1));
            }
            break;
        }
        n0 = n1;
        n1 = n2;
        d0 = d1;
        d1 = d2;
    }

    (n1, d1)
}

/// Linux `mul_u64_add_u64_div_u64`. Returns `(a * b + c) / d`.
///
/// Overflow returns `u64::MAX`. A zero divisor also returns `u64::MAX`;
/// Linux generic code divides by zero on that path.
#[must_use]
pub fn mul_u64_add_u64_div_u64(a: u64, b: u64, c: u64, d: u64) -> u64 {
    let Some(divisor) = core::num::NonZeroU128::new(u128::from(d)) else {
        return u64::MAX;
    };
    let n = u128::from(a) * u128::from(b) + u128::from(c);
    let q = n / divisor;
    u64::try_from(q).unwrap_or(u64::MAX)
}

/// Linux `mul_u64_u64_div_u64`. Returns `a * b / d`.
#[must_use]
pub fn mul_u64_u64_div_u64(a: u64, b: u64, d: u64) -> u64 {
    mul_u64_add_u64_div_u64(a, b, 0, d)
}

/// Linux `mul_u64_u64_div_u64_roundup`. Returns `(a * b + d - 1) / d`.
#[must_use]
pub fn mul_u64_u64_div_u64_roundup(a: u64, b: u64, d: u64) -> u64 {
    mul_u64_add_u64_div_u64(a, b, d.wrapping_sub(1), d)
}

/// Linux `div64_u64`. Returns `dividend / divisor`.
///
/// A zero divisor returns `u64::MAX`; Linux divides by zero on that path.
#[must_use]
pub fn div64_u64(dividend: u64, divisor: u64) -> u64 {
    dividend.checked_div(divisor).unwrap_or(u64::MAX)
}

/// Linux `div64_u64_rem`. Returns `(quotient, remainder)`.
///
/// A zero divisor returns `(u64::MAX, dividend)`.
#[must_use]
pub fn div64_u64_rem(dividend: u64, divisor: u64) -> (u64, u64) {
    match dividend.checked_div(divisor) {
        Some(quot) => (quot, dividend % divisor),
        None => (u64::MAX, dividend),
    }
}

/// Linux `div64_s64`. Returns `dividend / divisor`, truncated toward zero.
///
/// A zero divisor returns `i64::MAX`; Linux divides by zero on that path.
/// `i64::MIN / -1` wraps to `i64::MIN`.
#[must_use]
pub fn div64_s64(dividend: i64, divisor: i64) -> i64 {
    if divisor == 0 {
        i64::MAX
    } else {
        dividend.wrapping_div(divisor)
    }
}

/// Linux `div64_s64_rem`. Returns `(quotient, remainder)`.
///
/// The remainder has the sign of the dividend. A zero divisor returns
/// `(i64::MAX, dividend)`. `i64::MIN % -1` is 0.
#[must_use]
pub fn div64_s64_rem(dividend: i64, divisor: i64) -> (i64, i64) {
    if divisor == 0 {
        (i64::MAX, dividend)
    } else {
        (
            dividend.wrapping_div(divisor),
            dividend.wrapping_rem(divisor),
        )
    }
}

/// Linux `div_u64`. Returns `dividend / divisor` for a `u32` divisor.
///
/// A zero divisor returns `u64::MAX`; Linux divides by zero on that path.
#[must_use]
pub fn div_u64(dividend: u64, divisor: u32) -> u64 {
    div64_u64(dividend, u64::from(divisor))
}

/// Linux `div_u64_rem`. Returns `(quotient, remainder)`.
///
/// A zero divisor returns `(u64::MAX, dividend as u32)`.
#[must_use]
pub fn div_u64_rem(dividend: u64, divisor: u32) -> (u64, u32) {
    let (quot, rem) = div64_u64_rem(dividend, u64::from(divisor));
    (quot, rem as u32)
}

/// Linux `div_s64`. Returns `dividend / divisor` for an `i32` divisor.
///
/// A zero divisor returns `i64::MAX`; Linux divides by zero on that path.
/// `i64::MIN / -1` wraps to `i64::MIN`.
#[must_use]
pub fn div_s64(dividend: i64, divisor: i32) -> i64 {
    div64_s64(dividend, i64::from(divisor))
}

/// Linux `div_s64_rem`. Returns `(quotient, remainder)`.
///
/// The remainder has the sign of the dividend. A zero divisor returns
/// `(i64::MAX, dividend as i32)`.
#[must_use]
pub fn div_s64_rem(dividend: i64, divisor: i32) -> (i64, i32) {
    let (quot, rem) = div64_s64_rem(dividend, i64::from(divisor));
    (quot, rem as i32)
}

/// Linux `iter_div_u64_rem`. Returns `(quotient, remainder)`.
///
/// The quotient is a `u32`, matching Linux. Values above `u32::MAX` wrap.
/// A zero divisor returns `(u32::MAX, dividend)`.
#[must_use]
pub fn iter_div_u64_rem(dividend: u64, divisor: u32) -> (u32, u64) {
    let (quot, rem) = div64_u64_rem(dividend, u64::from(divisor));
    if divisor == 0 {
        (u32::MAX, rem)
    } else {
        (quot as u32, rem)
    }
}

/// Linux `mul_u64_u32_div`. Returns `(a * mul) / divisor`.
///
/// The product is computed in 128 bits. The quotient is truncated to 64 bits,
/// matching the Linux helper. A zero divisor returns `u64::MAX`.
#[must_use]
pub fn mul_u64_u32_div(a: u64, mul: u32, divisor: u32) -> u64 {
    let Some(d) = core::num::NonZeroU128::new(u128::from(divisor)) else {
        return u64::MAX;
    };
    ((u128::from(a) * u128::from(mul)) / d) as u64
}

/// Linux `mul_u64_u64_shr`. Returns `(a * b) >> shift` truncated to 64 bits.
///
/// A shift of 128 or more returns 0.
#[must_use]
pub fn mul_u64_u64_shr(a: u64, b: u64, shift: u32) -> u64 {
    if shift >= 128 {
        0
    } else {
        ((u128::from(a) * u128::from(b)) >> shift) as u64
    }
}

/// Linux `mul_u64_u32_shr`. Returns `(a * mul) >> shift` truncated to 64 bits.
///
/// A shift of 128 or more returns 0.
#[must_use]
pub fn mul_u64_u32_shr(a: u64, mul: u32, shift: u32) -> u64 {
    if shift >= 128 {
        0
    } else {
        ((u128::from(a) * u128::from(mul)) >> shift) as u64
    }
}

/// Linux `mul_s64_u64_shr`. Returns the signed product shifted right.
///
/// The magnitude uses `mul_u64_u64_shr`. A negative `a` negates that result
/// with wrapping two's-complement arithmetic. `i64::MIN` uses magnitude `2^63`.
#[must_use]
pub fn mul_s64_u64_shr(a: i64, b: u64, shift: u32) -> u64 {
    let ret = mul_u64_u64_shr(a.unsigned_abs(), b, shift);
    if a < 0 {
        (ret as i64).wrapping_neg() as u64
    } else {
        ret
    }
}

/// Linux `mul_u64_u32_add_u64_shr`. Returns `(a * mul + b) >> shift` truncated to 64 bits.
///
/// A shift of 128 or more returns 0.
#[must_use]
pub fn mul_u64_u32_add_u64_shr(a: u64, mul: u32, b: u64, shift: u32) -> u64 {
    if shift >= 128 {
        0
    } else {
        ((u128::from(a) * u128::from(mul) + u128::from(b)) >> shift) as u64
    }
}

/// Linux `struct polynomial_term`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolynomialTerm {
    /// Degree of the term.
    pub deg: u32,
    /// Coefficient.
    pub coef: i64,
    /// Divider applied once per degree.
    pub divider: i64,
    /// Divider leftover after redistribution.
    pub divider_leftover: i64,
}

/// Linux `struct polynomial`. The last term must have degree 0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Polynomial<'a> {
    /// Final divider. Zero is treated as 1.
    pub total_divider: i64,
    /// Terms ending with degree 0.
    pub terms: &'a [PolynomialTerm],
}

/// Linux `polynomial_calc`.
///
/// Walks terms through the degree-0 terminator. A zero per-step divider or
/// leftover returns 0 for that step instead of dividing by zero.
#[must_use]
pub fn polynomial_calc(poly: &Polynomial<'_>, data: i64) -> i64 {
    let total_divider = if poly.total_divider == 0 {
        1
    } else {
        poly.total_divider
    };
    let mut ret = 0i64;

    for term in poly.terms {
        let mut tmp = term.coef;
        for _ in 0..term.deg {
            tmp = mult_frac(tmp, data, term.divider);
        }
        ret = ret.wrapping_add(div_or_zero(tmp, term.divider_leftover));
        if term.deg == 0 {
            break;
        }
    }

    div_or_zero(ret, total_divider)
}

fn mult_frac(x: i64, n: i64, d: i64) -> i64 {
    if d == 0 {
        return 0;
    }
    let q = x.wrapping_div(d);
    let r = x.wrapping_rem(d);
    q.wrapping_mul(n)
        .wrapping_add(r.wrapping_mul(n).wrapping_div(d))
}

fn div_or_zero(x: i64, d: i64) -> i64 {
    x.checked_div(d).unwrap_or(0)
}

fn fls(x: u32) -> u32 {
    if x == 0 { 0 } else { 32 - x.leading_zeros() }
}

/// Linux `intlog10`. Returns `log10(value) * 2^24`. `value == 0` returns 0.
#[must_use]
pub fn intlog10(value: u32) -> u32 {
    if value == 0 {
        return 0;
    }
    let log = u64::from(intlog2(value));
    ((log * 646456993) >> 31) as u32
}

/// Linux `lcm`.
#[must_use]
pub fn lcm(a: u64, b: u64) -> u64 {
    if a != 0 && b != 0 {
        (a / gcd(a, b)).wrapping_mul(b)
    } else {
        0
    }
}

/// Linux `lcm_not_zero`.
#[must_use]
pub fn lcm_not_zero(a: u64, b: u64) -> u64 {
    let l = lcm(a, b);
    if l != 0 {
        l
    } else if b != 0 {
        b
    } else {
        a
    }
}

/// Linux `gcd`.
#[must_use]
pub fn gcd(mut a: u64, mut b: u64) -> u64 {
    let r = a | b;
    if a == 0 || b == 0 {
        return r;
    }

    b >>= b.trailing_zeros();
    if b == 1 {
        return r.isolate_lowest_one();
    }

    loop {
        a >>= a.trailing_zeros();
        if a == 1 {
            return r.isolate_lowest_one();
        }
        if a == b {
            return a << r.trailing_zeros();
        }
        if a < b {
            core::mem::swap(&mut a, &mut b);
        }
        a -= b;
    }
}

/// Linux `int_pow`. Overflow wraps like unsigned 64-bit multiply.
#[must_use]
pub fn int_pow(mut base: u64, mut exp: u32) -> u64 {
    let mut result = 1u64;
    while exp != 0 {
        if exp & 1 != 0 {
            result = result.wrapping_mul(base);
        }
        exp >>= 1;
        base = base.wrapping_mul(base);
    }
    result
}

/// Linux `int_sqrt`.
#[must_use]
pub fn int_sqrt(mut x: u64) -> u64 {
    if x <= 1 {
        return x;
    }

    let mut y = 0u64;
    let mut m = 1u64 << (fls64(x) & !1);
    while m != 0 {
        let b = y + m;
        y >>= 1;
        if x >= b {
            x -= b;
            y += m;
        }
        m >>= 2;
    }
    y
}

/// Linux `int_sqrt64`.
#[must_use]
pub fn int_sqrt64(x: u64) -> u32 {
    int_sqrt(x) as u32
}

fn fls64(x: u64) -> u32 {
    63 - x.leading_zeros()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int_sqrt_matches_linux_kunit_vectors() {
        let cases = [
            (0, 0),
            (1, 1),
            (2, 1),
            (3, 1),
            (4, 2),
            (5, 2),
            (6, 2),
            (7, 2),
            (8, 2),
            (9, 3),
            (15, 3),
            (16, 4),
            (17, 4),
            (80, 8),
            (81, 9),
            (82, 9),
            (255, 15),
            (256, 16),
            (257, 16),
            (2147483648, 46340),
            (4294967295, 65535),
        ];
        for (x, expected) in cases {
            assert_eq!(int_sqrt(x), expected);
            assert_eq!(u64::from(int_sqrt64(x)), expected);
        }
        assert_eq!(int_sqrt(u64::MAX), 4294967295);
        assert_eq!(int_sqrt64(u64::MAX), 4294967295);
    }

    #[test]
    fn int_pow_matches_linux_kunit_vectors() {
        assert_eq!(int_pow(64, 0), 1);
        assert_eq!(int_pow(64, 1), 64);
        assert_eq!(int_pow(0, 5), 0);
        assert_eq!(int_pow(1, 64), 1);
        assert_eq!(int_pow(2, 2), 4);
        assert_eq!(int_pow(2, 3), 8);
        assert_eq!(int_pow(5, 5), 3125);
        assert_eq!(int_pow(u64::MAX, 1), u64::MAX);
        assert_eq!(int_pow(2, 63), 9223372036854775808);
        assert_eq!(int_pow(0, 0), 1);
        assert_eq!(int_pow(2, 64), 0);
    }

    #[test]
    fn gcd_matches_linux_kunit_vectors() {
        assert_eq!(gcd(48, 18), 6);
        assert_eq!(gcd(18, 48), 6);
        assert_eq!(gcd(56, 98), 14);
        assert_eq!(gcd(17, 13), 1);
        assert_eq!(gcd(101, 103), 1);
        assert_eq!(gcd(270, 192), 6);
        assert_eq!(gcd(0, 5), 5);
        assert_eq!(gcd(7, 0), 7);
        assert_eq!(gcd(0, 0), 0);
        assert_eq!(gcd(36, 36), 36);
        assert_eq!(gcd(u64::MAX, 1), 1);
        assert_eq!(gcd(u64::MAX, u64::MAX), u64::MAX);
        assert_eq!(gcd(1 << 20, 1 << 12), 1 << 12);
    }

    #[test]
    fn lcm_matches_linux_formula() {
        assert_eq!(lcm(4, 6), 12);
        assert_eq!(lcm(21, 6), 42);
        assert_eq!(lcm(7, 1), 7);
        assert_eq!(lcm(0, 5), 0);
        assert_eq!(lcm(7, 0), 0);
        assert_eq!(lcm(0, 0), 0);
        assert_eq!(lcm_not_zero(4, 6), 12);
        assert_eq!(lcm_not_zero(0, 5), 5);
        assert_eq!(lcm_not_zero(7, 0), 7);
        assert_eq!(lcm_not_zero(0, 0), 0);
        assert_eq!(lcm(u64::MAX, 1), u64::MAX);
    }

    #[test]
    fn intlog2_matches_linux_kunit_vectors() {
        assert_eq!(intlog2(0), 0);
        assert_eq!(intlog2(1), 0);
        assert_eq!(intlog2(2), 16777216);
        assert_eq!(intlog2(3), 26591232);
        assert_eq!(intlog2(4), 33554432);
        assert_eq!(intlog2(8), 50331648);
        assert_eq!(intlog2(16), 67108864);
        assert_eq!(intlog2(32), 83886080);
        assert_eq!(intlog2(u32::MAX), 536870911);
    }

    #[test]
    fn intlog10_matches_linux_kunit_vectors() {
        assert_eq!(intlog10(0), 0);
        assert_eq!(intlog10(1), 0);
        assert_eq!(intlog10(6), 13055203);
        assert_eq!(intlog10(10), 16777225);
        assert_eq!(intlog10(100), 33554450);
        assert_eq!(intlog10(1000), 50331675);
        assert_eq!(intlog10(10000), 67108862);
        assert_eq!(intlog10(u32::MAX), 161614247);
    }

    #[test]
    fn reciprocal_divide_matches_plain_division() {
        assert_eq!(reciprocal_value(0), ReciprocalValue::default());
        let divisors = [
            1u32,
            2,
            3,
            7,
            10,
            255,
            256,
            1000,
            0x7fff_ffff,
            0x8000_0000,
            u32::MAX,
        ];
        let dividends = [0u32, 1, 2, 3, 10, 255, 1000, 0x8000_0000, u32::MAX];
        for d in divisors {
            let r = reciprocal_value(d);
            for a in dividends {
                assert_eq!(reciprocal_divide(a, r), a / d);
            }
        }
    }

    #[test]
    fn reciprocal_value_adv_matches_linux_vectors() {
        assert_eq!(reciprocal_value_adv(0, 32), ReciprocalValueAdv::default());
        assert_eq!(
            reciprocal_value_adv(1, 32),
            ReciprocalValueAdv {
                m: 1,
                sh: 0,
                exp: 0,
                is_wide_m: true,
            }
        );
        assert_eq!(
            reciprocal_value_adv(3, 32),
            ReciprocalValueAdv {
                m: 2_863_311_531,
                sh: 1,
                exp: 2,
                is_wide_m: false,
            }
        );
        assert_eq!(
            reciprocal_value_adv(7, 32),
            ReciprocalValueAdv {
                m: 613_566_757,
                sh: 3,
                exp: 3,
                is_wide_m: true,
            }
        );
        assert_eq!(
            reciprocal_value_adv(10, 32),
            ReciprocalValueAdv {
                m: 3_435_973_837,
                sh: 3,
                exp: 4,
                is_wide_m: false,
            }
        );
        assert_eq!(
            reciprocal_value_adv(0x8000_0000, 32),
            ReciprocalValueAdv {
                m: 1,
                sh: 31,
                exp: 31,
                is_wide_m: true,
            }
        );
        assert_eq!(
            reciprocal_value_adv(0x8000_0001, 32),
            ReciprocalValueAdv {
                m: u32::MAX,
                sh: 31,
                exp: 32,
                is_wide_m: false,
            }
        );
    }

    #[test]
    fn reciprocal_divide_adv_matches_plain_division() {
        assert_eq!(reciprocal_divide_adv(10, 0), 0);
        let divisors = [
            1u32,
            2,
            3,
            5,
            7,
            10,
            255,
            256,
            1000,
            0x7fff_ffff,
            0x8000_0000,
            0x8000_0001,
            u32::MAX,
        ];
        let dividends = [0u32, 1, 2, 3, 10, 255, 1000, 0x8000_0000, u32::MAX];
        for d in divisors {
            for n in dividends {
                assert_eq!(reciprocal_divide_adv(n, d), n / d);
            }
        }
        for d in 1u32..300 {
            for n in [0u32, 1, 7, 255, 1000, u32::MAX] {
                assert_eq!(reciprocal_divide_adv(n, d), n / d);
            }
        }
    }

    #[test]
    fn rational_best_approximation_matches_linux_kunit_vectors() {
        let cases = [
            (1230, 10, 100, 20, 100, 1),
            (34567, 100, 120, 20, 120, 1),
            (1, 30, 100, 10, 0, 1),
            (1, 19, 100, 10, 1, 10),
            (27, 32, 16, 16, 11, 13),
            (1155, 7735, 255, 255, 33, 221),
            (87, 32, 70, 32, 68, 25),
            (14533, 4626, 15000, 2400, 7433, 2366),
            (31415, 10000, 255, 31, 22, 7),
        ];
        for (num, den, max_num, max_den, exp_num, exp_den) in cases {
            assert_eq!(
                rational_best_approximation(num, den, max_num, max_den),
                (exp_num, exp_den)
            );
        }
        assert_eq!(rational_best_approximation(1, 0, 100, 20), (1, 0));
        assert_eq!(rational_best_approximation(0, 1, 100, 20), (0, 1));
    }

    #[test]
    fn mul_u64_u64_div_u64_matches_linux_test_vectors() {
        let cases = [
            (0xb, 0x7, 0x3, 0x19, 1),
            (0xffff_0000, 0xffff_0000, 0xf, 0x1110_eeef_0000_0000, 0),
            (0xffff_ffff, 0xffff_ffff, 0x1, 0xffff_fffe_0000_0001, 0),
            (0xffff_ffff, 0xffff_ffff, 0x2, 0x7fff_ffff_0000_0000, 1),
            (0x1_ffff_ffff, 0xffff_ffff, 0x2, 0xffff_fffe_8000_0000, 1),
            (0x1_ffff_ffff, 0xffff_ffff, 0x3, 0xaaaa_aaa9_aaaa_aaab, 0),
            (0x1_ffff_ffff, 0x1_ffff_ffff, 0x4, 0xffff_ffff_0000_0000, 1),
            (
                0xffff_0000_0000_0000,
                0xffff_0000_0000_0000,
                0xffff_0000_0000_0001,
                0xfffe_ffff_ffff_ffff,
                1,
            ),
            (
                0x3333_3333_3333_3333,
                0x3333_3333_3333_3333,
                0x5555_5555_5555_5555,
                0x1eb8_51eb_851e_b851,
                1,
            ),
            (0x7fff_ffff_ffff_ffff, 0x2, 0x3, 0x5555_5555_5555_5554, 1),
            (0xffff_ffff_ffff_ffff, 0x2, 0x8000_0000_0000_0000, 0x3, 1),
            (0xffff_ffff_ffff_ffff, 0x2, 0xc000_0000_0000_0000, 0x2, 1),
            (
                0xffff_ffff_ffff_ffff,
                0x4000_0000_0000_0004,
                0x8000_0000_0000_0000,
                0x8000_0000_0000_0007,
                1,
            ),
            (
                0xffff_ffff_ffff_ffff,
                0x4000_0000_0000_0001,
                0x8000_0000_0000_0000,
                0x8000_0000_0000_0001,
                1,
            ),
            (
                0xffff_ffff_ffff_ffff,
                0x8000_0000_0000_0001,
                0xffff_ffff_ffff_ffff,
                0x8000_0000_0000_0001,
                0,
            ),
            (
                0xffff_ffff_ffff_fffe,
                0x8000_0000_0000_0001,
                0xffff_ffff_ffff_ffff,
                0x8000_0000_0000_0000,
                1,
            ),
            (
                0xffff_ffff_ffff_ffff,
                0x8000_0000_0000_0001,
                0xffff_ffff_ffff_fffe,
                0x8000_0000_0000_0001,
                1,
            ),
            (
                0xffff_ffff_ffff_ffff,
                0x8000_0000_0000_0001,
                0xffff_ffff_ffff_fffd,
                0x8000_0000_0000_0002,
                1,
            ),
            (
                0x7fff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0xc000_0000_0000_0000,
                0xaaaa_aaaa_aaaa_aaa8,
                1,
            ),
            (
                0xffff_ffff_ffff_ffff,
                0x7fff_ffff_ffff_ffff,
                0xa000_0000_0000_0000,
                0xcccc_cccc_cccc_ccca,
                1,
            ),
            (
                0xffff_ffff_ffff_ffff,
                0x7fff_ffff_ffff_ffff,
                0x9000_0000_0000_0000,
                0xe38e_38e3_8e38_e38b,
                1,
            ),
            (
                0x7fff_ffff_ffff_ffff,
                0x7fff_ffff_ffff_ffff,
                0x5000_0000_0000_0000,
                0xcccc_cccc_cccc_ccc9,
                1,
            ),
            (
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_fffe,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_fffe,
                0,
            ),
            (
                0xe610_2d25_6d7e_a3ae,
                0x70a7_7d0b_e4c3_1201,
                0xd63e_c35a_b322_0357,
                0x78f8_bf8c_c86c_6e18,
                1,
            ),
            (
                0xf53b_ae05_cb86_c6e1,
                0x3847_b32d_2f8d_32e0,
                0xcfd4_f55a_647f_403c,
                0x4268_7f79_d899_8d35,
                1,
            ),
            (
                0x9951_c549_8f94_1092,
                0x1f8c_8bfd_f287_a251,
                0xa3c8_dc5f_81ea_3fe2,
                0x1d88_7cb2_5900_091f,
                1,
            ),
            (
                0x374f_ee9d_aa1b_b2bb,
                0x0d0b_fbff_7b8a_e3ef,
                0xc169_337b_d42d_5179,
                0x03bb_2dba_ffcb_b961,
                1,
            ),
            (
                0xeac0_d03a_c10e_eaf0,
                0x89be_05df_a162_ed9b,
                0x92bb_1679_a41f_0e4b,
                0xdc5f_5cc9_e270_d216,
                1,
            ),
        ];
        for (a, b, d, result, round_up) in cases {
            assert_eq!(mul_u64_u64_div_u64(a, b, d), result);
            assert_eq!(mul_u64_u64_div_u64_roundup(a, b, d), result + round_up);
        }
        assert_eq!(mul_u64_u64_div_u64(1, 1, 0), u64::MAX);
        assert_eq!(mul_u64_u64_div_u64(u64::MAX, u64::MAX, 1), u64::MAX);
        assert_eq!(mul_u64_add_u64_div_u64(3, 5, 4, 2), 9);
    }

    #[test]
    fn div64_u64_matches_linux_test_vectors() {
        let dividends = [
            0x0000_0000_ab27_5080,
            0x0000_000f_e73c_1959,
            0x0000_00e5_4c0a_74b1,
            0x0000_0d43_98ff_1ef9,
            0x0000_a18c_2ee1_c097,
            0x0007_9fb8_0b07_2e4a,
            0x0072_db27_380d_d689,
            0x0842_f488_162e_2284,
            0xf667_4541_1d8a_b063,
            0xffff_ffff_ffff_fffb,
            0xffff_ffff_ffff_fffc,
            0xffff_ffff_ffff_ffff,
        ];
        let divisors = [
            0x0000_0009_u64,
            0x0000_007c,
            0x0000_0204,
            0x0000_cb5b,
            0x0001_0000,
            0x0008_a880,
            0x003f_d3ae,
            0x0b65_8fac,
            0x8000_0001,
            0xdc08_b349,
            0xffff_fffe,
            0xffff_ffff,
        ];
        let first_row = [
            (0x0000_0000_1304_5e47, 0x0000_0001),
            (0x0000_0000_0161_596c, 0x0000_0030),
            (0x0000_0000_0054_e9d4, 0x0000_0130),
            (0x0000_0000_0000_d776, 0x0000_278e),
            (0x0000_0000_0000_ab27, 0x0000_5080),
            (0x0000_0000_0000_13c4, 0x0004_ce80),
            (0x0000_0000_0000_02ae, 0x001e_143c),
            (0x0000_0000_0000_000f, 0x0033_e56c),
            (0x0000_0000_0000_0001, 0x2b27_507f),
            (0x0000_0000_0000_0000, 0xab27_5080),
            (0x0000_0000_0000_0000, 0xab27_5080),
            (0x0000_0000_0000_0000, 0xab27_5080),
        ];
        for (divisor, (quot, rem)) in divisors.iter().zip(first_row) {
            assert_eq!(div64_u64(dividends[0], *divisor), quot);
            assert_eq!(div64_u64_rem(dividends[0], *divisor), (quot, rem));
        }
        for dividend in dividends {
            for divisor in divisors {
                assert_eq!(div64_u64(dividend, divisor), dividend / divisor);
                assert_eq!(
                    div64_u64_rem(dividend, divisor),
                    (dividend / divisor, dividend % divisor)
                );
            }
        }
        assert_eq!(div64_u64(0xffff_ffff_ffff_ffff, 0x1_0000_0000), 0xffff_ffff);
        assert_eq!(
            div64_u64_rem(0xffff_ffff_ffff_ffff, 0x8000_0000_0000_0001),
            (1, 0x7fff_ffff_ffff_fffe)
        );
        assert_eq!(div64_u64(1, 0), u64::MAX);
        assert_eq!(div64_u64_rem(7, 0), (u64::MAX, 7));
    }

    #[test]
    fn div64_s64_matches_truncating_division() {
        let cases = [
            (7, 3, 2, 1),
            (-7, 3, -2, -1),
            (7, -3, -2, 1),
            (-7, -3, 2, -1),
            (0, 5, 0, 0),
            (i64::MAX, 2, i64::MAX / 2, 1),
            (i64::MIN, 1, i64::MIN, 0),
            (i64::MIN, 2, i64::MIN / 2, 0),
            (i64::MIN, -1, i64::MIN, 0),
            (-1, i64::MIN, 0, -1),
        ];
        for (dividend, divisor, quot, rem) in cases {
            assert_eq!(div64_s64(dividend, divisor), quot);
            assert_eq!(div64_s64_rem(dividend, divisor), (quot, rem));
        }
        assert_eq!(div64_s64(1, 0), i64::MAX);
        assert_eq!(div64_s64_rem(-7, 0), (i64::MAX, -7));
    }

    #[test]
    fn div_u64_matches_linux_test_vectors() {
        let dividends = [
            0x0000_0000_ab27_5080,
            0x0000_000f_e73c_1959,
            0xf667_4541_1d8a_b063,
            0xffff_ffff_ffff_ffff,
        ];
        let divisors = [
            0x0000_0009_u32,
            0x0000_007c,
            0x0001_0000,
            0x8000_0001,
            0xffff_ffff,
        ];
        assert_eq!(div_u64(dividends[0], divisors[0]), 0x0000_0000_1304_5e47);
        assert_eq!(div_u64_rem(dividends[0], divisors[0]), (0x1304_5e47, 1));
        for dividend in dividends {
            for divisor in divisors {
                let d = u64::from(divisor);
                assert_eq!(div_u64(dividend, divisor), dividend / d);
                assert_eq!(
                    div_u64_rem(dividend, divisor),
                    (dividend / d, (dividend % d) as u32)
                );
            }
        }
        assert_eq!(div_u64(1, 0), u64::MAX);
        assert_eq!(div_u64_rem(7, 0), (u64::MAX, 7));
    }

    #[test]
    fn div_s64_matches_truncating_division() {
        let cases = [
            (7, 3, 2, 1),
            (-7, 3, -2, -1),
            (7, -3, -2, 1),
            (-7, -3, 2, -1),
            (0, 5, 0, 0),
            (i64::MAX, 2, i64::MAX / 2, 1),
            (i64::MIN, 1, i64::MIN, 0),
            (i64::MIN, -1, i64::MIN, 0),
            (i64::MIN, i32::MIN, 1 << 32, 0),
        ];
        for (dividend, divisor, quot, rem) in cases {
            assert_eq!(div_s64(dividend, divisor), quot);
            assert_eq!(div_s64_rem(dividend, divisor), (quot, rem));
        }
        assert_eq!(div_s64(1, 0), i64::MAX);
        assert_eq!(div_s64_rem(-7, 0), (i64::MAX, -7));
    }

    #[test]
    fn iter_div_u64_rem_matches_div_u64() {
        let cases = [
            (0, 1, 0, 0),
            (5, 3, 1, 2),
            (1_000_000_007, 1_000_000_000, 1, 7),
            (0xffff_ffff, 1, u32::MAX, 0),
            (0x1_0000_0000, 1, 0, 0),
            (0xffff_ffff_ffff_ffff, 0xffff_ffff, 1, 0),
        ];
        for (dividend, divisor, quot, rem) in cases {
            assert_eq!(iter_div_u64_rem(dividend, divisor), (quot, rem));
        }
        assert_eq!(iter_div_u64_rem(0x0000_0000_ab27_5080, 9), (0x1304_5e47, 1));
        assert_eq!(iter_div_u64_rem(7, 0), (u32::MAX, 7));
    }

    #[test]
    fn mul_u64_u32_div_matches_truncated_product() {
        assert_eq!(mul_u64_u32_div(10, 3, 2), 15);
        assert_eq!(mul_u64_u32_div(100, 50, 7), 714);
        assert_eq!(
            mul_u64_u32_div(0x1234_5678_9abc_def0, 1000, 3),
            0xb425_ed09_7b42_4880
        );
        assert_eq!(
            mul_u64_u32_div(u64::MAX, u32::MAX, 1),
            0xffff_ffff_0000_0001
        );
        assert_eq!(mul_u64_u32_div(u64::MAX, 2, 1), 0xffff_ffff_ffff_fffe);
        assert_eq!(mul_u64_u32_div(1, 1, 0), u64::MAX);
        assert_eq!(mul_u64_u32_div(0, 5, 3), 0);
    }

    #[test]
    fn mul_u64_u64_shr_matches_128bit_shift() {
        assert_eq!(mul_u64_u64_shr(10, 3, 0), 30);
        assert_eq!(mul_u64_u64_shr(10, 3, 1), 15);
        assert_eq!(mul_u64_u64_shr(u64::MAX, u64::MAX, 0), 1);
        assert_eq!(
            mul_u64_u64_shr(u64::MAX, u64::MAX, 64),
            0xffff_ffff_ffff_fffe
        );
        assert_eq!(mul_u64_u64_shr(1 << 63, 2, 64), 1);
        assert_eq!(mul_u64_u64_shr(u64::MAX, u64::MAX, 127), 1);
        assert_eq!(mul_u64_u64_shr(u64::MAX, u64::MAX, 128), 0);
        assert_eq!(
            mul_u64_u64_shr(0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321, 32),
            ((0x1234_5678_9abc_def0_u128 * 0x0fed_cba9_8765_4321) >> 32) as u64
        );
    }

    #[test]
    fn mul_u64_u32_shr_matches_128bit_shift() {
        assert_eq!(mul_u64_u32_shr(10, 3, 0), 30);
        assert_eq!(mul_u64_u32_shr(10, 3, 1), 15);
        assert_eq!(
            mul_u64_u32_shr(u64::MAX, u32::MAX, 0),
            0xffff_ffff_0000_0001
        );
        assert_eq!(
            mul_u64_u32_shr(u64::MAX, u32::MAX, 32),
            0xffff_fffe_ffff_ffff
        );
        assert_eq!(mul_u64_u32_shr(1 << 63, 2, 64), 1);
        assert_eq!(mul_u64_u32_shr(u64::MAX, u32::MAX, 96), 0);
        assert_eq!(mul_u64_u32_shr(u64::MAX, u32::MAX, 128), 0);
        assert_eq!(
            mul_u64_u32_shr(0x1234_5678_9abc_def0, 1000, 16),
            ((0x1234_5678_9abc_def0_u128 * 1000) >> 16) as u64
        );
    }

    #[test]
    fn mul_s64_u64_shr_matches_signed_shift() {
        assert_eq!(mul_s64_u64_shr(10, 3, 0), 30);
        assert_eq!(mul_s64_u64_shr(-10, 3, 0), (-30i64) as u64);
        assert_eq!(mul_s64_u64_shr(-10, 3, 1), (-15i64) as u64);
        assert_eq!(mul_s64_u64_shr(0, 5, 4), 0);
        assert_eq!(mul_s64_u64_shr(i64::MIN, 1, 0), i64::MIN as u64);
        assert_eq!(mul_s64_u64_shr(i64::MIN, 2, 1), i64::MIN as u64);
        assert_eq!(mul_s64_u64_shr(-1, 5, 0), (-5i64) as u64);
        assert_eq!(mul_s64_u64_shr(-1, u64::MAX, 64), 0);
        assert_eq!(mul_s64_u64_shr(i64::MAX, 2, 1), i64::MAX as u64);
    }

    #[test]
    fn mul_u64_u32_add_u64_shr_matches_128bit_sum() {
        assert_eq!(mul_u64_u32_add_u64_shr(10, 3, 4, 0), 34);
        assert_eq!(mul_u64_u32_add_u64_shr(10, 3, 4, 1), 17);
        assert_eq!(
            mul_u64_u32_add_u64_shr(u64::MAX, u32::MAX, u64::MAX, 0),
            0xffff_ffff_0000_0000
        );
        assert_eq!(
            mul_u64_u32_add_u64_shr(u64::MAX, u32::MAX, 1, 32),
            0xffff_fffe_ffff_ffff
        );
        assert_eq!(mul_u64_u32_add_u64_shr(1 << 63, 2, 0, 64), 1);
        assert_eq!(
            mul_u64_u32_add_u64_shr(u64::MAX, u32::MAX, u64::MAX, 128),
            0
        );
        assert_eq!(
            mul_u64_u32_add_u64_shr(0x1234_5678_9abc_def0, 1000, 7, 16),
            ((0x1234_5678_9abc_def0_u128 * 1000 + 7) >> 16) as u64
        );
    }

    #[test]
    fn polynomial_calc_matches_linux_kunit_vectors() {
        let constant = Polynomial {
            total_divider: 1,
            terms: &[PolynomialTerm {
                deg: 0,
                coef: 5,
                divider: 1,
                divider_leftover: 1,
            }],
        };
        let simple = Polynomial {
            total_divider: 1,
            terms: &[
                PolynomialTerm {
                    deg: 2,
                    coef: 2,
                    divider: 1,
                    divider_leftover: 1,
                },
                PolynomialTerm {
                    deg: 1,
                    coef: 3,
                    divider: 1,
                    divider_leftover: 1,
                },
                PolynomialTerm {
                    deg: 0,
                    coef: 5,
                    divider: 1,
                    divider_leftover: 1,
                },
            ],
        };
        let negative = Polynomial {
            total_divider: 1,
            terms: &[
                PolynomialTerm {
                    deg: 1,
                    coef: -5,
                    divider: 1,
                    divider_leftover: 1,
                },
                PolynomialTerm {
                    deg: 0,
                    coef: 100,
                    divider: 1,
                    divider_leftover: 1,
                },
            ],
        };
        let total = Polynomial {
            total_divider: 10,
            terms: &[
                PolynomialTerm {
                    deg: 1,
                    coef: 150,
                    divider: 1,
                    divider_leftover: 1,
                },
                PolynomialTerm {
                    deg: 0,
                    coef: 50,
                    divider: 1,
                    divider_leftover: 1,
                },
            ],
        };
        let step = Polynomial {
            total_divider: 1,
            terms: &[
                PolynomialTerm {
                    deg: 1,
                    coef: 1,
                    divider: 2,
                    divider_leftover: 1,
                },
                PolynomialTerm {
                    deg: 0,
                    coef: 0,
                    divider: 1,
                    divider_leftover: 1,
                },
            ],
        };
        let leftover = Polynomial {
            total_divider: 1,
            terms: &[
                PolynomialTerm {
                    deg: 2,
                    coef: 100,
                    divider: 10,
                    divider_leftover: 5,
                },
                PolynomialTerm {
                    deg: 0,
                    coef: 0,
                    divider: 1,
                    divider_leftover: 1,
                },
            ],
        };
        let cubic = Polynomial {
            total_divider: 1,
            terms: &[
                PolynomialTerm {
                    deg: 3,
                    coef: 2,
                    divider: 1,
                    divider_leftover: 1,
                },
                PolynomialTerm {
                    deg: 0,
                    coef: 0,
                    divider: 1,
                    divider_leftover: 1,
                },
            ],
        };
        let zero_coef = Polynomial {
            total_divider: 1,
            terms: &[
                PolynomialTerm {
                    deg: 2,
                    coef: 0,
                    divider: 1,
                    divider_leftover: 1,
                },
                PolynomialTerm {
                    deg: 1,
                    coef: 4,
                    divider: 1,
                    divider_leftover: 1,
                },
                PolynomialTerm {
                    deg: 0,
                    coef: 1,
                    divider: 1,
                    divider_leftover: 1,
                },
            ],
        };
        let zero_total = Polynomial {
            total_divider: 0,
            terms: &[PolynomialTerm {
                deg: 0,
                coef: 9,
                divider: 1,
                divider_leftover: 1,
            }],
        };

        assert_eq!(polynomial_calc(&constant, 0), 5);
        assert_eq!(polynomial_calc(&constant, 42), 5);
        assert_eq!(polynomial_calc(&simple, 0), 5);
        assert_eq!(polynomial_calc(&simple, 10), 235);
        assert_eq!(polynomial_calc(&negative, 10), 50);
        assert_eq!(polynomial_calc(&negative, 20), 0);
        assert_eq!(polynomial_calc(&total, 3), 50);
        assert_eq!(polynomial_calc(&step, 100), 50);
        assert_eq!(polynomial_calc(&leftover, 30), 180);
        assert_eq!(polynomial_calc(&simple, 1), 10);
        assert_eq!(polynomial_calc(&simple, -1), 4);
        assert_eq!(polynomial_calc(&simple, -3), 14);
        assert_eq!(polynomial_calc(&zero_total, 42), 9);
        assert_eq!(polynomial_calc(&zero_coef, 10), 41);
        assert_eq!(polynomial_calc(&cubic, 5), 250);
        assert_eq!(polynomial_calc(&cubic, -2), -16);
    }
}
