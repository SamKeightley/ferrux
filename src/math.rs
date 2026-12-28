// SPDX-License-Identifier: GPL-2.0
//! Linux integer math helpers.
//!
//! `int_sqrt` returns `floor(sqrt(x))` with the shift-and-subtract algorithm
//! from `lib/math/int_sqrt.c`. This port sets `BITS_PER_LONG = 64`, so
//! `int_sqrt64` is the same computation narrowed to `u32`.
//! `int_pow` raises a `u64` base to an unsigned exponent. Overflow wraps.
//! `gcd` returns the greatest common divisor with the Linux binary algorithm.
//! `lcm` returns the least common multiple. Overflow wraps.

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
}
