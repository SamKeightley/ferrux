// SPDX-License-Identifier: GPL-2.0
//! Linux integer math helpers.
//!
//! `int_sqrt` returns `floor(sqrt(x))` with the shift-and-subtract algorithm
//! from `lib/math/int_sqrt.c`. This port sets `BITS_PER_LONG = 64`, so
//! `int_sqrt64` is the same computation narrowed to `u32`.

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
}
