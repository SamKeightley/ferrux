// SPDX-License-Identifier: GPL-2.0 OR MIT
//! Overflow helpers matching Linux `include/linux/overflow.h`.
//!
//! Checked arithmetic writes the wrapped result and reports whether the
//! mathematical value fit in the destination type. Size helpers saturate at
//! `usize::MAX`, matching 64-bit Linux `SIZE_MAX`. Allocator and flexible-array
//! macros stay out because this port has no allocator and forbids `unsafe`.

/// Integer types that Linux overflow helpers operate on.
pub trait OverflowInt: Copy + PartialEq + PartialOrd {
    /// Mathematical value as `i128`.
    fn to_i128(self) -> i128;
    /// Truncate to this type with two's-complement wrapping.
    fn from_i128_wrap(v: i128) -> Self;
    /// Smallest representable value.
    fn type_min() -> Self;
    /// Largest representable value.
    fn type_max() -> Self;
    /// Bit width of this type.
    const BITS: u32;
    /// Whether this type is signed.
    const SIGNED: bool;
}

macro_rules! overflow_int {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl OverflowInt for $ty {
                fn to_i128(self) -> i128 {
                    i128::from(self)
                }
                fn from_i128_wrap(v: i128) -> Self {
                    v as Self
                }
                fn type_min() -> Self {
                    <$ty>::MIN
                }
                fn type_max() -> Self {
                    <$ty>::MAX
                }
                const BITS: u32 = <$ty>::BITS;
                const SIGNED: bool = <$ty>::MIN != 0;
            }
        )+
    };
}

overflow_int!(u8, u16, u32, u64, i8, i16, i32, i64);

impl OverflowInt for usize {
    fn to_i128(self) -> i128 {
        i128::from(self as u64)
    }
    fn from_i128_wrap(v: i128) -> Self {
        v as Self
    }
    fn type_min() -> Self {
        usize::MIN
    }
    fn type_max() -> Self {
        usize::MAX
    }
    const BITS: u32 = usize::BITS;
    const SIGNED: bool = false;
}

impl OverflowInt for isize {
    fn to_i128(self) -> i128 {
        i128::from(self as i64)
    }
    fn from_i128_wrap(v: i128) -> Self {
        v as Self
    }
    fn type_min() -> Self {
        isize::MIN
    }
    fn type_max() -> Self {
        isize::MAX
    }
    const BITS: u32 = isize::BITS;
    const SIGNED: bool = true;
}

fn fits<D: OverflowInt>(v: i128) -> bool {
    v >= D::type_min().to_i128() && v <= D::type_max().to_i128()
}

/// Linux `check_add_overflow`. Returns `(wrapped_sum, overflowed)`.
#[must_use]
pub fn check_add_overflow<A, B, D>(a: A, b: B) -> (D, bool)
where
    A: OverflowInt,
    B: OverflowInt,
    D: OverflowInt,
{
    let sum = a.to_i128() + b.to_i128();
    (D::from_i128_wrap(sum), !fits::<D>(sum))
}

/// Linux `check_sub_overflow`. Returns `(wrapped_difference, overflowed)`.
#[must_use]
pub fn check_sub_overflow<A, B, D>(a: A, b: B) -> (D, bool)
where
    A: OverflowInt,
    B: OverflowInt,
    D: OverflowInt,
{
    let diff = a.to_i128() - b.to_i128();
    (D::from_i128_wrap(diff), !fits::<D>(diff))
}

/// Linux `check_mul_overflow`. Returns `(wrapped_product, overflowed)`.
#[must_use]
pub fn check_mul_overflow<A, B, D>(a: A, b: B) -> (D, bool)
where
    A: OverflowInt,
    B: OverflowInt,
    D: OverflowInt,
{
    match a.to_i128().checked_mul(b.to_i128()) {
        Some(prod) => (D::from_i128_wrap(prod), !fits::<D>(prod)),
        None => {
            let prod = (a.to_i128() as u128).wrapping_mul(b.to_i128() as u128);
            (D::from_i128_wrap(i128::from(prod as u64)), true)
        }
    }
}

/// Linux `wrapping_add`.
#[must_use]
pub fn wrapping_add<A, B, D>(a: A, b: B) -> D
where
    A: OverflowInt,
    B: OverflowInt,
    D: OverflowInt,
{
    check_add_overflow(a, b).0
}

/// Linux `wrapping_sub`.
#[must_use]
pub fn wrapping_sub<A, B, D>(a: A, b: B) -> D
where
    A: OverflowInt,
    B: OverflowInt,
    D: OverflowInt,
{
    check_sub_overflow(a, b).0
}

/// Linux `wrapping_mul`.
#[must_use]
pub fn wrapping_mul<A, B, D>(a: A, b: B) -> D
where
    A: OverflowInt,
    B: OverflowInt,
    D: OverflowInt,
{
    check_mul_overflow(a, b).0
}

/// Linux `wrapping_assign_add`.
pub fn wrapping_assign_add<T: OverflowInt>(var: &mut T, offset: T) -> T {
    *var = wrapping_add(*var, offset);
    *var
}

/// Linux `wrapping_assign_sub`.
pub fn wrapping_assign_sub<T: OverflowInt>(var: &mut T, offset: T) -> T {
    *var = wrapping_sub(*var, offset);
    *var
}

/// Linux `check_shl_overflow`. Returns `(wrapped_shift, overflowed)`.
#[must_use]
pub fn check_shl_overflow<A, D>(a: A, s: i64) -> (D, bool)
where
    A: OverflowInt,
    D: OverflowInt,
{
    let bits = i64::from(D::BITS);
    let to_shift = if s >= 0 && s < bits { s as u32 } else { 0 };
    let a_full = a.to_i128() as u64;
    let shifted = u128::from(a_full) << to_shift;
    let dest = D::from_i128_wrap(i128::from(shifted as u64));
    let dest_neg = D::SIGNED && dest.to_i128() < 0;
    let restored = dest.to_i128() >> to_shift;
    let overflow =
        i64::from(to_shift) != s || dest_neg || a.to_i128() < 0 || restored != a.to_i128();
    (dest, overflow)
}

/// Linux `overflows_type`.
#[must_use]
pub fn overflows_type<S, D>(n: S) -> bool
where
    S: OverflowInt,
    D: OverflowInt,
{
    !fits::<D>(n.to_i128())
}

/// Linux `range_overflows`. Range is `[start, start + size)` against `[0, max)`.
#[must_use]
pub fn range_overflows<T: OverflowInt>(start: T, size: T, max: T) -> bool {
    start >= max || size.to_i128() > max.to_i128() - start.to_i128()
}

/// Linux `range_end_overflows`. A zero-size range at `max` is allowed.
#[must_use]
pub fn range_end_overflows<T: OverflowInt>(start: T, size: T, max: T) -> bool {
    start > max || size.to_i128() > max.to_i128() - start.to_i128()
}

/// Linux `size_mul`. Saturates at `usize::MAX`.
#[must_use]
pub fn size_mul(factor1: usize, factor2: usize) -> usize {
    let (prod, overflow) = check_mul_overflow(factor1, factor2);
    if overflow { usize::MAX } else { prod }
}

/// Linux `size_add`. Saturates at `usize::MAX`.
#[must_use]
pub fn size_add(addend1: usize, addend2: usize) -> usize {
    let (sum, overflow) = check_add_overflow(addend1, addend2);
    if overflow { usize::MAX } else { sum }
}

/// Linux `size_sub`. Saturates at `usize::MAX`.
#[must_use]
pub fn size_sub(minuend: usize, subtrahend: usize) -> usize {
    if minuend == usize::MAX || subtrahend == usize::MAX {
        return usize::MAX;
    }
    let (diff, overflow) = check_sub_overflow(minuend, subtrahend);
    if overflow { usize::MAX } else { diff }
}

/// Linux `array_size`.
#[must_use]
pub fn array_size(a: usize, b: usize) -> usize {
    size_mul(a, b)
}

/// Linux `array3_size`.
#[must_use]
pub fn array3_size(a: usize, b: usize, c: usize) -> usize {
    size_mul(size_mul(a, b), c)
}

/// Linux `flex_array_size`.
#[must_use]
pub fn flex_array_size(count: usize, elem_size: usize) -> usize {
    size_mul(count, elem_size)
}

/// Linux `struct_size`.
#[must_use]
pub fn struct_size(base: usize, count: usize, elem_size: usize) -> usize {
    size_add(base, flex_array_size(count, elem_size))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Arith<A, B, D> {
        a: A,
        b: B,
        sum: D,
        diff: D,
        prod: D,
        s_of: bool,
        d_of: bool,
        p_of: bool,
    }

    fn check_arith<A, B, D>(cases: &[Arith<A, B, D>])
    where
        A: OverflowInt,
        B: OverflowInt,
        D: OverflowInt + core::fmt::Debug,
    {
        for case in cases {
            let (sum, s_of) = check_add_overflow::<A, B, D>(case.a, case.b);
            assert_eq!(s_of, case.s_of);
            assert_eq!(sum, case.sum);
            let (sum_swap, s_of_swap) = check_add_overflow::<B, A, D>(case.b, case.a);
            assert_eq!(s_of_swap, case.s_of);
            assert_eq!(sum_swap, case.sum);
            let (diff, d_of) = check_sub_overflow::<A, B, D>(case.a, case.b);
            assert_eq!(d_of, case.d_of);
            assert_eq!(diff, case.diff);
            let (prod, p_of) = check_mul_overflow::<A, B, D>(case.a, case.b);
            assert_eq!(p_of, case.p_of);
            assert_eq!(prod, case.prod);
            let (prod_swap, p_of_swap) = check_mul_overflow::<B, A, D>(case.b, case.a);
            assert_eq!(p_of_swap, case.p_of);
            assert_eq!(prod_swap, case.prod);
            assert_eq!(wrapping_add::<A, B, D>(case.a, case.b), case.sum);
            assert_eq!(wrapping_sub::<A, B, D>(case.a, case.b), case.diff);
            assert_eq!(wrapping_mul::<A, B, D>(case.a, case.b), case.prod);
        }
    }

    #[test]
    fn arithmetic_matches_linux_kunit() {
        check_arith(&[
            Arith {
                a: 0u8,
                b: 0,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 1u8,
                b: 1,
                sum: 2,
                diff: 0,
                prod: 1,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 0u8,
                b: 1,
                sum: 1,
                diff: u8::MAX,
                prod: 0,
                s_of: false,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: 1u8,
                b: 0,
                sum: 1,
                diff: 1,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 0u8,
                b: u8::MAX,
                sum: u8::MAX,
                diff: 1,
                prod: 0,
                s_of: false,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: u8::MAX,
                b: 0,
                sum: u8::MAX,
                diff: u8::MAX,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 1u8,
                b: u8::MAX,
                sum: 0,
                diff: 2,
                prod: u8::MAX,
                s_of: true,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: u8::MAX,
                b: 1,
                sum: 0,
                diff: u8::MAX - 1,
                prod: u8::MAX,
                s_of: true,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: u8::MAX,
                b: u8::MAX,
                sum: u8::MAX - 1,
                diff: 0,
                prod: 1,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: u8::MAX,
                b: u8::MAX - 1,
                sum: u8::MAX - 2,
                diff: 1,
                prod: 2,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: u8::MAX - 1,
                b: u8::MAX,
                sum: u8::MAX - 2,
                diff: u8::MAX,
                prod: 2,
                s_of: true,
                d_of: true,
                p_of: true,
            },
            Arith {
                a: 1u8 << 3,
                b: 1 << 3,
                sum: 1 << 4,
                diff: 0,
                prod: 1 << 6,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 1u8 << 4,
                b: 1 << 4,
                sum: 1 << 5,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: 1u8 << 4,
                b: 1 << 3,
                sum: 3 * (1 << 3),
                diff: 1 << 3,
                prod: 1 << 7,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 1u8 << 7,
                b: 1 << 7,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: 48u8,
                b: 32,
                sum: 80,
                diff: 16,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: 128u8,
                b: 128,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: 123u8,
                b: 234,
                sum: 101,
                diff: 145,
                prod: 110,
                s_of: true,
                d_of: true,
                p_of: true,
            },
        ]);

        check_arith(&[
            Arith {
                a: 0i8,
                b: 0,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 0i8,
                b: i8::MAX,
                sum: i8::MAX,
                diff: -i8::MAX,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: i8::MAX,
                b: 0,
                sum: i8::MAX,
                diff: i8::MAX,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 0i8,
                b: i8::MIN,
                sum: i8::MIN,
                diff: i8::MIN,
                prod: 0,
                s_of: false,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: i8::MIN,
                b: 0,
                sum: i8::MIN,
                diff: i8::MIN,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: -1i8,
                b: i8::MIN,
                sum: i8::MAX,
                diff: i8::MAX,
                prod: i8::MIN,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: i8::MIN,
                b: -1,
                sum: i8::MAX,
                diff: -i8::MAX,
                prod: i8::MIN,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: -1i8,
                b: i8::MAX,
                sum: i8::MAX - 1,
                diff: i8::MIN,
                prod: -i8::MAX,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: i8::MAX,
                b: -1,
                sum: i8::MAX - 1,
                diff: i8::MIN,
                prod: -i8::MAX,
                s_of: false,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: -1i8,
                b: -i8::MAX,
                sum: i8::MIN,
                diff: i8::MAX - 1,
                prod: i8::MAX,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: -i8::MAX,
                b: -1,
                sum: i8::MIN,
                diff: i8::MIN + 2,
                prod: i8::MAX,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 1i8,
                b: i8::MIN,
                sum: -i8::MAX,
                diff: -i8::MAX,
                prod: i8::MIN,
                s_of: false,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: i8::MIN,
                b: 1,
                sum: -i8::MAX,
                diff: i8::MAX,
                prod: i8::MIN,
                s_of: false,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: 1i8,
                b: i8::MAX,
                sum: i8::MIN,
                diff: i8::MIN + 2,
                prod: i8::MAX,
                s_of: true,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: i8::MAX,
                b: 1,
                sum: i8::MIN,
                diff: i8::MAX - 1,
                prod: i8::MAX,
                s_of: true,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: i8::MIN,
                b: i8::MIN,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: i8::MAX,
                b: i8::MAX,
                sum: -2,
                diff: 0,
                prod: 1,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: -4i8,
                b: -32,
                sum: -36,
                diff: 28,
                prod: -128,
                s_of: false,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: -4i8,
                b: 32,
                sum: 28,
                diff: -36,
                prod: -128,
                s_of: false,
                d_of: false,
                p_of: false,
            },
        ]);

        check_arith(&[
            Arith {
                a: 0u16,
                b: 0,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 1u16,
                b: 1,
                sum: 2,
                diff: 0,
                prod: 1,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 0u16,
                b: 1,
                sum: 1,
                diff: u16::MAX,
                prod: 0,
                s_of: false,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: u16::MAX,
                b: u16::MAX,
                sum: u16::MAX - 1,
                diff: 0,
                prod: 1,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: 123u16,
                b: 234,
                sum: 357,
                diff: 65425,
                prod: 28782,
                s_of: false,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: 1234u16,
                b: 2345,
                sum: 3579,
                diff: 64425,
                prod: 10146,
                s_of: false,
                d_of: true,
                p_of: true,
            },
        ]);

        check_arith(&[
            Arith {
                a: 0u32,
                b: 0,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: u32::MAX,
                b: u32::MAX,
                sum: u32::MAX - 1,
                diff: 0,
                prod: 1,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: u32::MAX - 1,
                b: 1,
                sum: u32::MAX,
                diff: u32::MAX - 2,
                prod: u32::MAX - 1,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: (-2i32) as u32,
                b: 1,
                sum: u32::MAX,
                diff: (-3i32) as u32,
                prod: (-2i32) as u32,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: (-4i32) as u32,
                b: 5,
                sum: 1,
                diff: (-9i32) as u32,
                prod: (-20i32) as u32,
                s_of: true,
                d_of: false,
                p_of: true,
            },
        ]);

        check_arith(&[
            Arith {
                a: 0u64,
                b: 0,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: u64::MAX,
                b: u64::MAX,
                sum: u64::MAX - 1,
                diff: 0,
                prod: 1,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: 1_000_000_000u64,
                b: 10_000_000_000,
                sum: 11_000_000_000,
                diff: 18_446_744_064_709_551_616,
                prod: 10_000_000_000_000_000_000,
                s_of: false,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: (-15i64) as u64,
                b: 10,
                sum: (-5i64) as u64,
                diff: (-25i64) as u64,
                prod: (-150i64) as u64,
                s_of: false,
                d_of: false,
                p_of: true,
            },
        ]);

        check_arith(&[
            Arith {
                a: 0i32,
                b: 0,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: i32::MIN,
                b: i32::MIN,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: i32::MAX,
                b: i32::MAX,
                sum: -2,
                diff: 0,
                prod: 1,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: -1i32,
                b: i32::MIN,
                sum: i32::MAX,
                diff: i32::MAX,
                prod: i32::MIN,
                s_of: true,
                d_of: false,
                p_of: true,
            },
        ]);

        check_arith(&[
            Arith {
                a: 0i64,
                b: 0,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: i64::MIN,
                b: i64::MIN,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: -1i64,
                b: -1,
                sum: -2,
                diff: 0,
                prod: 1,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: -1i64,
                b: -128,
                sum: -129,
                diff: 127,
                prod: 128,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 0i64,
                b: -i64::MAX,
                sum: -i64::MAX,
                diff: i64::MAX,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
        ]);

        check_arith(&[
            Arith {
                a: 0u32,
                b: 0,
                sum: 0u8,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: u32::from(u8::MAX),
                b: 2,
                sum: 1,
                diff: u8::MAX - 2,
                prod: u8::MAX - 1,
                s_of: true,
                d_of: false,
                p_of: true,
            },
            Arith {
                a: u32::from(u8::MAX) + 1,
                b: 0,
                sum: 0,
                diff: 0,
                prod: 0,
                s_of: true,
                d_of: true,
                p_of: false,
            },
        ]);

        check_arith(&[
            Arith {
                a: 0u32,
                b: 0,
                sum: 0i32,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: u32::MAX,
                b: 0,
                sum: -1,
                diff: -1,
                prod: 0,
                s_of: true,
                d_of: true,
                p_of: false,
            },
        ]);

        check_arith(&[
            Arith {
                a: 0u8,
                b: 0,
                sum: 0i32,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: u8::MAX,
                b: u8::MAX,
                sum: 2 * i32::from(u8::MAX),
                diff: 0,
                prod: i32::from(u8::MAX) * i32::from(u8::MAX),
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 1u8,
                b: 2,
                sum: 3,
                diff: -1,
                prod: 2,
                s_of: false,
                d_of: false,
                p_of: false,
            },
        ]);

        check_arith(&[
            Arith {
                a: 0i32,
                b: 0,
                sum: 0u8,
                diff: 0,
                prod: 0,
                s_of: false,
                d_of: false,
                p_of: false,
            },
            Arith {
                a: 1i32,
                b: 2,
                sum: 3,
                diff: u8::MAX,
                prod: 2,
                s_of: false,
                d_of: true,
                p_of: false,
            },
            Arith {
                a: -1i32,
                b: 0,
                sum: u8::MAX,
                diff: u8::MAX,
                prod: 0,
                s_of: true,
                d_of: true,
                p_of: false,
            },
        ]);
    }

    fn check_shift<A, D>(a: A, s: i64, expect: D, overflow: bool)
    where
        A: OverflowInt,
        D: OverflowInt + core::fmt::Debug,
    {
        let (got, of) = check_shl_overflow::<A, D>(a, s);
        assert_eq!(of, overflow);
        if !overflow {
            assert_eq!(got, expect);
        }
    }

    #[test]
    fn shifts_match_linux_kunit() {
        check_shift(1u8, 0, 1u8, false);
        check_shift(1u8, 4, 1u8 << 4, false);
        check_shift(1u8, 7, 1u8 << 7, false);
        check_shift(0x0fu8, 4, 0x0fu8 << 4, false);
        check_shift(1u16, 15, 1u16 << 15, false);
        check_shift(0xffu16, 8, 0xffu16 << 8, false);
        check_shift(1i32, 30, 1i32 << 30, false);
        check_shift(1u32, 31, 1u32 << 31, false);
        check_shift(0xffffu32, 16, 0xffffu32 << 16, false);
        check_shift(1u64, 63, 1u64 << 63, false);
        check_shift(0xffff_ffffu64, 32, 0xffff_ffffu64 << 32, false);
        check_shift(0u8, 7, 0u8, false);
        check_shift(0u64, 63, 0u64, false);
        check_shift(0i8, 6, 0i8, false);
        check_shift(0i32, 30, 0i32, false);
        check_shift(0i64, 62, 0i64, false);

        check_shift(1u8, 8, 0u8, true);
        check_shift(1u16, 16, 0u16, true);
        check_shift(1u32, 32, 0u32, true);
        check_shift(1u64, 64, 0u64, true);
        check_shift(1i8, 7, 0i8, true);
        check_shift(1i32, 31, 0i32, true);
        check_shift(1i64, 63, 0i64, true);
        check_shift(150u8, 1, 0u8, true);
        check_shift(34966u16, 1, 0u16, true);
        check_shift(2_215_151_766u32, 1, 0u32, true);
        check_shift(9_372_061_470_395_238_550u64, 1, 0u64, true);
        check_shift(75i8, 1, 0i8, true);
        check_shift(17483i16, 1, 0i16, true);
        check_shift(1_107_575_883i32, 1, 0i32, true);
        check_shift(4_686_030_735_197_619_275i64, 1, 0i64, true);
        check_shift(75i8, 2, 0i8, true);

        check_shift(0x100i32, 0, 0u8, true);
        check_shift(0xffi32, 0, 0i8, true);
        check_shift(0x1_0000u32, 0, 0u16, true);
        check_shift(0xffffu32, 0, 0i16, true);
        check_shift(0x1_0000_0000u64, 0, 0u32, true);
        check_shift(0xffff_ffffu64, 0, 0i32, true);
        check_shift(u64::MAX, 0, 0i64, true);
        check_shift(0u8, 8, 0u8, true);
        check_shift(0i8, 8, 0i8, true);
        check_shift(0u64, 65, 0u64, true);
        check_shift(0i64, 65, 0i64, true);

        check_shift(-1i8, 0, 0i8, true);
        check_shift(-1i8, 0, 0u8, true);
        check_shift(-100i32, 0, 0u32, true);
        check_shift(0i8, -5, 0i8, true);
        check_shift(0u8, -5, 0u8, true);
        check_shift(0i64, -30, 0i64, true);
        check_shift(0i8, 7, 0i8, false);
        check_shift(0i32, 31, 0i32, false);
        check_shift(0i64, 63, 0i64, false);
    }

    #[test]
    fn size_helpers_match_linux_kunit() {
        assert_eq!(size_mul(4, 5), 20);
        assert_eq!(size_mul(0, 3), 0);
        assert_eq!(size_mul(3, 0), 0);
        assert_eq!(size_mul(2, 3), 6);
        assert_eq!(size_mul(usize::MAX, 1), usize::MAX);
        assert_eq!(size_mul(usize::MAX, 3), usize::MAX);
        assert_eq!(size_mul(usize::MAX, (-3i32) as usize), usize::MAX);

        assert_eq!(size_add(4, 5), 9);
        assert_eq!(size_add(9, 0), 9);
        assert_eq!(size_add(0, 9), 9);
        assert_eq!(size_add(2, 3), 5);
        assert_eq!(size_add(usize::MAX, 1), usize::MAX);
        assert_eq!(size_add(usize::MAX, 3), usize::MAX);
        assert_eq!(size_add(usize::MAX, (-3i32) as usize), usize::MAX);

        assert_eq!(size_sub(4, 3), 1);
        assert_eq!(size_sub(3, 2), 1);
        assert_eq!(size_sub(9, 0), 9);
        assert_eq!(size_sub(9, (-3i32) as usize), usize::MAX);
        assert_eq!(size_sub(0, 9), usize::MAX);
        assert_eq!(size_sub(2, 3), usize::MAX);
        assert_eq!(size_sub(usize::MAX, 0), usize::MAX);
        assert_eq!(size_sub(usize::MAX, 10), usize::MAX);
        assert_eq!(size_sub(0, usize::MAX), usize::MAX);
        assert_eq!(size_sub(14, usize::MAX), usize::MAX);
        assert_eq!(size_sub(usize::MAX - 1, 1), usize::MAX - 2);
        assert_eq!(size_sub(usize::MAX - 1, 3), usize::MAX - 4);
        assert_eq!(size_sub(usize::MAX - 1, (-3i32) as usize), 1);

        let elem = core::mem::size_of::<usize>();
        let base = core::mem::size_of::<usize>() * 2;
        assert_eq!(flex_array_size(4, elem), 4 * elem);
        assert_eq!(flex_array_size(0, elem), 0);
        assert_eq!(flex_array_size((-1i32) as usize, elem), usize::MAX);
        assert_eq!(struct_size(base, 4, elem), base + 4 * elem);
        assert_eq!(struct_size(base, 0, elem), base);
        assert_eq!(struct_size(base, (-3i32) as usize, elem), usize::MAX);
        assert_eq!(array_size(4, 5), 20);
        assert_eq!(array3_size(2, 3, 4), 24);
    }

    #[test]
    fn overflows_type_matches_linux_kunit() {
        assert!(!overflows_type::<u8, u8>(u8::MAX));
        assert!(!overflows_type::<u8, u16>(u8::MAX));
        assert!(overflows_type::<u8, i8>(u8::MAX));
        assert!(!overflows_type::<u8, i8>(i8::MAX as u8));
        assert!(overflows_type::<u8, i8>(i8::MAX as u8 + 1));
        assert!(!overflows_type::<i8, u8>(i8::MAX));
        assert!(overflows_type::<i8, u8>(-1));
        assert!(overflows_type::<i8, u8>(i8::MIN));
        assert!(!overflows_type::<i8, u64>(i8::MAX));
        assert!(overflows_type::<i8, u64>(-1));
        assert!(!overflows_type::<u16, u8>(u8::MAX as u16));
        assert!(overflows_type::<u16, u8>(u8::MAX as u16 + 1));
        assert!(overflows_type::<u16, i16>(u16::MAX));
        assert!(!overflows_type::<u32, i32>(i32::MAX as u32));
        assert!(overflows_type::<u32, i32>(u32::MAX));
        assert!(!overflows_type::<u32, u64>(u32::MAX));
        assert!(overflows_type::<i32, u16>(i32::MAX));
        assert!(overflows_type::<u64, i64>(u64::MAX));
        assert!(!overflows_type::<i64, u64>(i64::MAX));
        assert!(overflows_type::<i64, u64>(-1));
        assert!(!overflows_type::<i64, i64>(i64::MIN));
    }

    #[test]
    fn range_and_assign_helpers() {
        assert!(!range_overflows(0u32, 4, 8));
        assert!(range_overflows(8u32, 0, 8));
        assert!(range_overflows(4u32, 5, 8));
        assert!(!range_end_overflows(8u32, 0, 8));
        assert!(range_end_overflows(8u32, 1, 8));

        let mut v = 250u8;
        assert_eq!(wrapping_assign_add(&mut v, 10), 4);
        assert_eq!(wrapping_assign_sub(&mut v, 5), u8::MAX);
        assert_eq!(u8::type_min(), 0);
        assert_eq!(i8::type_max(), i8::MAX);
    }
}
