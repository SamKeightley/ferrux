// SPDX-License-Identifier: GPL-2.0
//! Utility helpers matching Linux `include/linux/util_macros.h`.
//!
//! `find_closest` and `find_closest_descending` promote values to 64-bit
//! `long`, matching this port's 64-bit Linux target. Pointer macros from the
//! same header stay out because this crate forbids `unsafe`.

/// Integer values that Linux `find_closest` promotes to `long`.
pub trait ClosestInt: Copy {
    /// Convert to the 64-bit `long` used by the Linux macros.
    fn as_long(self) -> i64;
}

macro_rules! closest_int {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl ClosestInt for $ty {
                fn as_long(self) -> i64 {
                    i64::from(self)
                }
            }
        )+
    };
}

closest_int!(i8, i16, i32, u8, u16, u32);

impl ClosestInt for i64 {
    fn as_long(self) -> i64 {
        self
    }
}

impl ClosestInt for u64 {
    fn as_long(self) -> i64 {
        self as i64
    }
}

/// Linux `find_closest`. `array` must be sorted ascending.
///
/// Returns `None` when `array` is empty. Ties keep the lower index.
#[must_use]
pub fn find_closest<T: ClosestInt>(x: i64, array: &[T]) -> Option<usize> {
    if array.is_empty() {
        return None;
    }
    let last = array.len() - 1;
    let x128 = i128::from(x);
    let mut i = 0usize;
    while i < last {
        let left_val = i128::from(array[i].as_long());
        let right_val = i128::from(array[i + 1].as_long());
        let mid = (left_val + right_val) / 2;
        if x128 <= mid {
            let left = x128 - left_val;
            let right = right_val - x128;
            if right < left {
                i += 1;
            }
            break;
        }
        i += 1;
    }
    Some(i)
}

/// Linux `find_closest_descending`. `array` must be sorted descending.
///
/// Returns `None` when `array` is empty. Ties keep the higher value's index
/// after the reverse walk, matching the C macro.
#[must_use]
pub fn find_closest_descending<T: ClosestInt>(x: i64, array: &[T]) -> Option<usize> {
    if array.is_empty() {
        return None;
    }
    let x128 = i128::from(x);
    let mut i = array.len() - 1;
    while i >= 1 {
        let cur = i128::from(array[i].as_long());
        let prev = i128::from(array[i - 1].as_long());
        let mid = (cur + prev) / 2;
        if x128 <= mid {
            let left = x128 - cur;
            let right = prev - x128;
            if right < left {
                i -= 1;
            }
            break;
        }
        i -= 1;
    }
    Some(i)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_closest<T: ClosestInt>(from: i32, to: i32, array: &[T], exp: usize) {
        for i in from..=to {
            assert_eq!(find_closest(i64::from(i), array), Some(exp));
        }
    }

    fn check_closest_desc<T: ClosestInt>(from: i32, to: i32, array: &[T], exp: usize) {
        for i in from..=to {
            assert_eq!(find_closest_descending(i64::from(i), array), Some(exp));
        }
    }

    #[test]
    fn find_closest_matches_linux_kunit() {
        let ina226_avg_tab = [1, 4, 16, 64, 128, 256, 512, 1024];
        let ad7616_oversampling_avail = [1u32, 2, 4, 8, 16, 32, 64, 128];
        let wd_timeout_table = [2u32, 4, 6, 8, 16, 32, 48, 64];
        let array_prog1a = [1, 2, 3, 4, 5];
        let array_prog1b = [2u32, 3, 4, 5, 6];
        let array_prog1mix = [-2, -1, 0, 1, 2];
        let array_prog2a = [1, 3, 5, 7];
        let array_prog2b = [2u32, 4, 6, 8];
        let array_prog3a = [1, 4, 7, 10];
        let array_prog3b = [2u32, 5, 8, 11];
        let array_prog4a = [1, 5, 9, 13];
        let array_prog4b = [2u32, 6, 10, 14];

        check_closest(-3, 2, &ina226_avg_tab, 0);
        check_closest(3, 10, &ina226_avg_tab, 1);
        check_closest(11, 40, &ina226_avg_tab, 2);
        check_closest(41, 96, &ina226_avg_tab, 3);
        check_closest(97, 192, &ina226_avg_tab, 4);
        check_closest(193, 384, &ina226_avg_tab, 5);
        check_closest(385, 768, &ina226_avg_tab, 6);
        check_closest(769, 2048, &ina226_avg_tab, 7);

        check_closest(-3, 1, &ad7616_oversampling_avail, 0);
        check_closest(2, 3, &ad7616_oversampling_avail, 1);
        check_closest(4, 6, &ad7616_oversampling_avail, 2);
        check_closest(7, 12, &ad7616_oversampling_avail, 3);
        check_closest(13, 24, &ad7616_oversampling_avail, 4);
        check_closest(25, 48, &ad7616_oversampling_avail, 5);
        check_closest(49, 96, &ad7616_oversampling_avail, 6);
        check_closest(97, 256, &ad7616_oversampling_avail, 7);

        check_closest(-3, 3, &wd_timeout_table, 0);
        check_closest(4, 5, &wd_timeout_table, 1);
        check_closest(6, 7, &wd_timeout_table, 2);
        check_closest(8, 12, &wd_timeout_table, 3);
        check_closest(13, 24, &wd_timeout_table, 4);
        check_closest(25, 40, &wd_timeout_table, 5);
        check_closest(41, 56, &wd_timeout_table, 6);
        check_closest(57, 128, &wd_timeout_table, 7);

        check_closest(-3, 1, &array_prog1a, 0);
        check_closest(2, 2, &array_prog1a, 1);
        check_closest(3, 3, &array_prog1a, 2);
        check_closest(4, 4, &array_prog1a, 3);
        check_closest(5, 8, &array_prog1a, 4);

        check_closest(-3, 2, &array_prog1b, 0);
        check_closest(3, 3, &array_prog1b, 1);
        check_closest(4, 4, &array_prog1b, 2);
        check_closest(5, 5, &array_prog1b, 3);
        check_closest(6, 8, &array_prog1b, 4);

        check_closest(-4, -2, &array_prog1mix, 0);
        check_closest(-1, -1, &array_prog1mix, 1);
        check_closest(0, 0, &array_prog1mix, 2);
        check_closest(1, 1, &array_prog1mix, 3);
        check_closest(2, 5, &array_prog1mix, 4);

        check_closest(-3, 2, &array_prog2a, 0);
        check_closest(3, 4, &array_prog2a, 1);
        check_closest(5, 6, &array_prog2a, 2);
        check_closest(7, 10, &array_prog2a, 3);

        check_closest(-3, 3, &array_prog2b, 0);
        check_closest(4, 5, &array_prog2b, 1);
        check_closest(6, 7, &array_prog2b, 2);
        check_closest(8, 10, &array_prog2b, 3);

        check_closest(-3, 2, &array_prog3a, 0);
        check_closest(3, 5, &array_prog3a, 1);
        check_closest(6, 8, &array_prog3a, 2);
        check_closest(9, 20, &array_prog3a, 3);

        check_closest(-3, 3, &array_prog3b, 0);
        check_closest(4, 6, &array_prog3b, 1);
        check_closest(7, 9, &array_prog3b, 2);
        check_closest(10, 20, &array_prog3b, 3);

        check_closest(-3, 3, &array_prog4a, 0);
        check_closest(4, 7, &array_prog4a, 1);
        check_closest(8, 11, &array_prog4a, 2);
        check_closest(12, 20, &array_prog4a, 3);

        check_closest(-3, 4, &array_prog4b, 0);
        check_closest(5, 8, &array_prog4b, 1);
        check_closest(9, 12, &array_prog4b, 2);
        check_closest(13, 20, &array_prog4b, 3);
    }

    #[test]
    fn find_closest_descending_matches_linux_kunit() {
        let ina226_avg_tab = [1024, 512, 256, 128, 64, 16, 4, 1];
        let ad7616_oversampling_avail = [128u32, 64, 32, 16, 8, 4, 2, 1];
        let wd_timeout_table = [64u32, 48, 32, 16, 8, 6, 4, 2];
        let array_prog1a = [5, 4, 3, 2, 1];
        let array_prog1b = [6u32, 5, 4, 3, 2];
        let array_prog1mix = [2, 1, 0, -1, -2];
        let array_prog2a = [7, 5, 3, 1];
        let array_prog2b = [8u32, 6, 4, 2];
        let array_prog3a = [10, 7, 4, 1];
        let array_prog3b = [11u32, 8, 5, 2];
        let array_prog4a = [13, 9, 5, 1];
        let array_prog4b = [14u32, 10, 6, 2];

        check_closest_desc(-3, 2, &ina226_avg_tab, 7);
        check_closest_desc(3, 10, &ina226_avg_tab, 6);
        check_closest_desc(11, 40, &ina226_avg_tab, 5);
        check_closest_desc(41, 96, &ina226_avg_tab, 4);
        check_closest_desc(97, 192, &ina226_avg_tab, 3);
        check_closest_desc(193, 384, &ina226_avg_tab, 2);
        check_closest_desc(385, 768, &ina226_avg_tab, 1);
        check_closest_desc(769, 2048, &ina226_avg_tab, 0);

        check_closest_desc(-3, 1, &ad7616_oversampling_avail, 7);
        check_closest_desc(2, 3, &ad7616_oversampling_avail, 6);
        check_closest_desc(4, 6, &ad7616_oversampling_avail, 5);
        check_closest_desc(7, 12, &ad7616_oversampling_avail, 4);
        check_closest_desc(13, 24, &ad7616_oversampling_avail, 3);
        check_closest_desc(25, 48, &ad7616_oversampling_avail, 2);
        check_closest_desc(49, 96, &ad7616_oversampling_avail, 1);
        check_closest_desc(97, 256, &ad7616_oversampling_avail, 0);

        check_closest_desc(-3, 3, &wd_timeout_table, 7);
        check_closest_desc(4, 5, &wd_timeout_table, 6);
        check_closest_desc(6, 7, &wd_timeout_table, 5);
        check_closest_desc(8, 12, &wd_timeout_table, 4);
        check_closest_desc(13, 24, &wd_timeout_table, 3);
        check_closest_desc(25, 40, &wd_timeout_table, 2);
        check_closest_desc(41, 56, &wd_timeout_table, 1);
        check_closest_desc(57, 128, &wd_timeout_table, 0);

        check_closest_desc(-3, 1, &array_prog1a, 4);
        check_closest_desc(2, 2, &array_prog1a, 3);
        check_closest_desc(3, 3, &array_prog1a, 2);
        check_closest_desc(4, 4, &array_prog1a, 1);
        check_closest_desc(5, 8, &array_prog1a, 0);

        check_closest_desc(-3, 2, &array_prog1b, 4);
        check_closest_desc(3, 3, &array_prog1b, 3);
        check_closest_desc(4, 4, &array_prog1b, 2);
        check_closest_desc(5, 5, &array_prog1b, 1);
        check_closest_desc(6, 8, &array_prog1b, 0);

        check_closest_desc(-4, -2, &array_prog1mix, 4);
        check_closest_desc(-1, -1, &array_prog1mix, 3);
        check_closest_desc(0, 0, &array_prog1mix, 2);
        check_closest_desc(1, 1, &array_prog1mix, 1);
        check_closest_desc(2, 5, &array_prog1mix, 0);

        check_closest_desc(-3, 2, &array_prog2a, 3);
        check_closest_desc(3, 4, &array_prog2a, 2);
        check_closest_desc(5, 6, &array_prog2a, 1);
        check_closest_desc(7, 10, &array_prog2a, 0);

        check_closest_desc(-3, 3, &array_prog2b, 3);
        check_closest_desc(4, 5, &array_prog2b, 2);
        check_closest_desc(6, 7, &array_prog2b, 1);
        check_closest_desc(8, 10, &array_prog2b, 0);

        check_closest_desc(-3, 2, &array_prog3a, 3);
        check_closest_desc(3, 5, &array_prog3a, 2);
        check_closest_desc(6, 8, &array_prog3a, 1);
        check_closest_desc(9, 20, &array_prog3a, 0);

        check_closest_desc(-3, 3, &array_prog3b, 3);
        check_closest_desc(4, 6, &array_prog3b, 2);
        check_closest_desc(7, 9, &array_prog3b, 1);
        check_closest_desc(10, 20, &array_prog3b, 0);

        check_closest_desc(-3, 3, &array_prog4a, 3);
        check_closest_desc(4, 7, &array_prog4a, 2);
        check_closest_desc(8, 11, &array_prog4a, 1);
        check_closest_desc(12, 20, &array_prog4a, 0);

        check_closest_desc(-3, 4, &array_prog4b, 3);
        check_closest_desc(5, 8, &array_prog4b, 2);
        check_closest_desc(9, 12, &array_prog4b, 1);
        check_closest_desc(13, 20, &array_prog4b, 0);
    }

    #[test]
    fn empty_and_single_element() {
        let empty: [i32; 0] = [];
        assert_eq!(find_closest(1, &empty), None);
        assert_eq!(find_closest_descending(1, &empty), None);
        assert_eq!(find_closest(9, &[4]), Some(0));
        assert_eq!(find_closest_descending(9, &[4]), Some(0));

        // Extreme i64 values must not overflow mid or distance calculations.
        let asc = [i64::MIN, i64::MAX - 10, i64::MAX];
        assert_eq!(find_closest(i64::MIN, &asc), Some(0));
        assert_eq!(find_closest(i64::MAX, &asc), Some(2));
        let desc = [i64::MAX, i64::MAX - 10, i64::MIN];
        assert_eq!(find_closest_descending(i64::MIN, &desc), Some(2));
        assert_eq!(find_closest_descending(i64::MAX, &desc), Some(0));
    }
}
