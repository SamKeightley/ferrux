// SPDX-License-Identifier: GPL-2.0-only
//! Linear range helpers matching Linux `lib/linear_ranges.c`.

use crate::errno::Errno;

/// One selector-to-value range, matching Linux `struct linear_range`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinearRange {
    /// Lowest value in the range.
    pub min: u32,
    /// Lowest selector for the range.
    pub min_sel: u32,
    /// Highest selector for the range.
    pub max_sel: u32,
    /// Value step size.
    pub step: u32,
}

impl LinearRange {
    /// Linux `LINEAR_RANGE`.
    #[must_use]
    pub const fn new(min: u32, min_sel: u32, max_sel: u32, step: u32) -> Self {
        Self {
            min,
            min_sel,
            max_sel,
            step,
        }
    }
}

fn div_round_up(n: u32, d: u32) -> u32 {
    n.div_ceil(d)
}

/// Number of selectors in `r`. A null range is not representable here.
#[must_use]
pub fn linear_range_values_in_range(r: &LinearRange) -> u32 {
    r.max_sel.wrapping_sub(r.min_sel).wrapping_add(1)
}

/// Number of selectors in the first `ranges` entries of `r`.
#[must_use]
pub fn linear_range_values_in_range_array(r: &[LinearRange], ranges: usize) -> u32 {
    let mut values_in_range = 0u32;
    for range in r.iter().take(ranges) {
        let values = linear_range_values_in_range(range);
        if values == 0 {
            return 0;
        }
        values_in_range = values_in_range.wrapping_add(values);
    }
    values_in_range
}

/// Largest value in `r`.
#[must_use]
pub fn linear_range_get_max_value(r: &LinearRange) -> u32 {
    r.min
        .wrapping_add(r.max_sel.wrapping_sub(r.min_sel).wrapping_mul(r.step))
}

/// Fetch the value for `selector` from `r`.
pub fn linear_range_get_value(r: &LinearRange, selector: u32) -> Result<u32, Errno> {
    if r.min_sel > selector || r.max_sel < selector {
        return Err(Errno::Inval);
    }
    Ok(r.min
        .wrapping_add(selector.wrapping_sub(r.min_sel).wrapping_mul(r.step)))
}

/// Fetch the value for `selector` from the first matching range.
pub fn linear_range_get_value_array(
    r: &[LinearRange],
    ranges: usize,
    selector: u32,
) -> Result<u32, Errno> {
    for range in r.iter().take(ranges) {
        if range.min_sel <= selector && range.max_sel >= selector {
            return linear_range_get_value(range, selector);
        }
    }
    Err(Errno::Inval)
}

/// Selector whose value is the closest match equal to or below `val`.
pub fn linear_range_get_selector_low(r: &LinearRange, val: u32) -> Result<(u32, bool), Errno> {
    if r.min > val {
        return Err(Errno::Inval);
    }
    if linear_range_get_max_value(r) < val {
        return Ok((r.max_sel, false));
    }
    let selector = (val - r.min)
        .checked_div(r.step)
        .map(|q| q.wrapping_add(r.min_sel))
        .unwrap_or(r.min_sel);
    Ok((selector, true))
}

/// Scan ranges for a selector whose value is equal to or below `val`.
pub fn linear_range_get_selector_low_array(
    r: &[LinearRange],
    ranges: usize,
    val: u32,
) -> Result<(u32, bool), Errno> {
    let mut ret = Err(Errno::Inval);
    for range in r.iter().take(ranges) {
        if let Ok(result) = linear_range_get_selector_low(range, val) {
            let found = result.1;
            ret = Ok(result);
            if found {
                break;
            }
        }
    }
    ret
}

/// Selector whose value is the closest match equal to or above `val`.
pub fn linear_range_get_selector_high(r: &LinearRange, val: u32) -> Result<(u32, bool), Errno> {
    if linear_range_get_max_value(r) < val {
        return Err(Errno::Inval);
    }
    if r.min > val {
        return Ok((r.min_sel, false));
    }
    let selector = if r.step == 0 {
        r.max_sel
    } else {
        div_round_up(val - r.min, r.step).wrapping_add(r.min_sel)
    };
    Ok((selector, true))
}

/// Scan ranges for a selector whose value is equal to or above `val`.
pub fn linear_range_get_selector_high_array(
    r: &[LinearRange],
    ranges: usize,
    val: u32,
) -> Result<(u32, bool), Errno> {
    for range in r.iter().take(ranges) {
        if let Ok(result) = linear_range_get_selector_high(range, val) {
            return Ok(result);
        }
    }
    Err(Errno::Inval)
}

/// Selector whose value is the closest match equal to or below `val`,
/// clamped to the range.
#[must_use]
pub fn linear_range_get_selector_within(r: &LinearRange, val: u32) -> u32 {
    if r.min > val {
        return r.min_sel;
    }
    if linear_range_get_max_value(r) < val {
        return r.max_sel;
    }
    (val - r.min)
        .checked_div(r.step)
        .map(|q| q.wrapping_add(r.min_sel))
        .unwrap_or(r.min_sel)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RANGE1: LinearRange = LinearRange::new(10, 2, 6, 10);
    const RANGE2: LinearRange = LinearRange::new(100, 7, 10, 50);
    const RANGES: [LinearRange; 2] = [RANGE1, RANGE2];

    #[test]
    fn values_in_range_match_linux_kunit() {
        assert_eq!(linear_range_values_in_range(&RANGE1), 5);
        assert_eq!(linear_range_values_in_range(&RANGE2), 4);
        assert_eq!(linear_range_values_in_range_array(&RANGES, 2), 9);
        assert_eq!(linear_range_get_max_value(&RANGE1), 50);
        assert_eq!(linear_range_get_max_value(&RANGE2), 250);
    }

    #[test]
    fn get_value_matches_linux_kunit() {
        let range1_sels = [2, 3, 4, 5, 6];
        let range1_vals = [10, 20, 30, 40, 50];
        let range2_sels = [7, 8, 9, 10];
        let range2_vals = [100, 150, 200, 250];
        for (sel, val) in range1_sels.into_iter().zip(range1_vals) {
            assert_eq!(linear_range_get_value_array(&RANGES, 2, sel), Ok(val));
        }
        for (sel, val) in range2_sels.into_iter().zip(range2_vals) {
            assert_eq!(linear_range_get_value_array(&RANGES, 2, sel), Ok(val));
        }
        assert_eq!(
            linear_range_get_value_array(&RANGES, 2, 11),
            Err(Errno::Inval)
        );
    }

    #[test]
    fn get_selector_high_matches_linux_kunit() {
        let range1_sels = [2, 3, 4, 5, 6];
        let range1_vals = [10, 20, 30, 40, 50];
        for (sel, val) in range1_sels.into_iter().zip(range1_vals) {
            assert_eq!(
                linear_range_get_selector_high(&RANGE1, val),
                Ok((sel, true))
            );
        }
        assert_eq!(
            linear_range_get_selector_high(&RANGE1, 51),
            Err(Errno::Inval)
        );
        assert_eq!(linear_range_get_selector_high(&RANGE1, 9), Ok((2, false)));
    }

    #[test]
    fn get_selector_low_matches_linux_kunit() {
        let range1_sels = [2, 3, 4, 5, 6];
        let range1_vals = [10, 20, 30, 40, 50];
        let range2_sels = [7, 8, 9, 10];
        let range2_vals = [100, 150, 200, 250];
        for (sel, val) in range1_sels.into_iter().zip(range1_vals) {
            assert_eq!(
                linear_range_get_selector_low_array(&RANGES, 2, val),
                Ok((sel, true))
            );
        }
        for (sel, val) in range2_sels.into_iter().zip(range2_vals) {
            assert_eq!(
                linear_range_get_selector_low_array(&RANGES, 2, val),
                Ok((sel, true))
            );
        }
        assert_eq!(
            linear_range_get_selector_low_array(&RANGES, 2, 251),
            Ok((10, false))
        );
    }

    #[test]
    fn get_selector_within_clamps() {
        assert_eq!(linear_range_get_selector_within(&RANGE1, 9), 2);
        assert_eq!(linear_range_get_selector_within(&RANGE1, 25), 3);
        assert_eq!(linear_range_get_selector_within(&RANGE1, 51), 6);
        assert_eq!(
            linear_range_get_selector_high_array(&RANGES, 2, 9),
            Ok((2, false))
        );
        assert_eq!(
            linear_range_get_selector_high_array(&RANGES, 2, 60),
            Ok((7, false))
        );
    }

    #[test]
    fn selectors_do_not_panic_on_wrapping_ranges() {
        let wrapped = LinearRange::new(0, 10, 5, 1);
        let _ = linear_range_get_selector_low(&wrapped, u32::MAX - 5);
        let _ = linear_range_get_selector_high(&wrapped, u32::MAX - 5);
        let _ = linear_range_get_selector_within(&wrapped, u32::MAX - 5);
    }
}
