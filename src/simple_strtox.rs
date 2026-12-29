// SPDX-License-Identifier: GPL-2.0-only
//! Linux `simple_strtoull`, `simple_strtoll`, `simple_strtoul`, and `simple_strtol`.

use crate::vsscanf::{simple_strntoll, simple_strntoull};

const INT_MAX: usize = i32::MAX as usize;

/// Linux `simple_strtoull`. Returns the value and the end index.
#[must_use]
pub fn simple_strtoull(s: &[u8], base: u32) -> (u64, usize) {
    simple_strntoull(s, 0, base, INT_MAX)
}

/// Linux `simple_strtoll`. Returns the value and the end index.
#[must_use]
pub fn simple_strtoll(s: &[u8], base: u32) -> (i64, usize) {
    simple_strntoll(s, 0, base, INT_MAX)
}

/// Linux `simple_strtoul`. Returns the value and the end index.
#[must_use]
pub fn simple_strtoul(s: &[u8], base: u32) -> (u64, usize) {
    simple_strtoull(s, base)
}

/// Linux `simple_strtol`. Returns the value and the end index.
#[must_use]
pub fn simple_strtol(s: &[u8], base: u32) -> (i64, usize) {
    if s.first().copied().unwrap_or(0) == b'-' {
        let (value, end) = simple_strtoul(s.get(1..).unwrap_or(&[]), base);
        ((value as i64).wrapping_neg(), end + 1)
    } else {
        let (value, end) = simple_strtoul(s, base);
        (value as i64, end)
    }
}

#[cfg(test)]
#[path = "simple_strtox_tests.rs"]
mod tests;
