// SPDX-License-Identifier: GPL-2.0
//! Linux BCD conversion from `include/linux/bcd.h` and `lib/bcd.c`.
//!
//! `bcd2bin` unpacks two decimal digits from one byte. `bin2bcd` packs a
//! binary value with the Linux `(val * 103) >> 10` divide-by-ten. Neither
//! helper rejects an invalid nibble; `bcd_is_valid` reports that separately.

/// Linux `bcd2bin`.
#[must_use]
pub fn bcd2bin(val: u8) -> u32 {
    u32::from(val & 0x0f) + u32::from(val >> 4) * 10
}

/// Linux `bin2bcd`.
#[must_use]
pub fn bin2bcd(val: u32) -> u8 {
    let t = val.wrapping_mul(103) >> 10;
    ((t << 4) | val.wrapping_sub(t.wrapping_mul(10))) as u8
}

/// Linux `bcd_is_valid`.
#[must_use]
pub fn bcd_is_valid(val: u8) -> bool {
    (val & 0x0f) < 10 && (val >> 4) < 10
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcd_round_trips_two_digit_values() {
        assert_eq!(bcd2bin(0x00), 0);
        assert_eq!(bcd2bin(0x59), 59);
        assert_eq!(bcd2bin(0x99), 99);
        assert_eq!(bcd2bin(0x1a), 20);

        assert_eq!(bin2bcd(0), 0x00);
        assert_eq!(bin2bcd(59), 0x59);
        assert_eq!(bin2bcd(99), 0x99);
        assert_eq!(bin2bcd(100), 0xa0);

        let mut n = 0u32;
        while n <= 99 {
            assert_eq!(u32::from(bin2bcd(n)), ((n / 10) << 4) + (n % 10));
            assert_eq!(bcd2bin(bin2bcd(n)), n);
            n += 1;
        }

        assert!(bcd_is_valid(0x00));
        assert!(bcd_is_valid(0x99));
        assert!(!bcd_is_valid(0x0a));
        assert!(!bcd_is_valid(0xa0));
    }
}
