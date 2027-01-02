// SPDX-License-Identifier: GPL-2.0
//! Bit operations matching Linux `include/linux/bitops.h`.
//!
//! `ffs` and `fls` are 1-based and return 0 for a zero input. `__ffs` and
//! `ffz` are 0-based. Bitmap helpers operate on 64-bit words and return
//! `None` when the bit index is past the slice.

use crate::bits::{BITS_PER_LONG, Word, bit_mask, bit_word};

/// Linux `ffs`. 1-based index of the least significant set bit, or 0.
#[must_use]
pub fn ffs(x: i32) -> i32 {
    if x == 0 {
        0
    } else {
        (x as u32).trailing_zeros() as i32 + 1
    }
}

/// Linux `fls`. 1-based index of the most significant set bit, or 0.
#[must_use]
pub fn fls(x: u32) -> i32 {
    if x == 0 {
        0
    } else {
        32 - x.leading_zeros() as i32
    }
}

/// Linux `fls64`.
#[must_use]
pub fn fls64(x: u64) -> i32 {
    if x == 0 {
        0
    } else {
        64 - x.leading_zeros() as i32
    }
}

/// Linux `fls_long` on this 64-bit port.
#[must_use]
pub fn fls_long(x: u64) -> u32 {
    fls64(x) as u32
}

/// Linux `__ffs`. Undefined for zero; this port returns `None`.
#[must_use]
pub fn __ffs(word: u64) -> Option<u32> {
    if word == 0 {
        None
    } else {
        Some(word.trailing_zeros())
    }
}

/// Linux `__ffs64`.
#[must_use]
pub fn __ffs64(word: u64) -> Option<u32> {
    __ffs(word)
}

/// Linux `ffz`. Undefined when every bit is set; this port returns `None`.
#[must_use]
pub fn ffz(word: u64) -> Option<u32> {
    __ffs(!word)
}

/// Linux `hweight8`.
#[must_use]
pub fn hweight8(w: u8) -> u32 {
    w.count_ones()
}

/// Linux `hweight16`.
#[must_use]
pub fn hweight16(w: u16) -> u32 {
    w.count_ones()
}

/// Linux `hweight32`.
#[must_use]
pub fn hweight32(w: u32) -> u32 {
    w.count_ones()
}

/// Linux `hweight64`.
#[must_use]
pub fn hweight64(w: u64) -> u32 {
    w.count_ones()
}

/// Linux `hweight_long`.
#[must_use]
pub fn hweight_long(w: u64) -> u32 {
    hweight64(w)
}

/// Linux `rol64`.
#[must_use]
pub fn rol64(word: u64, shift: u32) -> u64 {
    word.rotate_left(shift)
}

/// Linux `ror64`.
#[must_use]
pub fn ror64(word: u64, shift: u32) -> u64 {
    word.rotate_right(shift)
}

/// Linux `rol32`.
#[must_use]
pub fn rol32(word: u32, shift: u32) -> u32 {
    word.rotate_left(shift)
}

/// Linux `ror32`.
#[must_use]
pub fn ror32(word: u32, shift: u32) -> u32 {
    word.rotate_right(shift)
}

/// Linux `rol16`.
#[must_use]
pub fn rol16(word: u16, shift: u32) -> u16 {
    word.rotate_left(shift)
}

/// Linux `ror16`.
#[must_use]
pub fn ror16(word: u16, shift: u32) -> u16 {
    word.rotate_right(shift)
}

/// Linux `rol8`.
#[must_use]
pub fn rol8(word: u8, shift: u32) -> u8 {
    word.rotate_left(shift)
}

/// Linux `ror8`.
#[must_use]
pub fn ror8(word: u8, shift: u32) -> u8 {
    word.rotate_right(shift)
}

/// Linux `get_bitmask_order`.
#[must_use]
pub fn get_bitmask_order(count: u32) -> i32 {
    fls(count)
}

/// Linux `get_count_order`. Returns `-1` when `count` is 0.
#[must_use]
pub fn get_count_order(count: u32) -> i32 {
    if count == 0 { -1 } else { fls(count - 1) }
}

/// Linux `get_count_order_long`. Returns `-1` when `count` is 0.
#[must_use]
pub fn get_count_order_long(count: u64) -> i32 {
    if count == 0 {
        -1
    } else {
        fls_long(count - 1) as i32
    }
}

/// Linux `sign_extend32`.
#[must_use]
pub fn sign_extend32(value: u32, index: u32) -> i32 {
    let shift = 31u32.saturating_sub(index);
    ((value << shift) as i32) >> shift
}

/// Linux `sign_extend64`.
#[must_use]
pub fn sign_extend64(value: u64, index: u32) -> i64 {
    let shift = 63u32.saturating_sub(index);
    ((value << shift) as i64) >> shift
}

/// Linux `parity8`. 0 for even parity, 1 for odd parity.
#[must_use]
pub fn parity8(mut val: u8) -> i32 {
    val ^= val >> 4;
    (0x6996 >> (val & 0xf)) & 1
}

/// Linux `fns`. Finds the `n`th set bit, 0-based. Returns `BITS_PER_LONG` on a miss.
#[must_use]
pub fn fns(mut word: u64, mut n: u32) -> u32 {
    while word != 0 && n > 0 {
        n -= 1;
        word &= word - 1;
    }
    if word != 0 {
        word.trailing_zeros()
    } else {
        BITS_PER_LONG as u32
    }
}

fn bit_index(nr: usize, words: usize) -> Option<(usize, Word)> {
    let idx = bit_word(nr);
    if idx >= words {
        None
    } else {
        Some((idx, bit_mask(nr)))
    }
}

/// Linux `test_bit` over a word slice.
#[must_use]
pub fn test_bit(nr: usize, addr: &[Word]) -> Option<bool> {
    let (idx, mask) = bit_index(nr, addr.len())?;
    Some(addr[idx] & mask != 0)
}

/// Linux `__set_bit` over a word slice.
pub fn set_bit(nr: usize, addr: &mut [Word]) -> Option<()> {
    let (idx, mask) = bit_index(nr, addr.len())?;
    addr[idx] |= mask;
    Some(())
}

/// Linux `__clear_bit` over a word slice.
pub fn clear_bit(nr: usize, addr: &mut [Word]) -> Option<()> {
    let (idx, mask) = bit_index(nr, addr.len())?;
    addr[idx] &= !mask;
    Some(())
}

/// Linux `__change_bit` over a word slice.
pub fn change_bit(nr: usize, addr: &mut [Word]) -> Option<()> {
    let (idx, mask) = bit_index(nr, addr.len())?;
    addr[idx] ^= mask;
    Some(())
}

/// Linux `__test_and_set_bit`. Returns the previous bit value.
pub fn test_and_set_bit(nr: usize, addr: &mut [Word]) -> Option<bool> {
    let old = test_bit(nr, addr)?;
    set_bit(nr, addr)?;
    Some(old)
}

/// Linux `__test_and_clear_bit`. Returns the previous bit value.
pub fn test_and_clear_bit(nr: usize, addr: &mut [Word]) -> Option<bool> {
    let old = test_bit(nr, addr)?;
    clear_bit(nr, addr)?;
    Some(old)
}

/// Linux `__test_and_change_bit`. Returns the previous bit value.
pub fn test_and_change_bit(nr: usize, addr: &mut [Word]) -> Option<bool> {
    let old = test_bit(nr, addr)?;
    change_bit(nr, addr)?;
    Some(old)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BITOPS_CASES: [usize; 5] = [4, 7, 11, 31, 88];
    const BITOPS_LENGTH: usize = 256;

    fn empty_map() -> [Word; 4] {
        [0; 4]
    }

    #[test]
    fn set_clear_change_match_linux_kunit() {
        for nr in BITOPS_CASES {
            let mut words = empty_map();
            set_bit(nr, &mut words).unwrap();
            assert_eq!(test_bit(nr, &words), Some(true));
            clear_bit(nr, &mut words).unwrap();
            assert_eq!(test_bit(nr, &words), Some(false));

            change_bit(nr, &mut words).unwrap();
            assert_eq!(test_bit(nr, &words), Some(true));
            change_bit(nr, &mut words).unwrap();
            assert_eq!(test_bit(nr, &words), Some(false));

            assert_eq!(test_and_set_bit(nr, &mut words), Some(false));
            assert_eq!(test_bit(nr, &words), Some(true));
            assert_eq!(test_and_set_bit(nr, &mut words), Some(true));
            assert_eq!(test_and_clear_bit(nr, &mut words), Some(true));
            assert_eq!(test_and_clear_bit(nr, &mut words), Some(false));

            assert_eq!(test_and_change_bit(nr, &mut words), Some(false));
            assert_eq!(test_and_change_bit(nr, &mut words), Some(true));

            assert!(words.iter().all(|&word| word == 0));
            assert_eq!(BITOPS_LENGTH, 256);
        }
    }

    #[test]
    fn get_count_order_matches_linux_kunit() {
        let cases = [
            (0x0000_0003u32, 2),
            (0x0000_0004, 2),
            (0x0000_1fff, 13),
            (0x0000_2000, 13),
            (0x5000_0000, 31),
            (0x8000_0000, 31),
            (0x8000_3000, 32),
        ];
        for (count, expected) in cases {
            assert_eq!(get_count_order(count), expected);
            assert_eq!(get_count_order_long(u64::from(count)), expected);
        }
        let long_cases = [
            (0x0000_0003_0000_0000u64, 34),
            (0x0000_0004_0000_0000, 34),
            (0x0000_1fff_0000_0000, 45),
            (0x0000_2000_0000_0000, 45),
            (0x5000_0000_0000_0000, 63),
            (0x8000_0000_0000_0000, 63),
            (0x8000_3000_0000_0000, 64),
        ];
        for (count, expected) in long_cases {
            assert_eq!(get_count_order_long(count), expected);
        }
        assert_eq!(get_count_order(0), -1);
        assert_eq!(get_count_order_long(0), -1);
    }

    #[test]
    fn hweight_matches_linux_kunit() {
        for i in 0..=u8::MAX {
            assert_eq!(hweight8(i), i.count_ones());
        }
        let cases16 = [
            (0x0000u16, 0),
            (0x0001, 1),
            (0x8000, 1),
            (0x00ff, 8),
            (0xff00, 8),
            (0x5555, 8),
            (0xaaaa, 8),
            (0x0f0f, 8),
            (0x1234, 5),
            (u16::MAX, 16),
        ];
        for (val, expected) in cases16 {
            assert_eq!(hweight16(val), expected);
        }
        for i in 0..16 {
            assert_eq!(hweight16(1u16 << i), 1);
            assert_eq!(hweight16(!(1u16 << i)), 15);
        }
        assert_eq!(hweight32(0x1234_5678), 13);
        assert_eq!(hweight64(0x0123_4567_89ab_cdef), 32);
        assert_eq!(hweight_long(!0u64), 64);
        assert_eq!(hweight8(0xa5), 4);
        assert_eq!(hweight16(0x5a5a), 8);
    }

    #[test]
    fn ffs_fls_rotate_and_parity() {
        assert_eq!(ffs(0), 0);
        assert_eq!(ffs(1), 1);
        assert_eq!(ffs(8), 4);
        assert_eq!(fls(0), 0);
        assert_eq!(fls(1), 1);
        assert_eq!(fls(0x8000_0000), 32);
        assert_eq!(fls64(0), 0);
        assert_eq!(fls64(1u64 << 63), 64);
        assert_eq!(__ffs(8), Some(3));
        assert_eq!(ffz(!8), Some(3));
        assert_eq!(rol32(0x8000_0001, 1), 3);
        assert_eq!(ror8(0x81, 1), 0xc0);
        assert_eq!(parity8(0), 0);
        assert_eq!(parity8(1), 1);
        assert_eq!(parity8(0xff), 0);
        assert_eq!(sign_extend32(0x80, 7), -128);
        assert_eq!(sign_extend64(0x80, 7), -128);
        assert_eq!(sign_extend32(0x8000_0000, 32), i32::MIN);
        assert_eq!(sign_extend32(42, u32::MAX), 42);
        assert_eq!(sign_extend64(1u64 << 63, 64), i64::MIN);
        assert_eq!(sign_extend64(42, u32::MAX), 42);
        assert_eq!(fns(0b1010, 0), 1);
        assert_eq!(fns(0b1010, 1), 3);
        assert_eq!(fns(0b1010, 2), BITS_PER_LONG as u32);
        assert_eq!(get_bitmask_order(8), 4);
        assert_eq!(test_bit(256, &[0; 4]), None);
    }
}
