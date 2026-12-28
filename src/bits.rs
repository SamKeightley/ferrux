// SPDX-License-Identifier: GPL-2.0-only
//! Bit helpers matching Linux `include/linux/bits.h` on 64-bit `unsigned long`.

/// Linux `BITS_PER_BYTE`.
pub const BITS_PER_BYTE: usize = 8;

/// This port targets 64-bit Linux, where `unsigned long` is 64 bits.
pub const BITS_PER_LONG: usize = 64;

/// Bitmap word type for this 64-bit port.
pub type Word = u64;

/// Number of [`Word`]s needed to hold `nbits` bits (`BITS_TO_LONGS`).
#[must_use]
pub const fn bits_to_longs(nbits: usize) -> usize {
    nbits.div_ceil(BITS_PER_LONG)
}

/// Linux `BIT_WORD(nr)` for 64-bit words.
#[must_use]
pub const fn bit_word(nr: usize) -> usize {
    nr / BITS_PER_LONG
}

/// Linux `BIT_MASK(nr)` for 64-bit words.
#[must_use]
pub const fn bit_mask(nr: usize) -> Word {
    1u64 << (nr % BITS_PER_LONG)
}

/// Linux `BITMAP_FIRST_WORD_MASK(start)`.
#[must_use]
pub const fn first_word_mask(start: usize) -> Word {
    !0u64 << (start % BITS_PER_LONG)
}

/// Linux `BITMAP_LAST_WORD_MASK(nbits)`.
///
/// When `nbits` is a multiple of [`BITS_PER_LONG`], every bit in the last word
/// is valid and the mask is all ones.
#[must_use]
pub const fn last_word_mask(nbits: usize) -> Word {
    let rem = nbits % BITS_PER_LONG;
    if rem == 0 { !0u64 } else { (1u64 << rem) - 1 }
}

/// Linux `BIT_ULL(nr)` / `BIT_U64(nr)`. Returns `None` when `nr >= 64`.
#[must_use]
pub const fn bit_u64(nr: u32) -> Option<Word> {
    if nr >= 64 { None } else { Some(1u64 << nr) }
}

/// Linux `GENMASK_ULL(h, l)` / `GENMASK_U64(h, l)`.
///
/// Returns `None` when `l > h` or `h >= 64`.
#[must_use]
pub const fn genmask_u64(h: u32, l: u32) -> Option<Word> {
    if l > h || h >= 64 {
        return None;
    }
    let width = h - l + 1;
    let low_mask = if width == 64 {
        !0u64
    } else {
        (1u64 << width) - 1
    };
    Some(low_mask << l)
}

/// Linux `__ALIGN_MASK(x, mask)` for power-of-two alignments (`mask = align - 1`).
#[must_use]
pub const fn align_mask(x: usize, mask: usize) -> usize {
    (x + mask) & !mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_to_longs_rounds_up() {
        assert_eq!(bits_to_longs(0), 0);
        assert_eq!(bits_to_longs(1), 1);
        assert_eq!(bits_to_longs(64), 1);
        assert_eq!(bits_to_longs(65), 2);
    }

    #[test]
    fn last_word_mask_matches_linux() {
        assert_eq!(last_word_mask(0), !0u64);
        assert_eq!(last_word_mask(1), 0b1);
        assert_eq!(last_word_mask(64), !0u64);
        assert_eq!(last_word_mask(65), 0b1);
        assert_eq!(last_word_mask(70), 0b11_1111);
    }

    #[test]
    fn first_word_mask_matches_linux() {
        assert_eq!(first_word_mask(0), !0u64);
        assert_eq!(first_word_mask(1), !0u64 << 1);
        assert_eq!(first_word_mask(64), !0u64);
    }

    #[test]
    fn genmask_u64_matches_linux_example_shape() {
        assert_eq!(genmask_u64(39, 21), Some(0x0000_00ff_ffe0_0000));
        assert_eq!(genmask_u64(0, 0), Some(1));
        assert_eq!(genmask_u64(63, 0), Some(!0u64));
        assert_eq!(genmask_u64(15, 20), None);
        assert_eq!(genmask_u64(64, 0), None);
    }

    #[test]
    fn bit_u64_rejects_out_of_range() {
        assert_eq!(bit_u64(0), Some(1));
        assert_eq!(bit_u64(63), Some(1u64 << 63));
        assert_eq!(bit_u64(64), None);
    }
}
