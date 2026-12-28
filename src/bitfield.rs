// SPDX-License-Identifier: GPL-2.0-only
//! Bitfield helpers matching Linux `include/linux/bitfield.h`.
//!
//! Masks must be a non-zero contiguous run of bits. Invalid masks return
//! `None` instead of the C compile-time `__bad_mask` trap. Encode helpers
//! mask the value the same way Linux does at runtime.

/// Linux `field_multiplier`. Lowest set bit of a contiguous mask.
#[must_use]
pub fn field_multiplier(field: u64) -> Option<u64> {
    if !mask_is_contiguous(field) {
        return None;
    }
    Some(field.isolate_lowest_one())
}

/// Linux `field_mask`. Unshifted width mask of a contiguous field.
#[must_use]
pub fn field_mask(field: u64) -> Option<u64> {
    let mul = field_multiplier(field)?;
    Some(field / mul)
}

/// Linux `field_max` / `FIELD_MAX`.
#[must_use]
pub fn field_max(field: u64) -> Option<u64> {
    field_mask(field)
}

/// Linux `FIELD_FIT`. `val` is compared after the mask-width shift.
#[must_use]
pub fn field_fit(mask: u64, val: u64) -> Option<bool> {
    let width = field_mask(mask)?;
    Some(val & !width == 0)
}

/// Linux `FIELD_FIT` after casting a signed value to the mask type.
#[must_use]
pub fn field_fit_i32(mask: u32, val: i32) -> Option<bool> {
    field_fit(u64::from(mask), u64::from(val as u32))
}

/// Linux `FIELD_PREP` / `field_prep`.
#[must_use]
pub fn field_prep(mask: u64, val: u64) -> Option<u64> {
    let shift = field_shift(mask)?;
    Some((val << shift) & mask)
}

/// Linux `FIELD_GET` / `field_get`.
#[must_use]
pub fn field_get(mask: u64, reg: u64) -> Option<u64> {
    let shift = field_shift(mask)?;
    Some((reg & mask) >> shift)
}

/// Linux `FIELD_GET_SIGNED`.
#[must_use]
pub fn field_get_signed(mask: u64, reg: u64) -> Option<i64> {
    if !mask_is_contiguous(mask) {
        return None;
    }
    let clz = mask.leading_zeros();
    let ctz = mask.trailing_zeros();
    let shifted = (reg as i64).wrapping_shl(clz);
    Some(shifted >> (clz + ctz))
}

/// Linux `FIELD_MODIFY`.
pub fn field_modify(mask: u64, reg: &mut u64, val: u64) -> Option<()> {
    let prepared = field_prep(mask, val)?;
    *reg = (*reg & !mask) | prepared;
    Some(())
}

macro_rules! native_bitfield {
    ($ty:ty, $encode:ident, $get:ident, $replace:ident, $replace_p:ident) => {
        /// Encode `v` into `field`. Linux runtime encode masks `v`.
        #[must_use]
        pub fn $encode(v: $ty, field: $ty) -> Option<$ty> {
            let mask = field_mask(u64::from(field))? as $ty;
            let mul = field_multiplier(u64::from(field))? as $ty;
            Some((v & mask).wrapping_mul(mul))
        }

        /// Extract `field` from `v`.
        #[must_use]
        pub fn $get(v: $ty, field: $ty) -> Option<$ty> {
            let mul = field_multiplier(u64::from(field))? as $ty;
            Some((v & field) / mul)
        }

        /// Replace `field` in `old` with `val`.
        #[must_use]
        pub fn $replace(old: $ty, val: $ty, field: $ty) -> Option<$ty> {
            Some((old & !field) | $encode(val, field)?)
        }

        /// Replace `field` in `*p` with `val`.
        pub fn $replace_p(p: &mut $ty, val: $ty, field: $ty) -> Option<()> {
            *p = $replace(*p, val, field)?;
            Some(())
        }
    };
}

native_bitfield!(
    u8,
    u8_encode_bits,
    u8_get_bits,
    u8_replace_bits,
    u8p_replace_bits
);
native_bitfield!(
    u16,
    u16_encode_bits,
    u16_get_bits,
    u16_replace_bits,
    u16p_replace_bits
);
native_bitfield!(
    u32,
    u32_encode_bits,
    u32_get_bits,
    u32_replace_bits,
    u32p_replace_bits
);
native_bitfield!(
    u64,
    u64_encode_bits,
    u64_get_bits,
    u64_replace_bits,
    u64p_replace_bits
);

/// Linux `le16_encode_bits`. Result is little-endian storage.
#[must_use]
pub fn le16_encode_bits(v: u16, field: u16) -> Option<u16> {
    Some(u16_encode_bits(v, field)?.to_le())
}

/// Linux `le16_get_bits`.
#[must_use]
pub fn le16_get_bits(v: u16, field: u16) -> Option<u16> {
    u16_get_bits(u16::from_le(v), field)
}

/// Linux `le16p_replace_bits`.
pub fn le16p_replace_bits(p: &mut u16, val: u16, field: u16) -> Option<()> {
    let cpu = u16::from_le(*p);
    *p = u16_replace_bits(cpu, val, field)?.to_le();
    Some(())
}

/// Linux `be16_encode_bits`. Result is big-endian storage.
#[must_use]
pub fn be16_encode_bits(v: u16, field: u16) -> Option<u16> {
    Some(u16_encode_bits(v, field)?.to_be())
}

/// Linux `be16_get_bits`.
#[must_use]
pub fn be16_get_bits(v: u16, field: u16) -> Option<u16> {
    u16_get_bits(u16::from_be(v), field)
}

/// Linux `be16_replace_bits`.
#[must_use]
pub fn be16_replace_bits(old: u16, val: u16, field: u16) -> Option<u16> {
    Some(u16_replace_bits(u16::from_be(old), val, field)?.to_be())
}

/// Linux `le32_encode_bits`.
#[must_use]
pub fn le32_encode_bits(v: u32, field: u32) -> Option<u32> {
    Some(u32_encode_bits(v, field)?.to_le())
}

/// Linux `le32_get_bits`.
#[must_use]
pub fn le32_get_bits(v: u32, field: u32) -> Option<u32> {
    u32_get_bits(u32::from_le(v), field)
}

/// Linux `le32p_replace_bits`.
pub fn le32p_replace_bits(p: &mut u32, val: u32, field: u32) -> Option<()> {
    let cpu = u32::from_le(*p);
    *p = u32_replace_bits(cpu, val, field)?.to_le();
    Some(())
}

/// Linux `be32_encode_bits`.
#[must_use]
pub fn be32_encode_bits(v: u32, field: u32) -> Option<u32> {
    Some(u32_encode_bits(v, field)?.to_be())
}

/// Linux `be32_get_bits`.
#[must_use]
pub fn be32_get_bits(v: u32, field: u32) -> Option<u32> {
    u32_get_bits(u32::from_be(v), field)
}

/// Linux `be32p_replace_bits`.
pub fn be32p_replace_bits(p: &mut u32, val: u32, field: u32) -> Option<()> {
    let cpu = u32::from_be(*p);
    *p = u32_replace_bits(cpu, val, field)?.to_be();
    Some(())
}

/// Linux `le64_encode_bits`.
#[must_use]
pub fn le64_encode_bits(v: u64, field: u64) -> Option<u64> {
    Some(u64_encode_bits(v, field)?.to_le())
}

/// Linux `le64_get_bits`.
#[must_use]
pub fn le64_get_bits(v: u64, field: u64) -> Option<u64> {
    u64_get_bits(u64::from_le(v), field)
}

/// Linux `be64_encode_bits`.
#[must_use]
pub fn be64_encode_bits(v: u64, field: u64) -> Option<u64> {
    Some(u64_encode_bits(v, field)?.to_be())
}

/// Linux `be64_get_bits`.
#[must_use]
pub fn be64_get_bits(v: u64, field: u64) -> Option<u64> {
    u64_get_bits(u64::from_be(v), field)
}

fn mask_is_contiguous(field: u64) -> bool {
    if field == 0 {
        return false;
    }
    let folded = field | (field - 1);
    folded & folded.wrapping_add(1) == 0
}

fn field_shift(mask: u64) -> Option<u32> {
    field_multiplier(mask)?;
    Some(mask.trailing_zeros())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bits::genmask_u64;

    fn check_enc_get_u16(v: u16, field: u16, res: u16) {
        let encoded = u16_encode_bits(v, field).unwrap();
        assert_eq!(encoded, res);
        assert_eq!(u16_get_bits(encoded, field), Some(v));
        let le = le16_encode_bits(v, field).unwrap();
        assert_eq!(le, res.to_le());
        assert_eq!(le16_get_bits(le, field), Some(v));
        let be = be16_encode_bits(v, field).unwrap();
        assert_eq!(be, res.to_be());
        assert_eq!(be16_get_bits(be, field), Some(v));
    }

    fn check_enc_get_u32(v: u32, field: u32, res: u32) {
        let encoded = u32_encode_bits(v, field).unwrap();
        assert_eq!(encoded, res);
        assert_eq!(u32_get_bits(encoded, field), Some(v));
        let le = le32_encode_bits(v, field).unwrap();
        assert_eq!(le, res.to_le());
        assert_eq!(le32_get_bits(le, field), Some(v));
        let be = be32_encode_bits(v, field).unwrap();
        assert_eq!(be, res.to_be());
        assert_eq!(be32_get_bits(be, field), Some(v));
    }

    fn check_enc_get_u64(v: u64, field: u64, res: u64) {
        let encoded = u64_encode_bits(v, field).unwrap();
        assert_eq!(encoded, res);
        assert_eq!(u64_get_bits(encoded, field), Some(v));
        let le = le64_encode_bits(v, field).unwrap();
        assert_eq!(le, res.to_le());
        assert_eq!(le64_get_bits(le, field), Some(v));
        let be = be64_encode_bits(v, field).unwrap();
        assert_eq!(be, res.to_be());
        assert_eq!(be64_get_bits(be, field), Some(v));
    }

    fn check_u8(mask: u8) {
        let width = mask.count_ones();
        let shift = mask.trailing_zeros();
        for v in 0..(1u8 << width) {
            assert_eq!(u8_encode_bits(v, mask), Some(v << shift));
        }
    }

    fn check_u16(mask: u16) {
        let width = mask.count_ones();
        let shift = mask.trailing_zeros();
        for v in 0..(1u16 << width) {
            assert_eq!(u16_encode_bits(v, mask), Some(v << shift));
        }
    }

    fn check_u32(mask: u32) {
        let width = mask.count_ones();
        let shift = mask.trailing_zeros();
        for v in 0..(1u32 << width) {
            assert_eq!(u32_encode_bits(v, mask), Some(v << shift));
        }
    }

    fn check_u64(mask: u64) {
        let width = mask.count_ones();
        let shift = mask.trailing_zeros();
        for v in 0..(1u64 << width) {
            assert_eq!(u64_encode_bits(v, mask), Some(v << shift));
        }
    }

    #[test]
    fn constants_match_linux_kunit() {
        check_enc_get_u16(1, 0x000f, 0x0001);
        check_enc_get_u16(3, 0x00f0, 0x0030);
        check_enc_get_u16(5, 0x0f00, 0x0500);
        check_enc_get_u16(7, 0xf000, 0x7000);
        check_enc_get_u16(14, 0x000f, 0x000e);
        check_enc_get_u16(15, 0x00f0, 0x00f0);

        assert_eq!(u8_encode_bits(1, 0x0f), Some(0x01));
        assert_eq!(u8_get_bits(0x01, 0x0f), Some(1));
        assert_eq!(u8_encode_bits(3, 0xf0), Some(0x30));
        assert_eq!(u8_get_bits(0x30, 0xf0), Some(3));
        assert_eq!(u8_encode_bits(14, 0x0f), Some(0x0e));
        assert_eq!(u8_get_bits(0x0e, 0x0f), Some(14));
        assert_eq!(u8_encode_bits(15, 0xf0), Some(0xf0));
        assert_eq!(u8_get_bits(0xf0, 0xf0), Some(15));

        check_enc_get_u32(1, 0x0000_0f00, 0x0000_0100);
        check_enc_get_u32(3, 0x0000_f000, 0x0000_3000);
        check_enc_get_u32(5, 0x000f_0000, 0x0005_0000);
        check_enc_get_u32(7, 0x00f0_0000, 0x0070_0000);
        check_enc_get_u32(14, 0x0f00_0000, 0x0e00_0000);
        check_enc_get_u32(15, 0xf000_0000, 0xf000_0000);

        check_enc_get_u64(1, 0x0000_0f00_0000_0000, 0x0000_0100_0000_0000);
        check_enc_get_u64(3, 0x0000_f000_0000_0000, 0x0000_3000_0000_0000);
        check_enc_get_u64(5, 0x000f_0000_0000_0000, 0x0005_0000_0000_0000);
        check_enc_get_u64(7, 0x00f0_0000_0000_0000, 0x0070_0000_0000_0000);
        check_enc_get_u64(14, 0x0f00_0000_0000_0000, 0x0e00_0000_0000_0000);
        check_enc_get_u64(15, 0xf000_0000_0000_0000, 0xf000_0000_0000_0000);
    }

    #[test]
    fn variables_match_linux_kunit() {
        check_u8(0x0f);
        check_u8(0xf0);
        check_u8(0x38);

        check_u16(0x0038);
        check_u16(0x0380);
        check_u16(0x3800);
        check_u16(0x8000);

        check_u32(0x8000_0000);
        check_u32(0x7f00_0000);
        check_u32(0x07e0_0000);
        check_u32(0x0001_8000);

        check_u64(0x8000_0000_0000_0000);
        check_u64(0x7f00_0000_0000_0000);
        check_u64(0x0001_8000_0000_0000);
        check_u64(0x0000_0000_8000_0000);
        check_u64(0x0000_0000_7f00_0000);
        check_u64(0x0000_0000_1800_0000);
        check_u64(0x0000_001f_8000_0000);
    }

    #[test]
    fn fit_matches_linux_kunit() {
        let big = 1i32 << 24;
        let neg = -1i32;
        let min = i32::MIN;
        assert_eq!(field_fit(0x0000_0300, 3), Some(true));
        assert_eq!(field_fit(0x0000_0300, 4), Some(false));
        assert_eq!(field_fit_i32(0x0000_0300, neg), Some(false));
        assert_eq!(field_fit_i32(0x0000_0300, big), Some(false));
        assert_eq!(field_fit_i32(0x0000_0300, min), Some(false));
        assert_eq!(field_fit_i32(0xf000_0000, big), Some(false));

        let mask = genmask_u64(9, 8).unwrap();
        assert_eq!(field_fit_i32(mask as u32, big), Some(false));
        assert_eq!(field_fit_i32(mask as u32, min), Some(false));
    }

    #[test]
    fn replace_modify_and_signed_get() {
        assert_eq!(u8_replace_bits(0xff, 3, 0x0f), Some(0xf3));
        let mut byte = 0xffu8;
        u8p_replace_bits(&mut byte, 3, 0x0f).unwrap();
        assert_eq!(byte, 0xf3);

        let mut le = 0xffffu16;
        le16p_replace_bits(&mut le, 3, 0x00f0).unwrap();
        assert_eq!(u16::from_le(le), 0xff3f);
        assert_eq!(
            be16_replace_bits(0xffffu16.to_be(), 3, 0x00f0),
            Some(0xff3fu16.to_be())
        );

        let mut reg = 0xffff_ffffu64;
        field_modify(0x0000_0f00, &mut reg, 5).unwrap();
        assert_eq!(reg, 0xffff_f5ff);
        assert_eq!(field_get(0x0000_0f00, reg), Some(5));
        assert_eq!(field_prep(0x0000_0f00, 5), Some(0x0000_0500));
        assert_eq!(field_max(0x0000_0f00), Some(0x0f));

        assert_eq!(field_get_signed(0x00f0, 0x0080), Some(-8));
        assert_eq!(field_get_signed(0x00f0, 0x0070), Some(7));
        assert_eq!(
            field_get_signed(0xf000_0000_0000_0000, 0x8000_0000_0000_0000),
            Some(-8)
        );
    }

    #[test]
    fn rejects_zero_and_gapped_masks() {
        assert_eq!(field_multiplier(0), None);
        assert_eq!(field_mask(0x5), None);
        assert_eq!(u16_encode_bits(1, 0), None);
        assert_eq!(u32_get_bits(1, 0x11), None);
        assert_eq!(field_fit(0, 0), None);
        assert_eq!(field_get_signed(0, 0), None);
    }
}
