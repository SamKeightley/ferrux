// SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0
//! Bitfield packing matching Linux `lib/packing.c`.

use crate::bitrev::bitrev8;
use crate::bits::genmask_u64;
use crate::errno::Errno;

/// Linux `QUIRK_MSB_ON_THE_RIGHT`.
pub const QUIRK_MSB_ON_THE_RIGHT: u8 = 1 << 0;
/// Linux `QUIRK_LITTLE_ENDIAN`.
pub const QUIRK_LITTLE_ENDIAN: u8 = 1 << 1;
/// Linux `QUIRK_LSW32_IS_FIRST`.
pub const QUIRK_LSW32_IS_FIRST: u8 = 1 << 2;

/// Linux `enum packing_op`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackingOp {
    /// Pack `uval` into `pbuf`.
    Pack,
    /// Unpack `pbuf` into `uval`.
    Unpack,
}

/// One packed field descriptor. Linux uses `packed_field_u8` / `packed_field_u16`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackedField {
    /// Logical start bit, inclusive.
    pub startbit: usize,
    /// Logical end bit, inclusive.
    pub endbit: usize,
}

fn genmask_u8(h: usize, l: usize) -> u8 {
    let width = h - l + 1;
    let low = if width == 8 { 0xff } else { (1u8 << width) - 1 };
    low << l
}

fn calculate_box_addr(logical_box: usize, len: usize, quirks: u8) -> Option<usize> {
    if logical_box >= len {
        return None;
    }
    let this_group = logical_box / 4;
    let offset_of_group = if quirks & QUIRK_LSW32_IS_FIRST != 0 {
        this_group.wrapping_mul(4)
    } else {
        len.wrapping_sub(this_group.wrapping_add(1).wrapping_mul(4))
    };
    let group_size = 4.min(len.wrapping_sub(offset_of_group));
    let index_in_group = logical_box - this_group * 4;
    let offset_in_group = if quirks & QUIRK_LITTLE_ENDIAN != 0 {
        index_in_group
    } else {
        group_size.wrapping_sub(index_in_group).wrapping_sub(1)
    };
    let addr = offset_of_group.wrapping_add(offset_in_group);
    (addr < len).then_some(addr)
}

fn pack_into(
    pbuf: &mut [u8],
    uval: u64,
    startbit: usize,
    endbit: usize,
    quirks: u8,
) -> Result<(), Errno> {
    let first = startbit / 8;
    let last = endbit / 8;
    for logical_box in (last..=first).rev() {
        let box_start_bit = if logical_box == first {
            startbit % 8
        } else {
            7
        };
        let box_end_bit = if logical_box == last { endbit % 8 } else { 0 };
        let proj_start_bit = (logical_box * 8 + box_start_bit) - endbit;
        let proj_end_bit = (logical_box * 8 + box_end_bit) - endbit;
        let proj_mask =
            genmask_u64(proj_start_bit as u32, proj_end_bit as u32).ok_or(Errno::Inval)?;
        let mut box_mask = genmask_u8(box_start_bit, box_end_bit);
        let box_addr = calculate_box_addr(logical_box, pbuf.len(), quirks).ok_or(Errno::Inval)?;
        let mut pval = (uval & proj_mask) >> proj_end_bit;
        pval <<= box_end_bit;
        if quirks & QUIRK_MSB_ON_THE_RIGHT != 0 {
            pval = u64::from(bitrev8(pval as u8));
            box_mask = bitrev8(box_mask);
        }
        pbuf[box_addr] &= !box_mask;
        pbuf[box_addr] |= pval as u8;
    }
    Ok(())
}

fn unpack_from(pbuf: &[u8], startbit: usize, endbit: usize, quirks: u8) -> Result<u64, Errno> {
    let first = startbit / 8;
    let last = endbit / 8;
    let mut uval = 0u64;
    for logical_box in (last..=first).rev() {
        let box_start_bit = if logical_box == first {
            startbit % 8
        } else {
            7
        };
        let box_end_bit = if logical_box == last { endbit % 8 } else { 0 };
        let proj_start_bit = (logical_box * 8 + box_start_bit) - endbit;
        let proj_end_bit = (logical_box * 8 + box_end_bit) - endbit;
        let proj_mask =
            genmask_u64(proj_start_bit as u32, proj_end_bit as u32).ok_or(Errno::Inval)?;
        let box_mask = genmask_u8(box_start_bit, box_end_bit);
        let box_addr = calculate_box_addr(logical_box, pbuf.len(), quirks).ok_or(Errno::Inval)?;
        let mut pval = u64::from(pbuf[box_addr]);
        if quirks & QUIRK_MSB_ON_THE_RIGHT != 0 {
            pval = u64::from(bitrev8(pval as u8));
        }
        pval &= u64::from(box_mask);
        pval >>= box_end_bit;
        pval <<= proj_end_bit;
        uval &= !proj_mask;
        uval |= pval;
    }
    Ok(uval)
}

fn check_range(startbit: usize, endbit: usize, pbuflen: usize) -> Result<usize, Errno> {
    if startbit < endbit || startbit >= pbuflen.saturating_mul(8) {
        return Err(Errno::Inval);
    }
    if startbit - endbit >= 64 {
        return Err(Errno::Range);
    }
    Ok(startbit - endbit + 1)
}

/// Linux `pack`. A value wider than the field is truncated, matching the C
/// `WARN` path that still writes.
pub fn pack(
    pbuf: &mut [u8],
    uval: u64,
    startbit: usize,
    endbit: usize,
    quirks: u8,
) -> Result<(), Errno> {
    let width = check_range(startbit, endbit, pbuf.len())?;
    if width > 64 {
        return Err(Errno::Range);
    }
    pack_into(pbuf, uval, startbit, endbit, quirks)
}

/// Linux `unpack`.
pub fn unpack(pbuf: &[u8], startbit: usize, endbit: usize, quirks: u8) -> Result<u64, Errno> {
    let width = check_range(startbit, endbit, pbuf.len())?;
    if width > 64 {
        return Err(Errno::Range);
    }
    unpack_from(pbuf, startbit, endbit, quirks)
}

/// Linux `packing`. Deprecated in Linux in favour of [`pack`] and [`unpack`].
pub fn packing(
    pbuf: &mut [u8],
    uval: &mut u64,
    startbit: usize,
    endbit: usize,
    op: PackingOp,
    quirks: u8,
) -> Result<(), Errno> {
    match op {
        PackingOp::Pack => pack(pbuf, *uval, startbit, endbit, quirks),
        PackingOp::Unpack => {
            *uval = unpack(pbuf, startbit, endbit, quirks)?;
            Ok(())
        }
    }
}

/// Linux `pack_fields`. `values` holds one unpacked integer per field.
pub fn pack_fields(
    pbuf: &mut [u8],
    values: &[u64],
    fields: &[PackedField],
    quirks: u8,
) -> Result<(), Errno> {
    if values.len() != fields.len() {
        return Err(Errno::Inval);
    }
    for (value, field) in values.iter().zip(fields) {
        pack(pbuf, *value, field.startbit, field.endbit, quirks)?;
    }
    Ok(())
}

/// Linux `unpack_fields`. Writes one unpacked integer per field into `values`.
pub fn unpack_fields(
    pbuf: &[u8],
    values: &mut [u64],
    fields: &[PackedField],
    quirks: u8,
) -> Result<(), Errno> {
    if values.len() != fields.len() {
        return Err(Errno::Inval);
    }
    for (value, field) in values.iter_mut().zip(fields) {
        *value = unpack(pbuf, field.startbit, field.endbit, quirks)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Case {
        pbuf: &'static [u8],
        uval: u64,
        start_bit: usize,
        end_bit: usize,
        quirks: u8,
    }

    const CASES: &[Case] = &[
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: 0,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xbe, 0xef, 0xca, 0xfe, 0xca, 0xfe, 0xde, 0xad, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_LSW32_IS_FIRST,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xad, 0xde, 0xfe, 0xca, 0xfe, 0xca, 0xef, 0xbe, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xfe, 0xca, 0xef, 0xbe, 0xad, 0xde, 0xfe, 0xca, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x53, 0x7f, 0x7b, 0xb5, 0x7d, 0xf7, 0x53, 0x7f, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_MSB_ON_THE_RIGHT,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x7d, 0xf7, 0x53, 0x7f, 0x53, 0x7f, 0x7b, 0xb5, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_MSB_ON_THE_RIGHT | QUIRK_LSW32_IS_FIRST,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xb5, 0x7b, 0x7f, 0x53, 0x7f, 0x53, 0xf7, 0x7d, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_MSB_ON_THE_RIGHT | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x7f, 0x53, 0xf7, 0x7d, 0xb5, 0x7b, 0x7f, 0x53, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_MSB_ON_THE_RIGHT | QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe,
                0x00, 0x00, 0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: 0,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xde, 0xad, 0xbe, 0xef, 0xca,
                0xfe, 0x00, 0x00, 0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: 0,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xde, 0xad, 0xbe, 0xef,
                0xca, 0xfe, 0x00, 0x00, 0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: 0,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xde, 0xad,
                0xbe, 0xef, 0xca, 0xfe, 0x00, 0x00, 0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: 0,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe,
                0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0x00, 0x00, 0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: 0,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xfe, 0xca, 0xef, 0xbe, 0xad, 0xde, 0xfe, 0xca, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xfe, 0xca, 0xef, 0xbe, 0xad, 0xde, 0xfe, 0xca, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xfe, 0xca, 0xef, 0xbe, 0xad, 0xde, 0xfe, 0xca, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xfe, 0xca, 0xef, 0xbe, 0xad, 0xde, 0xfe, 0xca, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xfe, 0xca, 0xef, 0xbe, 0xad, 0xde, 0xfe, 0xca, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            uval: 0xcafedeadbeefcafe,
            start_bit: 95,
            end_bit: 32,
            quirks: QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x89, 0x11, 0x9a, 0x22, 0xab, 0x33, 0xbc, 0x40, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0x1122334455667788,
            start_bit: 106,
            end_bit: 43,
            quirks: 0,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x33, 0xbc, 0x40, 0x00, 0x11, 0x9a, 0x22, 0xab, 0x00, 0x00,
                0x00, 0x89,
            ],
            uval: 0x1122334455667788,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_LSW32_IS_FIRST,
        },
        Case {
            pbuf: &[
                0x89, 0x00, 0x00, 0x00, 0xab, 0x22, 0x9a, 0x11, 0x00, 0x40, 0xbc, 0x33, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0x1122334455667788,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0xbc, 0x33, 0xab, 0x22, 0x9a, 0x11, 0x89, 0x00,
                0x00, 0x00,
            ],
            uval: 0x1122334455667788,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x91, 0x88, 0x59, 0x44, 0xd5, 0xcc, 0x3d, 0x02, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0x1122334455667788,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_MSB_ON_THE_RIGHT,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xcc, 0x3d, 0x02, 0x00, 0x88, 0x59, 0x44, 0xd5, 0x00, 0x00,
                0x00, 0x91,
            ],
            uval: 0x1122334455667788,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_MSB_ON_THE_RIGHT | QUIRK_LSW32_IS_FIRST,
        },
        Case {
            pbuf: &[
                0x91, 0x00, 0x00, 0x00, 0xd5, 0x44, 0x59, 0x88, 0x00, 0x02, 0x3d, 0xcc, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0x1122334455667788,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_MSB_ON_THE_RIGHT | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x3d, 0xcc, 0xd5, 0x44, 0x59, 0x88, 0x91, 0x00,
                0x00, 0x00,
            ],
            uval: 0x1122334455667788,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_MSB_ON_THE_RIGHT | QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x07, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf8, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xffffffffffffffff,
            start_bit: 106,
            end_bit: 43,
            quirks: 0,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xf8, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
                0x07, 0xff,
            ],
            uval: 0xffffffffffffffff,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_LSW32_IS_FIRST,
        },
        Case {
            pbuf: &[
                0xff, 0x07, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0xf8, 0xff, 0xff, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xffffffffffffffff,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x07,
                0x00, 0x00,
            ],
            uval: 0xffffffffffffffff,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0xe0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1f, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xffffffffffffffff,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_MSB_ON_THE_RIGHT,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x1f, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
                0xe0, 0xff,
            ],
            uval: 0xffffffffffffffff,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_MSB_ON_THE_RIGHT | QUIRK_LSW32_IS_FIRST,
        },
        Case {
            pbuf: &[
                0xff, 0xe0, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x1f, 0xff, 0xff, 0x00, 0x00,
                0x00, 0x00,
            ],
            uval: 0xffffffffffffffff,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_MSB_ON_THE_RIGHT | QUIRK_LITTLE_ENDIAN,
        },
        Case {
            pbuf: &[
                0x00, 0x00, 0x00, 0x00, 0x00, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe0,
                0x00, 0x00,
            ],
            uval: 0xffffffffffffffff,
            start_bit: 106,
            end_bit: 43,
            quirks: QUIRK_MSB_ON_THE_RIGHT | QUIRK_LSW32_IS_FIRST | QUIRK_LITTLE_ENDIAN,
        },
    ];

    #[test]
    fn pack_matches_linux_kunit() {
        for case in CASES {
            let mut pbuf = [0u8; 24];
            let buf = &mut pbuf[..case.pbuf.len()];
            pack(buf, case.uval, case.start_bit, case.end_bit, case.quirks).unwrap();
            assert_eq!(buf, case.pbuf);
        }
    }

    #[test]
    fn unpack_matches_linux_kunit() {
        for case in CASES {
            assert_eq!(
                unpack(case.pbuf, case.start_bit, case.end_bit, case.quirks).unwrap(),
                case.uval
            );
        }
    }

    #[test]
    fn pack_fields_matches_linux_kunit() {
        let fields = [
            PackedField {
                startbit: 63,
                endbit: 61,
            },
            PackedField {
                startbit: 60,
                endbit: 52,
            },
            PackedField {
                startbit: 51,
                endbit: 28,
            },
            PackedField {
                startbit: 27,
                endbit: 14,
            },
            PackedField {
                startbit: 13,
                endbit: 9,
            },
            PackedField {
                startbit: 8,
                endbit: 0,
            },
        ];
        let values = [0x2, 0x100, 0xF00050, 0x7D3, 0x9, 0x10B];
        let mut buf = [0u8; 8];
        pack_fields(&mut buf, &values, &fields, 0).unwrap();
        assert_eq!(buf, [0x50, 0x0F, 0x00, 0x05, 0x01, 0xF4, 0xD3, 0x0B]);
    }

    #[test]
    fn unpack_fields_matches_linux_kunit() {
        let fields = [
            PackedField {
                startbit: 63,
                endbit: 61,
            },
            PackedField {
                startbit: 60,
                endbit: 52,
            },
            PackedField {
                startbit: 51,
                endbit: 28,
            },
            PackedField {
                startbit: 27,
                endbit: 14,
            },
            PackedField {
                startbit: 13,
                endbit: 9,
            },
            PackedField {
                startbit: 8,
                endbit: 0,
            },
        ];
        let buf = [0x17, 0x28, 0x10, 0x19, 0x3D, 0xA9, 0x07, 0x9C];
        let mut values = [0u64; 6];
        unpack_fields(&buf, &mut values, &fields, 0).unwrap();
        assert_eq!(values, [0, 0x172, 0x810193, 0x36A4, 0x3, 0x19C]);
    }

    #[test]
    fn rejects_bad_ranges() {
        let mut buf = [0u8; 8];
        assert_eq!(pack(&mut buf, 1, 3, 4, 0), Err(Errno::Inval));
        assert_eq!(pack(&mut buf, 1, 64, 0, 0), Err(Errno::Inval));
        assert_eq!(unpack(&buf, 3, 4, 0), Err(Errno::Inval));
        let mut wide = [0u8; 16];
        assert_eq!(pack(&mut wide, 1, 64, 0, 0), Err(Errno::Range));
        assert_eq!(unpack(&wide, 64, 0, 0), Err(Errno::Range));
    }

    #[test]
    fn non_four_byte_buffers_pack_and_unpack() {
        // 1-byte buffer
        let mut b1 = [0u8; 1];
        pack(&mut b1, 0xab, 7, 0, 0).unwrap();
        assert_eq!(b1, [0xab]);
        assert_eq!(unpack(&b1, 7, 0, 0).unwrap(), 0xab);

        // 3-byte buffer (big-endian)
        let mut b3 = [0u8; 3];
        pack(&mut b3, 0x123456, 23, 0, 0).unwrap();
        assert_eq!(b3, [0x12, 0x34, 0x56]);
        assert_eq!(unpack(&b3, 23, 0, 0).unwrap(), 0x123456);

        // 5-byte buffer crossing the incomplete MSB group
        let mut b5 = [0u8; 5];
        pack(&mut b5, 0x12_3456_789a, 39, 0, 0).unwrap();
        assert_eq!(b5, [0x12, 0x34, 0x56, 0x78, 0x9a]);
        assert_eq!(unpack(&b5, 39, 0, 0).unwrap(), 0x12_3456_789a);

        // 6-byte buffer high bits (bits 47..32 sit in the partial 2-byte MSB group)
        let mut b6 = [0u8; 6];
        pack(&mut b6, 0xcafe, 47, 32, 0).unwrap();
        assert_eq!(b6, [0xca, 0xfe, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(unpack(&b6, 47, 32, 0).unwrap(), 0xcafe);
    }
}
