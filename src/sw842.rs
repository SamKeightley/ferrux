// SPDX-License-Identifier: GPL-2.0-or-later
//! Software 842 decompression matching Linux `lib/842/842_decompress.c`.
//!
//! `sw842_decompress` stops at the 842 END template and checks the CRC that
//! follows it. On error the returned length is zero.

use crate::crc32::crc32_be;
use crate::errno::Errno;

const OP_REPEAT: u64 = 0x1b;
const OP_ZEROS: u64 = 0x1c;
const OP_SHORT_DATA: u64 = 0x1d;
const OP_END: u64 = 0x1e;
const OP_BITS: u8 = 5;
const REPEAT_BITS: u8 = 6;
const SHORT_DATA_BITS: u8 = 3;
const I2_BITS: u8 = 8;
const I4_BITS: u8 = 9;
const I8_BITS: u8 = 8;
const CRC_BITS: u8 = 32;
const SHORT_DATA_BITS_MAX: u64 = 0x7;
const I2_FIFO_SIZE: u64 = 2 * (1 << I2_BITS);
const I4_FIFO_SIZE: u64 = 4 * (1 << I4_BITS);
const I8_FIFO_SIZE: u64 = 8 * (1 << I8_BITS);
const OPS_MAX: u64 = 0x1a;

const OP_ACTION: u8 = 0x70;
const OP_ACTION_INDEX: u8 = 0x10;
const OP_ACTION_DATA: u8 = 0x20;
const OP_ACTION_NOOP: u8 = 0x40;
const OP_AMOUNT: u8 = 0x0f;

const D2: u8 = OP_ACTION_DATA | 0x02;
const D4: u8 = OP_ACTION_DATA | 0x04;
const D8: u8 = OP_ACTION_DATA | 0x08;
const I2: u8 = OP_ACTION_INDEX | 0x02;
const I4: u8 = OP_ACTION_INDEX | 0x04;
const I8: u8 = OP_ACTION_INDEX | 0x08;
const N0: u8 = OP_ACTION_NOOP;

const DECOMP_OPS: [[u8; 4]; OPS_MAX as usize] = [
    [D8, N0, N0, N0],
    [D4, D2, I2, N0],
    [D4, I2, D2, N0],
    [D4, I2, I2, N0],
    [D4, I4, N0, N0],
    [D2, I2, D4, N0],
    [D2, I2, D2, I2],
    [D2, I2, I2, D2],
    [D2, I2, I2, I2],
    [D2, I2, I4, N0],
    [I2, D2, D4, N0],
    [I2, D4, I2, N0],
    [I2, D2, I2, D2],
    [I2, D2, I2, I2],
    [I2, D2, I4, N0],
    [I2, I2, D4, N0],
    [I2, I2, D2, I2],
    [I2, I2, I2, D2],
    [I2, I2, I2, I2],
    [I2, I2, I4, N0],
    [I4, D4, N0, N0],
    [I4, D2, I2, N0],
    [I4, I2, D2, N0],
    [I4, I2, I2, N0],
    [I4, I4, N0, N0],
    [I8, N0, N0, N0],
];

struct Param<'a> {
    input: &'a [u8],
    pos: usize,
    bit: u8,
    ilen: u64,
    out: &'a mut [u8],
    written: usize,
    olen: u64,
}

fn low_mask(n: u8) -> u64 {
    if n >= 64 { u64::MAX } else { (1u64 << n) - 1 }
}

fn read_be(input: &[u8], pos: usize, nbytes: usize) -> Result<u64, Errno> {
    if pos + nbytes > input.len() {
        return Err(Errno::Overflow);
    }
    let mut value = 0u64;
    for byte in &input[pos..pos + nbytes] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(value)
}

fn split_next_bits(p: &mut Param<'_>, n: u8, s: u8) -> Result<u64, Errno> {
    if n <= s {
        return Err(Errno::Inval);
    }
    let tmp = next_bits(p, n - s)?;
    let mut d = next_bits(p, s)?;
    d |= tmp << s;
    Ok(d)
}

fn next_bits(p: &mut Param<'_>, n: u8) -> Result<u64, Errno> {
    if n > 64 {
        return Err(Errno::Inval);
    }
    let bits = p.bit + n;
    if bits > 64 {
        return split_next_bits(p, n, 32);
    }
    if p.ilen < 8 && bits > 32 && bits <= 56 {
        return split_next_bits(p, n, 16);
    }
    if p.ilen < 4 && bits > 16 && bits <= 24 {
        return split_next_bits(p, n, 8);
    }
    if u64::from(bits.div_ceil(8)) > p.ilen {
        return Err(Errno::Overflow);
    }
    let (width, shift) = if bits <= 8 {
        (1usize, 8 - bits)
    } else if bits <= 16 {
        (2, 16 - bits)
    } else if bits <= 32 {
        (4, 32 - bits)
    } else {
        (8, 64 - bits)
    };
    let mut d = read_be(p.input, p.pos, width)? >> shift;
    d &= low_mask(n);
    p.bit += n;
    if p.bit > 7 {
        let advance = usize::from(p.bit / 8);
        p.pos += advance;
        p.ilen -= advance as u64;
        p.bit %= 8;
    }
    Ok(d)
}

fn do_data(p: &mut Param<'_>, n: u8) -> Result<(), Errno> {
    if u64::from(n) > p.olen {
        return Err(Errno::Nospc);
    }
    let v = next_bits(p, n * 8)?;
    let start = p.written;
    match n {
        2 => p.out[start..start + 2].copy_from_slice(&(v as u16).to_be_bytes()),
        4 => p.out[start..start + 4].copy_from_slice(&(v as u32).to_be_bytes()),
        8 => p.out[start..start + 8].copy_from_slice(&v.to_be_bytes()),
        _ => return Err(Errno::Inval),
    }
    p.written += usize::from(n);
    p.olen -= u64::from(n);
    Ok(())
}

fn do_index(p: &mut Param<'_>, size: u8, bits: u8, fsize: u64) -> Result<(), Errno> {
    if u64::from(size) > p.olen {
        return Err(Errno::Nospc);
    }
    let index = next_bits(p, bits)?;
    let mut offset = index * u64::from(size);
    let total = (p.written as u64) & !7;
    if total > fsize {
        let mut section = total & !(fsize - 1);
        let pos = total - section;
        if offset >= pos {
            section -= fsize;
        }
        offset += section;
    }
    if offset + u64::from(size) > total {
        return Err(Errno::Inval);
    }
    if size != 2 && size != 4 && size != 8 {
        return Err(Errno::Inval);
    }
    let src = offset as usize;
    let dst = p.written;
    let n = usize::from(size);
    p.out.copy_within(src..src + n, dst);
    p.written += n;
    p.olen -= u64::from(size);
    Ok(())
}

fn do_op(p: &mut Param<'_>, op: u64) -> Result<(), Errno> {
    if op >= OPS_MAX {
        return Err(Errno::Inval);
    }
    for action in DECOMP_OPS[op as usize] {
        match action & OP_ACTION {
            OP_ACTION_DATA => do_data(p, action & OP_AMOUNT)?,
            OP_ACTION_INDEX => {
                let n = action & OP_AMOUNT;
                match n {
                    2 => do_index(p, 2, I2_BITS, I2_FIFO_SIZE)?,
                    4 => do_index(p, 4, I4_BITS, I4_FIFO_SIZE)?,
                    8 => do_index(p, 8, I8_BITS, I8_FIFO_SIZE)?,
                    _ => return Err(Errno::Inval),
                }
            }
            OP_ACTION_NOOP => {}
            _ => return Err(Errno::Inval),
        }
    }
    Ok(())
}

/// Linux `sw842_decompress`.
///
/// `out` is the destination and its length is the output capacity. On success
/// the return value is the number of bytes written. On error the length is
/// treated as zero, matching the Linux `olen` update.
pub fn sw842_decompress(input: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let mut p = Param {
        input,
        pos: 0,
        bit: 0,
        ilen: input.len() as u64,
        olen: out.len() as u64,
        written: 0,
        out,
    };
    let total = p.olen;
    loop {
        let op = next_bits(&mut p, OP_BITS)?;
        match op {
            OP_REPEAT => {
                let mut rep = next_bits(&mut p, REPEAT_BITS)?;
                if p.written < 8 {
                    return Err(Errno::Inval);
                }
                rep += 1;
                if rep * 8 > p.olen {
                    return Err(Errno::Nospc);
                }
                while rep > 0 {
                    let src = p.written - 8;
                    let dst = p.written;
                    p.out.copy_within(src..src + 8, dst);
                    p.written += 8;
                    p.olen -= 8;
                    rep -= 1;
                }
            }
            OP_ZEROS => {
                if 8 > p.olen {
                    return Err(Errno::Nospc);
                }
                let start = p.written;
                p.out[start..start + 8].fill(0);
                p.written += 8;
                p.olen -= 8;
            }
            OP_SHORT_DATA => {
                let mut bytes = next_bits(&mut p, SHORT_DATA_BITS)?;
                if bytes == 0 || bytes > SHORT_DATA_BITS_MAX {
                    return Err(Errno::Inval);
                }
                if bytes > p.olen {
                    return Err(Errno::Nospc);
                }
                while bytes > 0 {
                    let tmp = next_bits(&mut p, 8)?;
                    p.out[p.written] = tmp as u8;
                    p.written += 1;
                    p.olen -= 1;
                    bytes -= 1;
                }
            }
            OP_END => break,
            _ => do_op(&mut p, op)?,
        }
    }
    let crc = next_bits(&mut p, CRC_BITS)?;
    let written = total - p.olen;
    if crc != u64::from(crc32_be(0, &p.out[..written as usize])) {
        return Err(Errno::Inval);
    }
    Ok(written as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUARD: usize = 8;
    const GUARD_BYTE: u8 = 0x42;
    const POISON: u8 = 0x5a;

    const INDEX_EXACT_FIT: [u8; 7] = [0xe6, 0x40, 0x3c, 0x00, 0x00, 0x00, 0x00];
    const INDEX_OUTPUT_OVERFLOW: [u8; 15] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x40, 0x3c, 0x00, 0x00, 0x00, 0x00,
    ];
    const SHORT_DATA_EXACT_FIT: [u8; 12] = [
        0xe7, 0x68, 0x08, 0x10, 0x18, 0x20, 0x2f, 0xa9, 0x67, 0xfc, 0x07, 0xc0,
    ];
    const SHORT_DATA_OUTPUT_OVERFLOW: [u8; 8] = [0xe7, 0x48, 0x07, 0x80, 0x00, 0x00, 0x00, 0x00];
    const REPEAT_EXACT_HISTORY: [u8; 7] = [0xe6, 0xc0, 0xf0, 0x00, 0x00, 0x00, 0x00];
    const REPEAT_WITHOUT_FULL_HISTORY: [u8; 14] = [
        0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd8, 0x1e, 0x09, 0xa3, 0x1d, 0xd6,
    ];

    fn run_case(compressed: &[u8], expected: &[u8], capacity: usize, expect_ok: bool) {
        let mut storage = [GUARD_BYTE; GUARD + 16 + GUARD];
        let output = &mut storage[GUARD..GUARD + capacity];
        output.fill(POISON);
        let result = sw842_decompress(compressed, output);
        if expect_ok {
            assert_eq!(result, Ok(capacity));
            assert_eq!(&storage[GUARD..GUARD + capacity], expected);
        } else {
            assert!(result.is_err());
        }
        assert!(storage[..GUARD].iter().all(|byte| *byte == GUARD_BYTE));
        assert!(
            storage[GUARD + capacity..GUARD + capacity + GUARD]
                .iter()
                .all(|byte| *byte == GUARD_BYTE)
        );
    }

    #[test]
    fn sw842_decompress_matches_linux_kunit() {
        let zeros = [0u8; 16];
        let short = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        ];
        run_case(&INDEX_EXACT_FIT, &zeros, 16, true);
        assert_eq!(
            sw842_decompress(&INDEX_OUTPUT_OVERFLOW, &mut [POISON; 8]),
            Err(Errno::Nospc)
        );
        run_case(&INDEX_OUTPUT_OVERFLOW, &zeros, 8, false);
        run_case(&SHORT_DATA_EXACT_FIT, &short, short.len(), true);
        assert_eq!(
            sw842_decompress(&SHORT_DATA_OUTPUT_OVERFLOW, &mut [POISON; 8]),
            Err(Errno::Nospc)
        );
        run_case(&SHORT_DATA_OUTPUT_OVERFLOW, &zeros, 8, false);
        run_case(&REPEAT_EXACT_HISTORY, &zeros, 16, true);
        assert_eq!(
            sw842_decompress(&REPEAT_WITHOUT_FULL_HISTORY, &mut [POISON; 15]),
            Err(Errno::Inval)
        );
        run_case(&REPEAT_WITHOUT_FULL_HISTORY, &zeros, 15, false);
    }
}
