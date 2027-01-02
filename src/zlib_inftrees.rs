// SPDX-License-Identifier: Zlib
//! Huffman table builder matching Linux `lib/zlib_inflate/inftrees.c`.

/// One inflate decoding-table entry.
#[derive(Clone, Copy, Debug, Default)]
pub struct Code {
    /// Operation, extra bits, or sub-table index bits.
    pub op: u8,
    /// Bits in this part of the code.
    pub bits: u8,
    /// Literal, base length or distance, or sub-table offset.
    pub val: u16,
}

/// Linux `ENOUGH`.
pub const ENOUGH: usize = 2048;
/// Linux `MAXD`.
pub const MAXD: usize = 592;

const MAXBITS: usize = 15;

/// Code-table kind passed to [`inflate_table`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodeType {
    /// Code-length codes.
    Codes,
    /// Literal/length codes.
    Lens,
    /// Distance codes.
    Dists,
}

const LBASE: [u16; 31] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258, 0, 0,
];
const LEXT: [u16; 31] = [
    16, 16, 16, 16, 16, 16, 16, 16, 17, 17, 17, 17, 18, 18, 18, 18, 19, 19, 19, 19, 20, 20, 20, 20,
    21, 21, 21, 21, 16, 201, 196,
];
const DBASE: [u16; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 0, 0,
];
const DEXT: [u16; 32] = [
    16, 16, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20, 21, 21, 22, 22, 23, 23, 24, 24, 25, 25, 26, 26,
    27, 27, 28, 28, 29, 29, 64, 64,
];

/// Linux `zlib_inflate_table`.
///
/// `table` is the next free index in `codes`. On success it advances past the
/// tables just built, and `bits` becomes the root table width.
pub fn inflate_table(
    kind: CodeType,
    lens: &[u16],
    codes: &mut [Code],
    table: &mut usize,
    bits: &mut u32,
    work: &mut [u16],
) -> i32 {
    let mut count = [0u16; MAXBITS + 1];
    for &len in lens {
        count[usize::from(len)] += 1;
    }

    let mut root = *bits;
    let mut max = MAXBITS;
    while max >= 1 && count[max] == 0 {
        max -= 1;
    }
    if root > max as u32 {
        root = max as u32;
    }
    if max == 0 {
        let invalid = Code {
            op: 64,
            bits: 1,
            val: 0,
        };
        codes[*table] = invalid;
        codes[*table + 1] = invalid;
        *table += 2;
        *bits = 1;
        return 0;
    }
    let mut min = 1usize;
    while min < MAXBITS && count[min] == 0 {
        min += 1;
    }
    if root < min as u32 {
        root = min as u32;
    }

    let mut left = 1i32;
    for &n in count.iter().take(MAXBITS + 1).skip(1) {
        left <<= 1;
        left -= i32::from(n);
        if left < 0 {
            return -1;
        }
    }
    if left > 0 && (kind == CodeType::Codes || max != 1) {
        return -1;
    }

    let mut offs = [0u16; MAXBITS + 1];
    for len in 1..MAXBITS {
        offs[len + 1] = offs[len] + count[len];
    }
    for (sym, &len) in lens.iter().enumerate() {
        if len != 0 {
            work[usize::from(offs[usize::from(len)])] = sym as u16;
            offs[usize::from(len)] += 1;
        }
    }

    let end: i32 = match kind {
        CodeType::Codes => 19,
        CodeType::Lens => 256,
        CodeType::Dists => -1,
    };

    let mut huff = 0u32;
    let mut sym = 0usize;
    let mut len = min;
    let mut next = *table;
    let mut curr = root;
    let mut drop = 0u32;
    let mut low = u32::MAX;
    let mut used = 1u32 << root;
    let mask = used - 1;

    if kind == CodeType::Lens && used >= (ENOUGH - MAXD) as u32 {
        return 1;
    }

    loop {
        let mut this = Code {
            bits: (len as u32 - drop) as u8,
            op: 0,
            val: 0,
        };
        let symbol = i32::from(work[sym]);
        if symbol < end {
            this.op = 0;
            this.val = work[sym];
        } else if symbol > end {
            let idx = work[sym] as usize;
            if kind == CodeType::Lens {
                this.op = LEXT[idx - 257] as u8;
                this.val = LBASE[idx - 257];
            } else {
                this.op = DEXT[idx] as u8;
                this.val = DBASE[idx];
            }
        } else {
            this.op = 32 + 64;
            this.val = 0;
        }

        let mut incr = 1u32 << (len as u32 - drop);
        let mut fill = 1u32 << curr;
        let table_size = fill;
        loop {
            fill -= incr;
            codes[next + ((huff >> drop) + fill) as usize] = this;
            if fill == 0 {
                break;
            }
        }

        incr = 1u32 << (len - 1);
        while huff & incr != 0 {
            incr >>= 1;
        }
        if incr != 0 {
            huff &= incr - 1;
            huff += incr;
        } else {
            huff = 0;
        }

        sym += 1;
        count[len] -= 1;
        if count[len] == 0 {
            if len == max {
                break;
            }
            len = usize::from(lens[usize::from(work[sym])]);
        }

        if len as u32 > root && (huff & mask) != low {
            if drop == 0 {
                drop = root;
            }
            next += table_size as usize;
            curr = len as u32 - drop;
            left = 1i32 << curr;
            while curr + drop < max as u32 {
                left -= i32::from(count[(curr + drop) as usize]);
                if left <= 0 {
                    break;
                }
                curr += 1;
                left <<= 1;
            }
            used += 1u32 << curr;
            if kind == CodeType::Lens && used >= (ENOUGH - MAXD) as u32 {
                return 1;
            }
            low = huff & mask;
            codes[*table + low as usize] = Code {
                op: curr as u8,
                bits: root as u8,
                val: (next - *table) as u16,
            };
        }
    }

    let mut this = Code {
        op: 64,
        bits: (len as u32 - drop) as u8,
        val: 0,
    };
    while huff != 0 {
        if drop != 0 && (huff & mask) != low {
            drop = 0;
            len = root as usize;
            next = *table;
            this.bits = len as u8;
        }
        codes[next + (huff >> drop) as usize] = this;
        let mut incr = 1u32 << (len - 1);
        while huff & incr != 0 {
            incr >>= 1;
        }
        if incr != 0 {
            huff &= incr - 1;
            huff += incr;
        } else {
            huff = 0;
        }
    }

    *table += used as usize;
    *bits = root;
    0
}

/// Build the fixed literal/length and distance tables from RFC 1951.
pub fn fixed_tables(codes: &mut [Code]) -> (usize, u32, usize, u32) {
    let mut lens = [0u16; 288];
    for (sym, len) in lens.iter_mut().enumerate() {
        *len = if sym < 144 {
            8
        } else if sym < 256 {
            9
        } else if sym < 280 {
            7
        } else {
            8
        };
    }
    let mut work = [0u16; 288];
    let mut table = 0usize;
    let mut lenbits = 9u32;
    let _ = inflate_table(
        CodeType::Lens,
        &lens,
        codes,
        &mut table,
        &mut lenbits,
        &mut work,
    );
    let dist_at = table;
    let dlens = [5u16; 32];
    let mut distbits = 5u32;
    let _ = inflate_table(
        CodeType::Dists,
        &dlens,
        codes,
        &mut table,
        &mut distbits,
        &mut work,
    );
    (0, lenbits, dist_at, distbits)
}
