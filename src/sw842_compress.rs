// SPDX-License-Identifier: GPL-2.0-or-later
//! Software 842 compression matching Linux `lib/842/842_compress.c`.
//!
//! `sw842_compress` writes the 842 template stream, the big-endian CRC32, and
//! pads the result to a multiple of 8 bytes.

use crate::crc32::crc32_be;
use crate::errno::Errno;

const OP_REPEAT: u8 = 0x1b;
const OP_ZEROS: u8 = 0x1c;
const OP_SHORT_DATA: u8 = 0x1d;
const OP_END: u8 = 0x1e;
const OP_BITS: u8 = 5;
const REPEAT_BITS: u8 = 6;
const SHORT_DATA_BITS: u8 = 3;
const I2_BITS: u8 = 8;
const I4_BITS: u8 = 9;
const I8_BITS: u8 = 8;
const CRC_BITS: u8 = 32;
const REPEAT_BITS_MAX: u8 = 0x3f;
const SHORT_DATA_BITS_MAX: u8 = 0x7;
const OPS_MAX: usize = 0x1a;
const INDEX_NOT_CHECKED: i32 = -2;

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

const COMP_OPS: [[u8; 5]; OPS_MAX] = [
    [I8, N0, N0, N0, 0x19],
    [I4, I4, N0, N0, 0x18],
    [I4, I2, I2, N0, 0x17],
    [I2, I2, I4, N0, 0x13],
    [I2, I2, I2, I2, 0x12],
    [I4, I2, D2, N0, 0x16],
    [I4, D2, I2, N0, 0x15],
    [I2, D2, I4, N0, 0x0e],
    [D2, I2, I4, N0, 0x09],
    [I2, I2, I2, D2, 0x11],
    [I2, I2, D2, I2, 0x10],
    [I2, D2, I2, I2, 0x0d],
    [D2, I2, I2, I2, 0x08],
    [I4, D4, N0, N0, 0x14],
    [D4, I4, N0, N0, 0x04],
    [I2, I2, D4, N0, 0x0f],
    [I2, D2, I2, D2, 0x0c],
    [I2, D4, I2, N0, 0x0b],
    [D2, I2, I2, D2, 0x07],
    [D2, I2, D2, I2, 0x06],
    [D4, I2, I2, N0, 0x03],
    [I2, D2, D4, N0, 0x0a],
    [D2, I2, D4, N0, 0x05],
    [D4, I2, D2, N0, 0x02],
    [D4, D2, I2, N0, 0x01],
    [D8, N0, N0, N0, 0x00],
];

const BMASK: [u8; 8] = [0x00, 0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe];

#[derive(Clone, Copy)]
struct Node {
    data: u64,
    stamp: u32,
    live: bool,
}

struct Tables {
    n8: [Node; 1 << I8_BITS],
    n4: [Node; 1 << I4_BITS],
    n2: [Node; 1 << I2_BITS],
    stamp: u32,
}

struct Comp<'a> {
    input: &'a [u8],
    in_pos: usize,
    ilen: usize,
    out: &'a mut [u8],
    out_pos: usize,
    olen: usize,
    bit: u8,
    data8: u64,
    data4: [u32; 2],
    data2: [u16; 4],
    index8: i32,
    index4: [i32; 2],
    index2: [i32; 4],
}

/// Linux `sw842_compress`.
///
/// On success the return value is the compressed length, padded to a multiple
/// of 8. The caller workspace used by Linux is kept inside this call.
pub fn sw842_compress(input: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let mut tables = Tables::new();
    let total = out.len();
    let mut p = Comp {
        input,
        in_pos: 0,
        ilen: input.len(),
        out,
        out_pos: 0,
        olen: total,
        bit: 0,
        data8: 0,
        data4: [0; 2],
        data2: [0; 4],
        index8: INDEX_NOT_CHECKED,
        index4: [INDEX_NOT_CHECKED; 2],
        index2: [INDEX_NOT_CHECKED; 4],
    };
    compress_body(&mut p, &mut tables, input)?;
    finish(&mut p, input, total)
}

impl Tables {
    fn new() -> Self {
        Self {
            n8: [const { Node::empty() }; 1 << I8_BITS],
            n4: [const { Node::empty() }; 1 << I4_BITS],
            n2: [const { Node::empty() }; 1 << I2_BITS],
            stamp: 0,
        }
    }
}

impl Node {
    const fn empty() -> Self {
        Self {
            data: 0,
            stamp: 0,
            live: false,
        }
    }
}

fn compress_body(p: &mut Comp<'_>, tables: &mut Tables, input: &[u8]) -> Result<(), Errno> {
    if p.ilen < 8 {
        return Ok(());
    }
    let mut last = !read_u64(input, 0);
    let mut repeat = 0u8;
    while p.ilen > 7 {
        let next = read_u64(p.input, p.in_pos);
        load_data(p);
        if next == last {
            repeat = repeat.saturating_add(1);
            if repeat <= REPEAT_BITS_MAX {
                advance_block(p, tables, &mut last, next);
                continue;
            }
        }
        if repeat > 0 {
            add_repeat(p, repeat)?;
            repeat = 0;
            if next == last {
                advance_block(p, tables, &mut last, next);
                continue;
            }
        }
        if next == 0 {
            add_bits(p, u64::from(OP_ZEROS), OP_BITS)?;
        } else {
            process_next(p, tables)?;
        }
        advance_block(p, tables, &mut last, next);
    }
    if repeat > 0 {
        add_repeat(p, repeat)?;
    }
    Ok(())
}

fn advance_block(p: &mut Comp<'_>, tables: &mut Tables, last: &mut u64, next: u64) {
    *last = next;
    update_tables(p, tables);
    p.in_pos += 8;
    p.ilen -= 8;
}

fn finish(p: &mut Comp<'_>, input: &[u8], total: usize) -> Result<usize, Errno> {
    if p.ilen > 0 {
        add_short(p)?;
    }
    add_bits(p, u64::from(OP_END), OP_BITS)?;
    let crc = crc32_be(0, input);
    add_bits(p, u64::from(crc), CRC_BITS)?;
    if p.bit != 0 {
        if p.olen == 0 {
            return Err(Errno::Nospc);
        }
        p.out_pos += 1;
        p.olen -= 1;
        p.bit = 0;
    }
    let used = total - p.olen;
    let pad = (8 - (used % 8)) % 8;
    if pad > p.olen {
        return Err(Errno::Nospc);
    }
    let mut i = 0usize;
    while i < pad {
        p.out[p.out_pos + i] = 0;
        i += 1;
    }
    Ok(used + pad)
}

fn load_data(p: &mut Comp<'_>) {
    p.data8 = read_u64(p.input, p.in_pos);
    p.data4[0] = read_u32(p.input, p.in_pos);
    p.data4[1] = read_u32(p.input, p.in_pos + 4);
    p.data2[0] = read_u16(p.input, p.in_pos);
    p.data2[1] = read_u16(p.input, p.in_pos + 2);
    p.data2[2] = read_u16(p.input, p.in_pos + 4);
    p.data2[3] = read_u16(p.input, p.in_pos + 6);
}

fn process_next(p: &mut Comp<'_>, tables: &Tables) -> Result<(), Errno> {
    p.index8 = INDEX_NOT_CHECKED;
    p.index4 = [INDEX_NOT_CHECKED; 2];
    p.index2 = [INDEX_NOT_CHECKED; 4];
    let mut choice = 0usize;
    while choice < OPS_MAX - 1 {
        if check_template(p, tables, choice) {
            break;
        }
        choice += 1;
    }
    add_template(p, choice)
}

fn check_template(p: &mut Comp<'_>, tables: &Tables, choice: usize) -> bool {
    let templ = COMP_OPS[choice];
    let mut b = 0usize;
    let mut i = 0usize;
    while i < 4 {
        if templ[i] & OP_ACTION_INDEX != 0 {
            let matched = match templ[i] & OP_AMOUNT {
                2 => check_index2(p, tables, b >> 1),
                4 => check_index4(p, tables, b >> 2),
                8 => check_index8(p, tables),
                _ => return false,
            };
            if !matched {
                return false;
            }
        }
        b += usize::from(templ[i] & OP_AMOUNT);
        i += 1;
    }
    true
}

fn check_index8(p: &mut Comp<'_>, tables: &Tables) -> bool {
    if p.index8 == INDEX_NOT_CHECKED {
        p.index8 = find_index(&tables.n8, p.data8);
    }
    p.index8 >= 0
}

fn check_index4(p: &mut Comp<'_>, tables: &Tables, n: usize) -> bool {
    if p.index4[n] == INDEX_NOT_CHECKED {
        p.index4[n] = find_index(&tables.n4, u64::from(p.data4[n]));
    }
    p.index4[n] >= 0
}

fn check_index2(p: &mut Comp<'_>, tables: &Tables, n: usize) -> bool {
    if p.index2[n] == INDEX_NOT_CHECKED {
        p.index2[n] = find_index(&tables.n2, u64::from(p.data2[n]));
    }
    p.index2[n] >= 0
}

fn find_index(nodes: &[Node], data: u64) -> i32 {
    let mut best = -1i32;
    let mut best_gen = 0u32;
    let mut i = 0usize;
    while i < nodes.len() {
        let node = &nodes[i];
        if node.live && node.data == data && (best < 0 || node.stamp >= best_gen) {
            best = i as i32;
            best_gen = node.stamp;
        }
        i += 1;
    }
    best
}

fn update_tables(p: &Comp<'_>, tables: &mut Tables) {
    let pos = p.in_pos as u64;
    let n8 = ((pos >> 3) % (1 << I8_BITS)) as usize;
    let n4 = ((pos >> 2) % (1 << I4_BITS)) as usize;
    let n2 = ((pos >> 1) % (1 << I2_BITS)) as usize;
    replace(&mut tables.n8[n8], p.data8, &mut tables.stamp);
    replace(&mut tables.n4[n4], u64::from(p.data4[0]), &mut tables.stamp);
    replace(
        &mut tables.n4[n4 + 1],
        u64::from(p.data4[1]),
        &mut tables.stamp,
    );
    replace(&mut tables.n2[n2], u64::from(p.data2[0]), &mut tables.stamp);
    replace(
        &mut tables.n2[n2 + 1],
        u64::from(p.data2[1]),
        &mut tables.stamp,
    );
    replace(
        &mut tables.n2[n2 + 2],
        u64::from(p.data2[2]),
        &mut tables.stamp,
    );
    replace(
        &mut tables.n2[n2 + 3],
        u64::from(p.data2[3]),
        &mut tables.stamp,
    );
}

fn replace(node: &mut Node, data: u64, stamp: &mut u32) {
    *stamp = stamp.wrapping_add(1);
    node.data = data;
    node.stamp = *stamp;
    node.live = true;
}

fn add_template(p: &mut Comp<'_>, choice: usize) -> Result<(), Errno> {
    let templ = COMP_OPS[choice];
    add_bits(p, u64::from(templ[4]), OP_BITS)?;
    let mut b = 0usize;
    let mut i = 0usize;
    while i < 4 {
        emit_action(p, templ[i], b)?;
        b += usize::from(templ[i] & OP_AMOUNT);
        i += 1;
    }
    if b != 8 {
        return Err(Errno::Inval);
    }
    Ok(())
}

fn emit_action(p: &mut Comp<'_>, action: u8, b: usize) -> Result<(), Errno> {
    match action & OP_AMOUNT {
        8 => emit_eight(p, action, b),
        4 => emit_four(p, action, b),
        2 => emit_two(p, action, b),
        0 => {
            if b != 8 || action & OP_ACTION_NOOP == 0 {
                Err(Errno::Inval)
            } else {
                Ok(())
            }
        }
        _ => Err(Errno::Inval),
    }
}

fn emit_eight(p: &mut Comp<'_>, action: u8, b: usize) -> Result<(), Errno> {
    if b != 0 {
        return Err(Errno::Inval);
    }
    if action & OP_ACTION_INDEX != 0 {
        add_bits(p, p.index8 as u64, I8_BITS)
    } else if action & OP_ACTION_DATA != 0 {
        add_bits(p, p.data8, 64)
    } else {
        Err(Errno::Inval)
    }
}

fn emit_four(p: &mut Comp<'_>, action: u8, b: usize) -> Result<(), Errno> {
    if b == 2 && action & OP_ACTION_DATA != 0 {
        return add_bits(p, u64::from(read_u32(p.input, p.in_pos + 2)), 32);
    }
    if b != 0 && b != 4 {
        return Err(Errno::Inval);
    }
    if action & OP_ACTION_INDEX != 0 {
        add_bits(p, p.index4[b >> 2] as u64, I4_BITS)
    } else if action & OP_ACTION_DATA != 0 {
        add_bits(p, u64::from(p.data4[b >> 2]), 32)
    } else {
        Err(Errno::Inval)
    }
}

fn emit_two(p: &mut Comp<'_>, action: u8, b: usize) -> Result<(), Errno> {
    if b != 0 && b != 2 && b != 4 && b != 6 {
        return Err(Errno::Inval);
    }
    if action & OP_ACTION_INDEX != 0 {
        add_bits(p, p.index2[b >> 1] as u64, I2_BITS)
    } else if action & OP_ACTION_DATA != 0 {
        add_bits(p, u64::from(p.data2[b >> 1]), 16)
    } else {
        Err(Errno::Inval)
    }
}

fn add_repeat(p: &mut Comp<'_>, mut repeat: u8) -> Result<(), Errno> {
    if repeat == 0 {
        return Err(Errno::Inval);
    }
    repeat -= 1;
    if repeat > REPEAT_BITS_MAX {
        return Err(Errno::Inval);
    }
    add_bits(p, u64::from(OP_REPEAT), OP_BITS)?;
    add_bits(p, u64::from(repeat), REPEAT_BITS)
}

fn add_short(p: &mut Comp<'_>) -> Result<(), Errno> {
    let n = p.ilen;
    if n == 0 || n > usize::from(SHORT_DATA_BITS_MAX) {
        return Err(Errno::Inval);
    }
    add_bits(p, u64::from(OP_SHORT_DATA), OP_BITS)?;
    add_bits(p, n as u64, SHORT_DATA_BITS)?;
    let mut i = 0usize;
    while i < n {
        add_bits(p, u64::from(p.input[p.in_pos + i]), 8)?;
        i += 1;
    }
    p.in_pos += n;
    p.ilen = 0;
    Ok(())
}

fn add_bits(p: &mut Comp<'_>, d: u64, n: u8) -> Result<(), Errno> {
    if n > 64 {
        return Err(Errno::Inval);
    }
    let bits = p.bit + n;
    if bits > 64 {
        return split_add_bits(p, d, n, 32);
    }
    if p.olen < 8 && bits > 32 && bits <= 56 {
        return split_add_bits(p, d, n, 16);
    }
    if p.olen < 4 && bits > 16 && bits <= 24 {
        return split_add_bits(p, d, n, 8);
    }
    let width = usize::from(bits.div_ceil(8));
    if width > p.olen || p.out_pos + write_width(bits) > p.out.len() {
        return Err(Errno::Nospc);
    }
    let shift = (8 - (bits % 8)) % 8;
    let kept = u64::from(p.out[p.out_pos] & BMASK[p.bit as usize]);
    let value = d << shift;
    write_bits(p, bits, kept, value);
    p.bit += n;
    if p.bit > 7 {
        let advance = usize::from(p.bit / 8);
        p.out_pos += advance;
        p.olen -= advance;
        p.bit %= 8;
    }
    Ok(())
}

fn split_add_bits(p: &mut Comp<'_>, d: u64, n: u8, s: u8) -> Result<(), Errno> {
    if n <= s {
        return Err(Errno::Inval);
    }
    add_bits(p, d >> s, n - s)?;
    add_bits(p, d & ((1u64 << s) - 1), s)
}

fn write_width(bits: u8) -> usize {
    if bits <= 8 {
        1
    } else if bits <= 16 {
        2
    } else if bits <= 32 {
        4
    } else {
        8
    }
}

fn write_bits(p: &mut Comp<'_>, bits: u8, kept: u64, value: u64) {
    let out = &mut p.out[p.out_pos..];
    if bits <= 8 {
        out[0] = (kept | value) as u8;
    } else if bits <= 16 {
        let word = ((kept << 8) | value) as u16;
        out[..2].copy_from_slice(&word.to_be_bytes());
    } else if bits <= 24 {
        let word = ((kept << 24) | (value << 8)) as u32;
        out[..4].copy_from_slice(&word.to_be_bytes());
    } else if bits <= 32 {
        let word = ((kept << 24) | value) as u32;
        out[..4].copy_from_slice(&word.to_be_bytes());
    } else if bits <= 40 {
        let word = (kept << 56) | (value << 24);
        out[..8].copy_from_slice(&word.to_be_bytes());
    } else if bits <= 48 {
        let word = (kept << 56) | (value << 16);
        out[..8].copy_from_slice(&word.to_be_bytes());
    } else if bits <= 56 {
        let word = (kept << 56) | (value << 8);
        out[..8].copy_from_slice(&word.to_be_bytes());
    } else {
        let word = (kept << 56) | value;
        out[..8].copy_from_slice(&word.to_be_bytes());
    }
}

fn read_u64(input: &[u8], pos: usize) -> u64 {
    u64::from_be_bytes([
        input[pos],
        input[pos + 1],
        input[pos + 2],
        input[pos + 3],
        input[pos + 4],
        input[pos + 5],
        input[pos + 6],
        input[pos + 7],
    ])
}

fn read_u32(input: &[u8], pos: usize) -> u32 {
    u32::from_be_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
}

fn read_u16(input: &[u8], pos: usize) -> u16 {
    u16::from_be_bytes([input[pos], input[pos + 1]])
}

#[cfg(test)]
#[path = "sw842_compress_tests.rs"]
mod tests;
