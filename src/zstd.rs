// SPDX-License-Identifier: GPL-2.0+ OR BSD-3-Clause
//! Zstandard decompression matching Linux `lib/zstd` and `ZSTD_decompress`.
//!
//! A successful call returns the number of bytes written. Failures return a
//! Linux error code, which `zstd_is_error` recognizes.

use crate::xxhash::xxh64;

const MAGIC: u32 = 0xFD2F_B528;
const MAGIC_SKIPPABLE: u32 = 0x184D_2A50;
const MAGIC_SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;
const BLOCK_MAX: usize = 128 * 1024;
const WINDOW_LOG_MIN: u32 = 10;
const WINDOW_LOG_MAX: u32 = 31;
const FSE_MIN_TABLELOG: u32 = 5;
const HUF_TABLELOG_MAX: u32 = 12;
const MAX_LL: usize = 35;
const MAX_ML: usize = 52;
const MAX_OFF: usize = 31;
const MAX_SEQ: usize = 52;
const HUF_TABLE_SIZE: usize = 1 << HUF_TABLELOG_MAX;

const LL_BITS: [u8; MAX_LL + 1] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const LL_BASE: [u32; MAX_LL + 1] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000,
];
const LL_DEFAULT: [i16; MAX_LL + 1] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const ML_BITS: [u8; MAX_ML + 1] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const ML_BASE: [u32; MAX_ML + 1] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 0x83, 0x103, 0x203,
    0x403, 0x803, 0x1003, 0x2003, 0x4003, 0x8003, 0x10003,
];
const ML_DEFAULT: [i16; MAX_ML + 1] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const OF_BITS: [u8; MAX_OFF + 1] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const OF_BASE: [u32; MAX_OFF + 1] = [
    0, 1, 1, 5, 0xD, 0x1D, 0x3D, 0x7D, 0xFD, 0x1FD, 0x3FD, 0x7FD, 0xFFD, 0x1FFD, 0x3FFD, 0x7FFD,
    0xFFFD, 0x1FFFD, 0x3FFFD, 0x7FFFD, 0xFFFFD, 0x1FFFFD, 0x3FFFFD, 0x7FFFFD, 0xFFFFFD, 0x1FFFFFD,
    0x3FFFFFD, 0x7FFFFFD, 0xFFFFFFD, 0x1FFFFFFD, 0x3FFFFFFD, 0x7FFFFFFD,
];
const OF_DEFAULT: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

/// Linux `ZSTD_isError`.
pub fn zstd_is_error(code: usize) -> bool {
    code > 0usize.wrapping_sub(120)
}

/// Linux `ZSTD_getErrorCode`.
pub fn zstd_get_error_code(code: usize) -> usize {
    if zstd_is_error(code) {
        0usize.wrapping_sub(code)
    } else {
        0
    }
}

/// Linux `ZSTD_decompress`.
pub fn zstd_decompress(dst: &mut [u8], src: &[u8]) -> usize {
    decompress(dst, src, &[]).unwrap_or_else(|e| e)
}

/// Linux `ZSTD_decompress_usingDict`.
pub fn zstd_decompress_using_dict(dst: &mut [u8], src: &[u8], dict: &[u8]) -> usize {
    decompress(dst, src, dict).unwrap_or_else(|e| e)
}

fn err(code: u32) -> usize {
    0usize.wrapping_sub(code as usize)
}

const E_PREFIX: u32 = 10;
const E_FRAME: u32 = 14;
const E_WINDOW: u32 = 16;
const E_CORRUPT: u32 = 20;
const E_CHECKSUM: u32 = 22;
const E_LIT_HEADER: u32 = 24;
const E_DICT_CORRUPT: u32 = 30;
const E_DICT: u32 = 32;
const DICT_MAGIC: u32 = 0xEC30_A437;
const E_TABLELOG: u32 = 44;
const E_MAXSYM: u32 = 48;
const E_DST: u32 = 70;
const E_SRC: u32 = 72;

fn decompress(dst: &mut [u8], src: &[u8], dict: &[u8]) -> Result<usize, usize> {
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let mut frames = 0usize;
    while src.len().saturating_sub(in_pos) >= 4 {
        let magic = read_le32(src, in_pos)?;
        if magic & MAGIC_SKIPPABLE_MASK == MAGIC_SKIPPABLE {
            if src.len() - in_pos < 8 {
                return Err(err(E_SRC));
            }
            let skip = read_le32(src, in_pos + 4)? as usize;
            if src.len() - in_pos < 8 + skip {
                return Err(err(E_SRC));
            }
            in_pos += 8 + skip;
            frames += 1;
            continue;
        }
        out_pos += decompress_frame(dst, out_pos, src, &mut in_pos, dict)?;
        frames += 1;
    }
    if in_pos != src.len() || frames == 0 {
        return Err(err(E_SRC));
    }
    Ok(out_pos)
}

struct FrameHeader {
    header_size: usize,
    window_size: usize,
    content_size: Option<u64>,
    checksum: bool,
    dict_id: u32,
}

fn parse_frame_header(src: &[u8], pos: usize) -> Result<FrameHeader, usize> {
    if src.len().saturating_sub(pos) < 5 {
        return Err(err(E_SRC));
    }
    if read_le32(src, pos)? != MAGIC {
        return Err(err(E_PREFIX));
    }
    let fhd = src[pos + 4];
    if fhd & 0x08 != 0 {
        return Err(err(E_FRAME));
    }
    let dict_code = fhd & 3;
    let checksum = fhd & 0x04 != 0;
    let single = fhd & 0x20 != 0;
    let fcs_id = fhd >> 6;
    let mut cursor = pos + 5;
    let mut window_size = 0usize;
    if !single {
        if cursor >= src.len() {
            return Err(err(E_SRC));
        }
        let wl = src[cursor];
        cursor += 1;
        let window_log = u32::from(wl >> 3) + WINDOW_LOG_MIN;
        if window_log > WINDOW_LOG_MAX {
            return Err(err(E_WINDOW));
        }
        window_size = 1usize << window_log;
        window_size += (window_size >> 3) * usize::from(wl & 7);
    }
    let dict_len = [0usize, 1, 2, 4][dict_code as usize];
    if src.len().saturating_sub(cursor) < dict_len {
        return Err(err(E_SRC));
    }
    let dict_id = match dict_len {
        0 => 0,
        1 => u32::from(src[cursor]),
        2 => u32::from(u16::from_le_bytes([src[cursor], src[cursor + 1]])),
        _ => read_le32(src, cursor)?,
    };
    cursor += dict_len;
    let fcs_len = match fcs_id {
        0 => usize::from(single),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if src.len().saturating_sub(cursor) < fcs_len {
        return Err(err(E_SRC));
    }
    let content_size = if fcs_len == 0 {
        None
    } else {
        let mut value = 0u64;
        for i in 0..fcs_len {
            value |= u64::from(src[cursor + i]) << (8 * i);
        }
        if fcs_id == 1 {
            value += 256;
        }
        Some(value)
    };
    cursor += fcs_len;
    if single {
        window_size = content_size.unwrap_or(0) as usize;
    }
    Ok(FrameHeader {
        header_size: cursor - pos,
        window_size,
        content_size,
        checksum,
        dict_id,
    })
}

#[derive(Clone, Copy)]
struct SeqCell {
    next_state: u16,
    nb_bits: u8,
    add_bits: u8,
    base: u32,
}

struct SeqTable {
    table_log: u32,
    cells: [SeqCell; 512],
    ready: bool,
}

impl SeqTable {
    fn empty() -> Self {
        const EMPTY: SeqCell = SeqCell {
            next_state: 0,
            nb_bits: 0,
            add_bits: 0,
            base: 0,
        };
        Self {
            table_log: 0,
            cells: [EMPTY; 512],
            ready: false,
        }
    }
}

struct HufTable {
    table_log: u32,
    symbol: [u8; HUF_TABLE_SIZE],
    bits: [u8; HUF_TABLE_SIZE],
    ready: bool,
}

impl HufTable {
    fn empty() -> Self {
        Self {
            table_log: 0,
            symbol: [0; HUF_TABLE_SIZE],
            bits: [0; HUF_TABLE_SIZE],
            ready: false,
        }
    }
}

struct BlockState {
    ll: SeqTable,
    of: SeqTable,
    ml: SeqTable,
    huf: HufTable,
    rep: [u32; 3],
}

impl BlockState {
    fn new() -> Self {
        Self {
            ll: SeqTable::empty(),
            of: SeqTable::empty(),
            ml: SeqTable::empty(),
            huf: HufTable::empty(),
            rep: [1, 4, 8],
        }
    }
}

fn decompress_frame(
    dst: &mut [u8],
    out_start: usize,
    src: &[u8],
    in_pos: &mut usize,
    dict: &[u8],
) -> Result<usize, usize> {
    let header = parse_frame_header(src, *in_pos)?;
    let mut state = BlockState::new();
    let dict_content = load_dictionary(dict, &mut state)?;
    if header.dict_id != 0 && header.dict_id != dict_id(dict) {
        return Err(err(E_DICT));
    }
    *in_pos += header.header_size;
    let mut out_pos = out_start;
    loop {
        if src.len().saturating_sub(*in_pos) < 3 {
            return Err(err(E_SRC));
        }
        let bh = u32::from(src[*in_pos])
            | (u32::from(src[*in_pos + 1]) << 8)
            | (u32::from(src[*in_pos + 2]) << 16);
        *in_pos += 3;
        let last = bh & 1 != 0;
        let kind = (bh >> 1) & 3;
        let size = (bh >> 3) as usize;
        let block_max = header.window_size.min(BLOCK_MAX);
        let written = match kind {
            0 => {
                if size > block_max {
                    return Err(err(E_CORRUPT));
                }
                if src.len().saturating_sub(*in_pos) < size {
                    return Err(err(E_SRC));
                }
                if dst.len().saturating_sub(out_pos) < size {
                    return Err(err(E_DST));
                }
                dst[out_pos..out_pos + size].copy_from_slice(&src[*in_pos..*in_pos + size]);
                *in_pos += size;
                out_pos += size;
                size
            }
            1 => {
                if src.len().saturating_sub(*in_pos) < 1 {
                    return Err(err(E_SRC));
                }
                if size > block_max {
                    return Err(err(E_CORRUPT));
                }
                if dst.len().saturating_sub(out_pos) < size {
                    return Err(err(E_DST));
                }
                dst[out_pos..out_pos + size].fill(src[*in_pos]);
                *in_pos += 1;
                out_pos += size;
                size
            }
            2 => {
                if size > block_max {
                    return Err(err(E_CORRUPT));
                }
                if src.len().saturating_sub(*in_pos) < size {
                    return Err(err(E_SRC));
                }
                let block = &src[*in_pos..*in_pos + size];
                *in_pos += size;
                decompress_compressed_block(
                    dst,
                    out_start,
                    &mut out_pos,
                    block,
                    BlockLimits {
                        block_max,
                        window_size: header.window_size,
                        dict: dict_content,
                    },
                    &mut state,
                )?
            }
            _ => return Err(err(E_CORRUPT)),
        };
        let _ = written;
        if last {
            break;
        }
    }
    let produced = out_pos - out_start;
    if let Some(expected) = header.content_size
        && produced as u64 != expected
    {
        return Err(err(E_CORRUPT));
    }
    if header.checksum {
        if src.len().saturating_sub(*in_pos) < 4 {
            return Err(err(E_CHECKSUM));
        }
        let expect = read_le32(src, *in_pos)?;
        let got = xxh64(&dst[out_start..out_pos], 0) as u32;
        if expect != got {
            return Err(err(E_CHECKSUM));
        }
        *in_pos += 4;
    }
    Ok(produced)
}

struct BlockLimits<'a> {
    block_max: usize,
    window_size: usize,
    dict: &'a [u8],
}

fn decompress_compressed_block(
    dst: &mut [u8],
    frame_start: usize,
    out_pos: &mut usize,
    block: &[u8],
    limits: BlockLimits<'_>,
    state: &mut BlockState,
) -> Result<usize, usize> {
    if block.len() < 2 {
        return Err(err(E_CORRUPT));
    }
    let mut literals = [0u8; BLOCK_MAX];
    let (lit_len, lit_used) =
        decode_literals(block, limits.block_max, &mut literals, &mut state.huf)?;
    let seq = &block[lit_used..];
    let block_start = *out_pos;
    let mut sink = SeqSink {
        dst,
        frame_start,
        block_start,
        out_pos,
        block_max: limits.block_max,
        window_size: limits.window_size,
        dict: limits.dict,
    };
    execute_sequences(&mut sink, &literals[..lit_len], seq, state)?;
    Ok(*out_pos - block_start)
}

fn decode_literals(
    block: &[u8],
    block_max: usize,
    out: &mut [u8],
    huf: &mut HufTable,
) -> Result<(usize, usize), usize> {
    let kind = block[0] & 3;
    match kind {
        0 | 1 => {
            let (header, lit_len) = raw_rle_lit_header(block)?;
            if lit_len > block_max {
                return Err(err(E_CORRUPT));
            }
            if kind == 0 {
                if block.len() < header + lit_len {
                    return Err(err(E_CORRUPT));
                }
                out[..lit_len].copy_from_slice(&block[header..header + lit_len]);
                Ok((lit_len, header + lit_len))
            } else {
                if block.len() < header + 1 {
                    return Err(err(E_CORRUPT));
                }
                out[..lit_len].fill(block[header]);
                Ok((lit_len, header + 1))
            }
        }
        2 | 3 => {
            let (header, lit_len, lit_csize, single) = compressed_lit_header(block)?;
            if lit_len > block_max || header + lit_csize > block.len() {
                return Err(err(E_CORRUPT));
            }
            let payload = &block[header..header + lit_csize];
            if kind == 2 {
                let used = huf_read_table(payload, huf)?;
                huf_decode(&payload[used..], lit_len, single, huf, out)?;
            } else {
                if !huf.ready {
                    return Err(err(E_CORRUPT));
                }
                huf_decode(payload, lit_len, single, huf, out)?;
            }
            Ok((lit_len, header + lit_csize))
        }
        _ => Err(err(E_CORRUPT)),
    }
}

fn raw_rle_lit_header(block: &[u8]) -> Result<(usize, usize), usize> {
    let fmt = (block[0] >> 2) & 3;
    match fmt {
        0 | 2 => Ok((1, usize::from(block[0] >> 3))),
        1 => {
            if block.len() < 2 {
                return Err(err(E_CORRUPT));
            }
            let value = u16::from_le_bytes([block[0], block[1]]);
            Ok((2, usize::from(value >> 4)))
        }
        _ => {
            if block.len() < 3 {
                return Err(err(E_CORRUPT));
            }
            let value =
                u32::from(block[0]) | (u32::from(block[1]) << 8) | (u32::from(block[2]) << 16);
            Ok((3, (value >> 4) as usize))
        }
    }
}

fn compressed_lit_header(block: &[u8]) -> Result<(usize, usize, usize, bool), usize> {
    if block.len() < 3 {
        return Err(err(E_CORRUPT));
    }
    let fmt = (block[0] >> 2) & 3;
    let word = u32::from(block[0])
        | (u32::from(block[1]) << 8)
        | (u32::from(block[2]) << 16)
        | (u32::from(*block.get(3).unwrap_or(&0)) << 24);
    match fmt {
        0 | 1 => Ok((
            3,
            ((word >> 4) & 0x3FF) as usize,
            ((word >> 14) & 0x3FF) as usize,
            fmt == 0,
        )),
        2 => {
            if block.len() < 4 {
                return Err(err(E_CORRUPT));
            }
            Ok((
                4,
                ((word >> 4) & 0x3FFF) as usize,
                (word >> 18) as usize,
                false,
            ))
        }
        _ => {
            if block.len() < 5 {
                return Err(err(E_CORRUPT));
            }
            Ok((
                5,
                ((word >> 4) & 0x3FFFF) as usize,
                ((word >> 22) + (u32::from(block[4]) << 10)) as usize,
                false,
            ))
        }
    }
}

struct SeqSink<'a> {
    dst: &'a mut [u8],
    frame_start: usize,
    block_start: usize,
    out_pos: &'a mut usize,
    block_max: usize,
    window_size: usize,
    dict: &'a [u8],
}

fn execute_sequences(
    sink: &mut SeqSink<'_>,
    literals: &[u8],
    seq: &[u8],
    state: &mut BlockState,
) -> Result<(), usize> {
    if seq.is_empty() {
        return Err(err(E_CORRUPT));
    }
    let (nb_seq, mut cursor) = read_seq_count(seq)?;
    if nb_seq == 0 {
        if cursor != seq.len() {
            return Err(err(E_CORRUPT));
        }
        return copy_literals_out(
            sink.dst,
            sink.block_start,
            sink.out_pos,
            literals,
            sink.block_max,
        );
    }
    if cursor >= seq.len() || seq[cursor] & 3 != 0 {
        return Err(err(E_CORRUPT));
    }
    let modes = seq[cursor];
    cursor += 1;
    cursor += build_seq_table(
        &mut state.ll,
        (modes >> 6) & 3,
        &SeqSpec {
            default_norm: &LL_DEFAULT,
            default_log: 6,
            base: &LL_BASE,
            bits: &LL_BITS,
            max_symbol: MAX_LL,
            max_log: 9,
        },
        &seq[cursor..],
    )?;
    cursor += build_seq_table(
        &mut state.of,
        (modes >> 4) & 3,
        &SeqSpec {
            default_norm: &OF_DEFAULT,
            default_log: 5,
            base: &OF_BASE,
            bits: &OF_BITS,
            max_symbol: MAX_OFF,
            max_log: 8,
        },
        &seq[cursor..],
    )?;
    cursor += build_seq_table(
        &mut state.ml,
        (modes >> 2) & 3,
        &SeqSpec {
            default_norm: &ML_DEFAULT,
            default_log: 6,
            base: &ML_BASE,
            bits: &ML_BITS,
            max_symbol: MAX_ML,
            max_log: 9,
        },
        &seq[cursor..],
    )?;
    let mut bits = RevBits::new(&seq[cursor..])?;
    let mut ll_state = bits.read(state.ll.table_log)? as usize;
    let mut of_state = bits.read(state.of.table_log)? as usize;
    let mut ml_state = bits.read(state.ml.table_log)? as usize;
    let mut lit_pos = 0usize;
    let mut rep = state.rep;
    let mut seq_i = 0usize;
    while seq_i < nb_seq {
        let ll = state.ll.cells[ll_state];
        let of = state.of.cells[of_state];
        let ml = state.ml.cells[ml_state];
        let mut offset = of.base as usize;
        if of.add_bits > 1 {
            offset += bits.read(u32::from(of.add_bits))? as usize;
            rep[2] = rep[1];
            rep[1] = rep[0];
            rep[0] = offset as u32;
        } else {
            let ll0 = ll.base == 0;
            if of.add_bits == 0 {
                offset = rep[usize::from(ll0)] as usize;
                rep[1] = rep[usize::from(!ll0)];
                rep[0] = offset as u32;
            } else {
                offset = of.base as usize + usize::from(ll0) + bits.read(1)? as usize;
                let mut temp = if offset == 3 {
                    rep[0].wrapping_sub(1)
                } else {
                    rep[offset]
                };
                if temp == 0 {
                    temp = temp.wrapping_sub(1);
                }
                if offset != 1 {
                    rep[2] = rep[1];
                }
                rep[1] = rep[0];
                rep[0] = temp;
                offset = temp as usize;
            }
        }
        let mut match_len = ml.base as usize;
        if ml.add_bits > 0 {
            match_len += bits.read(u32::from(ml.add_bits))? as usize;
        }
        let mut lit_len = ll.base as usize;
        if ll.add_bits > 0 {
            lit_len += bits.read(u32::from(ll.add_bits))? as usize;
        }
        if seq_i + 1 != nb_seq {
            ll_state = ll.next_state as usize + bits.read(u32::from(ll.nb_bits))? as usize;
            ml_state = ml.next_state as usize + bits.read(u32::from(ml.nb_bits))? as usize;
            of_state = of.next_state as usize + bits.read(u32::from(of.nb_bits))? as usize;
        }
        copy_match(sink, literals, &mut lit_pos, lit_len, match_len, offset)?;
        seq_i += 1;
    }
    if !bits.finished() {
        return Err(err(E_CORRUPT));
    }
    state.rep = rep;
    copy_literals_out(
        sink.dst,
        sink.block_start,
        sink.out_pos,
        &literals[lit_pos..],
        sink.block_max,
    )
}

fn copy_literals_out(
    dst: &mut [u8],
    block_start: usize,
    out_pos: &mut usize,
    literals: &[u8],
    block_max: usize,
) -> Result<(), usize> {
    let block_out = (*out_pos - block_start)
        .checked_add(literals.len())
        .ok_or_else(|| err(E_CORRUPT))?;
    if literals.len() > block_max || block_out > block_max {
        return Err(err(E_CORRUPT));
    }
    if dst.len().saturating_sub(*out_pos) < literals.len() {
        return Err(err(E_DST));
    }
    dst[*out_pos..*out_pos + literals.len()].copy_from_slice(literals);
    *out_pos += literals.len();
    Ok(())
}

fn copy_match(
    sink: &mut SeqSink<'_>,
    literals: &[u8],
    lit_pos: &mut usize,
    lit_len: usize,
    match_len: usize,
    offset: usize,
) -> Result<(), usize> {
    if lit_len > literals.len().saturating_sub(*lit_pos) {
        return Err(err(E_CORRUPT));
    }
    let seq_len = lit_len
        .checked_add(match_len)
        .ok_or_else(|| err(E_CORRUPT))?;
    let block_out = (*sink.out_pos - sink.block_start)
        .checked_add(seq_len)
        .ok_or_else(|| err(E_CORRUPT))?;
    if block_out > sink.block_max || seq_len > sink.block_max {
        return Err(err(E_CORRUPT));
    }
    if sink.dst.len().saturating_sub(*sink.out_pos) < seq_len {
        return Err(err(E_DST));
    }
    let out = *sink.out_pos;
    sink.dst[out..out + lit_len].copy_from_slice(&literals[*lit_pos..*lit_pos + lit_len]);
    *sink.out_pos += lit_len;
    *lit_pos += lit_len;
    let produced = *sink.out_pos - sink.frame_start;
    let dict_active = !sink.dict.is_empty() && produced < sink.window_size;
    let max_offset = if dict_active {
        produced
            .checked_add(sink.dict.len())
            .ok_or_else(|| err(E_CORRUPT))?
            .min(sink.window_size.saturating_add(sink.dict.len()))
    } else if sink.window_size != 0 {
        produced.min(sink.window_size)
    } else {
        produced
    };
    if offset == 0 || offset > max_offset {
        return Err(err(E_CORRUPT));
    }
    for _ in 0..match_len {
        let pos = *sink.out_pos;
        let produced_now = pos - sink.frame_start;
        let byte = if offset <= produced_now {
            sink.dst[pos - offset]
        } else {
            let back = offset - produced_now;
            if back > sink.dict.len() {
                return Err(err(E_CORRUPT));
            }
            sink.dict[sink.dict.len() - back]
        };
        sink.dst[pos] = byte;
        *sink.out_pos += 1;
    }
    Ok(())
}

fn dict_id(dict: &[u8]) -> u32 {
    if dict.len() < 8 {
        return 0;
    }
    let magic = u32::from_le_bytes([dict[0], dict[1], dict[2], dict[3]]);
    if magic != DICT_MAGIC {
        return 0;
    }
    u32::from_le_bytes([dict[4], dict[5], dict[6], dict[7]])
}

fn load_dictionary<'a>(dict: &'a [u8], state: &mut BlockState) -> Result<&'a [u8], usize> {
    let formatted =
        dict.len() >= 8 && u32::from_le_bytes([dict[0], dict[1], dict[2], dict[3]]) == DICT_MAGIC;
    if !formatted {
        return Ok(dict);
    }
    if dict.len() <= 8 {
        return Err(err(E_DICT_CORRUPT));
    }
    let mut cursor = 8usize;
    cursor += huf_read_table(&dict[cursor..], &mut state.huf).map_err(|_| err(E_DICT_CORRUPT))?;
    cursor += load_dict_fse(
        &mut state.of,
        &OF_BASE,
        &OF_BITS,
        MAX_OFF,
        8,
        &dict[cursor..],
    )
    .map_err(|_| err(E_DICT_CORRUPT))?;
    cursor += load_dict_fse(
        &mut state.ml,
        &ML_BASE,
        &ML_BITS,
        MAX_ML,
        9,
        &dict[cursor..],
    )
    .map_err(|_| err(E_DICT_CORRUPT))?;
    cursor += load_dict_fse(
        &mut state.ll,
        &LL_BASE,
        &LL_BITS,
        MAX_LL,
        9,
        &dict[cursor..],
    )
    .map_err(|_| err(E_DICT_CORRUPT))?;
    if dict.len().saturating_sub(cursor) < 12 {
        return Err(err(E_DICT_CORRUPT));
    }
    let content = &dict[cursor + 12..];
    for slot in &mut state.rep {
        let rep = read_le32(dict, cursor).map_err(|_| err(E_DICT_CORRUPT))?;
        if rep == 0 || rep as usize > content.len() {
            return Err(err(E_DICT_CORRUPT));
        }
        *slot = rep;
        cursor += 4;
    }
    Ok(content)
}

fn load_dict_fse(
    table: &mut SeqTable,
    base: &[u32],
    bits: &[u8],
    max_symbol: usize,
    max_log: u32,
    src: &[u8],
) -> Result<usize, usize> {
    let mut norm = [0i16; MAX_SEQ + 1];
    let mut max_sv = max_symbol;
    let mut table_log = 0u32;
    let used = fse_read_ncount(&mut norm, &mut max_sv, &mut table_log, src)
        .map_err(|_| err(E_DICT_CORRUPT))?;
    if table_log > max_log {
        return Err(err(E_DICT_CORRUPT));
    }
    fill_seq_table(table, &norm[..=max_sv], table_log, base, bits)
        .map_err(|_| err(E_DICT_CORRUPT))?;
    Ok(used)
}

fn read_seq_count(seq: &[u8]) -> Result<(usize, usize), usize> {
    let first = seq[0];
    if first < 128 {
        Ok((usize::from(first), 1))
    } else if first < 255 {
        if seq.len() < 2 {
            return Err(err(E_SRC));
        }
        Ok((((usize::from(first) - 128) << 8) + usize::from(seq[1]), 2))
    } else {
        if seq.len() < 3 {
            return Err(err(E_SRC));
        }
        Ok((
            usize::from(u16::from_le_bytes([seq[1], seq[2]])) + 0x7F00,
            3,
        ))
    }
}

struct SeqSpec<'a> {
    default_norm: &'a [i16],
    default_log: u32,
    base: &'a [u32],
    bits: &'a [u8],
    max_symbol: usize,
    max_log: u32,
}

fn build_seq_table(
    table: &mut SeqTable,
    mode: u8,
    spec: &SeqSpec<'_>,
    src: &[u8],
) -> Result<usize, usize> {
    match mode {
        0 => {
            fill_seq_table(
                table,
                spec.default_norm,
                spec.default_log,
                spec.base,
                spec.bits,
            )?;
            Ok(0)
        }
        1 => {
            if src.is_empty() {
                return Err(err(E_SRC));
            }
            let symbol = usize::from(src[0]);
            if symbol > spec.max_symbol {
                return Err(err(E_CORRUPT));
            }
            table.table_log = 0;
            table.cells[0] = SeqCell {
                next_state: 0,
                nb_bits: 0,
                add_bits: spec.bits[symbol],
                base: spec.base[symbol],
            };
            table.ready = true;
            Ok(1)
        }
        2 => {
            let mut norm = [0i16; MAX_SEQ + 1];
            let mut max_sv = spec.max_symbol;
            let mut table_log = 0u32;
            let used = fse_read_ncount(&mut norm, &mut max_sv, &mut table_log, src)?;
            if table_log > spec.max_log {
                return Err(err(E_CORRUPT));
            }
            fill_seq_table(table, &norm[..=max_sv], table_log, spec.base, spec.bits)?;
            Ok(used)
        }
        3 => {
            if !table.ready {
                return Err(err(E_CORRUPT));
            }
            Ok(0)
        }
        _ => Err(err(E_CORRUPT)),
    }
}

fn fill_seq_table(
    table: &mut SeqTable,
    norm: &[i16],
    table_log: u32,
    base: &[u32],
    bits: &[u8],
) -> Result<(), usize> {
    if table_log == 0
        || table_log > 9
        || norm.len() > 256
        || norm.len() > base.len()
        || norm.len() > bits.len()
    {
        return Err(err(E_CORRUPT));
    }
    let table_size = 1usize << table_log;
    let mut symbols = [0u8; 512];
    spread_symbols(norm, table_log, &mut symbols[..table_size])?;
    let mut next = [0u16; 256];
    for (symbol, count) in norm.iter().enumerate() {
        next[symbol] = if *count == -1 { 1 } else { *count as u16 };
    }
    for (u, &sym) in symbols[..table_size].iter().enumerate() {
        let symbol = usize::from(sym);
        if symbol >= norm.len() {
            return Err(err(E_CORRUPT));
        }
        let next_state = next[symbol];
        next[symbol] = next[symbol].saturating_add(1);
        let nb_bits = table_log - highbit32(u32::from(next_state));
        table.cells[u] = SeqCell {
            next_state: ((u32::from(next_state) << nb_bits) - table_size as u32) as u16,
            nb_bits: nb_bits as u8,
            add_bits: bits[symbol],
            base: base[symbol],
        };
    }
    table.table_log = table_log;
    table.ready = true;
    Ok(())
}

fn spread_symbols(norm: &[i16], table_log: u32, out: &mut [u8]) -> Result<(), usize> {
    let table_size = 1usize << table_log;
    let mut high = table_size - 1;
    for (symbol, count) in norm.iter().enumerate() {
        if *count == -1 {
            if high >= table_size {
                return Err(err(E_CORRUPT));
            }
            out[high] = symbol as u8;
            if high == 0 {
                high = table_size;
            } else {
                high -= 1;
            }
        }
    }
    let step = (table_size >> 1) + (table_size >> 3) + 3;
    let mask = table_size - 1;
    let mut position = 0usize;
    for (symbol, count) in norm.iter().enumerate() {
        if *count <= 0 {
            continue;
        }
        let mut i = 0i16;
        while i < *count {
            out[position] = symbol as u8;
            position = (position + step) & mask;
            while position > high {
                position = (position + step) & mask;
            }
            i += 1;
        }
    }
    if position != 0 {
        return Err(err(E_CORRUPT));
    }
    Ok(())
}

fn fse_read_ncount(
    norm: &mut [i16],
    max_sv: &mut usize,
    table_log: &mut u32,
    src: &[u8],
) -> Result<usize, usize> {
    let mut padded = [0u8; 8];
    let input = if src.len() < 8 {
        if src.is_empty() {
            return Err(err(E_SRC));
        }
        padded[..src.len()].copy_from_slice(src);
        &padded[..]
    } else {
        src
    };
    let mut bits = FwdBits::new(input);
    let log = bits.read(4)? + FSE_MIN_TABLELOG;
    if log > 15 {
        return Err(err(E_TABLELOG));
    }
    *table_log = log;
    let mut remaining = (1i32 << log) + 1;
    let mut threshold = 1i32 << log;
    let mut nb_bits = log + 1;
    let mut symbol = 0usize;
    let mut previous0 = false;
    let max_sv1 = *max_sv + 1;
    let clear = max_sv1.min(norm.len());
    norm[..clear].fill(0);
    while remaining > 1 && symbol < max_sv1 {
        if previous0 {
            let mut repeats = 0usize;
            loop {
                let code = bits.read(2)?;
                if code != 3 {
                    repeats += code as usize;
                    break;
                }
                repeats += 3;
                if symbol + repeats >= max_sv1 + 3 {
                    break;
                }
            }
            symbol += repeats;
            if symbol >= max_sv1 {
                break;
            }
        }
        let max = (2 * threshold - 1) - remaining;
        let low = bits.peek(nb_bits - 1)?;
        let count = if (low as i32) < max {
            bits.read(nb_bits - 1)?;
            low as i32
        } else {
            let wide = bits.read(nb_bits)? as i32;
            if wide >= threshold { wide - max } else { wide }
        };
        let count = count - 1;
        if count >= 0 {
            remaining -= count;
        } else {
            remaining += count;
        }
        if symbol >= norm.len() {
            return Err(err(E_MAXSYM));
        }
        norm[symbol] = count as i16;
        previous0 = count == 0;
        symbol += 1;
        if remaining < threshold {
            if remaining <= 1 {
                break;
            }
            nb_bits = highbit32(remaining as u32) + 1;
            threshold = 1 << (nb_bits - 1);
        }
    }
    if remaining != 1 || symbol == 0 || symbol > max_sv1 {
        return Err(err(E_CORRUPT));
    }
    *max_sv = symbol - 1;
    let used = bits.bytes_used();
    if src.len() < 8 && used > src.len() {
        return Err(err(E_CORRUPT));
    }
    Ok(used)
}

fn huf_read_table(src: &[u8], huf: &mut HufTable) -> Result<usize, usize> {
    let mut weights = [0u8; 256];
    let (used, nb_symbols, table_log) = huf_read_stats(src, &mut weights)?;
    if table_log > HUF_TABLELOG_MAX {
        return Err(err(E_TABLELOG));
    }
    build_huf_table(huf, &weights[..nb_symbols], table_log)?;
    Ok(used)
}

fn huf_read_stats(src: &[u8], weights: &mut [u8]) -> Result<(usize, usize, u32), usize> {
    if src.is_empty() {
        return Err(err(E_SRC));
    }
    let header = src[0];
    let (used, count) = if header >= 128 {
        let count = usize::from(header - 127);
        let bytes = count.div_ceil(2);
        if src.len() < 1 + bytes || count >= weights.len() {
            return Err(err(E_CORRUPT));
        }
        let mut n = 0usize;
        while n < count {
            weights[n] = src[1 + n / 2] >> 4;
            if n + 1 < count {
                weights[n + 1] = src[1 + n / 2] & 15;
            }
            n += 2;
        }
        (1 + bytes, count)
    } else {
        let size = usize::from(header);
        if src.len() < 1 + size {
            return Err(err(E_SRC));
        }
        let mut norm = [0i16; 256];
        let mut max_sv = 255usize;
        let mut table_log = 0u32;
        let ncount = fse_read_ncount(&mut norm, &mut max_sv, &mut table_log, &src[1..1 + size])?;
        if ncount > size || table_log > 6 || max_sv > HUF_TABLELOG_MAX as usize {
            return Err(err(E_CORRUPT));
        }
        let max_decoded = weights.len().saturating_sub(1);
        let decoded = fse_decode_weights(
            &src[1 + ncount..1 + size],
            &norm[..=max_sv],
            table_log,
            &mut weights[..max_decoded],
        )?;
        (1 + size, decoded)
    };
    if count >= weights.len() {
        return Err(err(E_CORRUPT));
    }
    let mut rank = [0u32; 13];
    let mut total = 0u32;
    for &w in &weights[..count] {
        if u32::from(w) > HUF_TABLELOG_MAX {
            return Err(err(E_CORRUPT));
        }
        rank[w as usize] += 1;
        total += (1u32 << w) >> 1;
    }
    if total == 0 {
        return Err(err(E_CORRUPT));
    }
    let table_log = highbit32(total) + 1;
    if table_log > HUF_TABLELOG_MAX {
        return Err(err(E_CORRUPT));
    }
    let rest = (1u32 << table_log) - total;
    if rest == 0 || rest & (rest - 1) != 0 {
        return Err(err(E_CORRUPT));
    }
    let last_weight = highbit32(rest) + 1;
    if last_weight > HUF_TABLELOG_MAX {
        return Err(err(E_CORRUPT));
    }
    weights[count] = last_weight as u8;
    rank[last_weight as usize] += 1;
    if rank[1] < 2 || rank[1] & 1 != 0 {
        return Err(err(E_CORRUPT));
    }
    Ok((used, count + 1, table_log))
}

fn fse_decode_weights(
    src: &[u8],
    norm: &[i16],
    table_log: u32,
    out: &mut [u8],
) -> Result<usize, usize> {
    let mut table = SeqTable::empty();
    let mut bases = [0u32; 256];
    for (i, b) in bases.iter_mut().enumerate() {
        *b = i as u32;
    }
    fill_seq_table(&mut table, norm, table_log, &bases, &[0u8; 256])?;
    let mut bits_in = RevBits::new(src)?;
    let mut s1 = bits_in.read(table_log)? as usize;
    let mut s2 = bits_in.read(table_log)? as usize;
    let mut n = 0usize;
    loop {
        if n + 2 > out.len() {
            return Err(err(E_CORRUPT));
        }
        let c1 = table.cells[s1];
        out[n] = c1.base as u8;
        n += 1;
        let add = bits_in.read_or_overflow(u32::from(c1.nb_bits));
        s1 = c1.next_state as usize + add as usize;
        if bits_in.overflowed {
            if n >= out.len() {
                return Err(err(E_CORRUPT));
            }
            out[n] = table.cells[s2].base as u8;
            n += 1;
            break;
        }
        let c2 = table.cells[s2];
        out[n] = c2.base as u8;
        n += 1;
        let add = bits_in.read_or_overflow(u32::from(c2.nb_bits));
        s2 = c2.next_state as usize + add as usize;
        if bits_in.overflowed {
            if n >= out.len() {
                return Err(err(E_CORRUPT));
            }
            out[n] = table.cells[s1].base as u8;
            n += 1;
            break;
        }
    }
    Ok(n)
}

fn build_huf_table(huf: &mut HufTable, weights: &[u8], table_log: u32) -> Result<(), usize> {
    let mut rank = [0u32; 13];
    for weight in weights {
        rank[*weight as usize] += 1;
    }
    let mut symbols = [0u8; 256];
    let mut start = [0u32; 13];
    let mut next = 0u32;
    let mut w = 0usize;
    while w <= table_log as usize {
        start[w] = next;
        next += rank[w];
        w += 1;
    }
    for (symbol, weight) in weights.iter().enumerate() {
        let slot = start[*weight as usize] as usize;
        symbols[slot] = symbol as u8;
        start[*weight as usize] += 1;
    }
    let table_size = 1usize << table_log;
    let mut cursor = 0usize;
    let mut weight = 1u32;
    let mut symbol_index = rank[0] as usize;
    while weight <= table_log {
        let count = rank[weight as usize] as usize;
        let length = 1usize << (weight - 1);
        let nb_bits = table_log + 1 - weight;
        for s in 0..count {
            let symbol = symbols[symbol_index + s];
            for u in 0..length {
                if cursor + u >= table_size {
                    return Err(err(E_CORRUPT));
                }
                huf.symbol[cursor + u] = symbol;
                huf.bits[cursor + u] = nb_bits as u8;
            }
            cursor += length;
        }
        symbol_index += count;
        weight += 1;
    }
    if cursor != table_size {
        return Err(err(E_CORRUPT));
    }
    huf.table_log = table_log;
    huf.ready = true;
    Ok(())
}

fn huf_decode(
    src: &[u8],
    lit_len: usize,
    single: bool,
    huf: &HufTable,
    out: &mut [u8],
) -> Result<(), usize> {
    if single {
        if lit_len < 1 {
            return Err(err(E_LIT_HEADER));
        }
        huf_decode_stream(src, lit_len, huf, out)
    } else {
        if src.len() < 10 || lit_len < 6 {
            return Err(err(E_CORRUPT));
        }
        let len1 = usize::from(u16::from_le_bytes([src[0], src[1]]));
        let len2 = usize::from(u16::from_le_bytes([src[2], src[3]]));
        let len3 = usize::from(u16::from_le_bytes([src[4], src[5]]));
        if len1 + len2 + len3 + 6 > src.len() {
            return Err(err(E_CORRUPT));
        }
        let len4 = src.len() - 6 - len1 - len2 - len3;
        let seg = lit_len.div_ceil(4);
        if seg * 3 >= lit_len {
            return Err(err(E_CORRUPT));
        }
        huf_decode_stream(&src[6..6 + len1], seg, huf, &mut out[..seg])?;
        huf_decode_stream(
            &src[6 + len1..6 + len1 + len2],
            seg,
            huf,
            &mut out[seg..seg * 2],
        )?;
        huf_decode_stream(
            &src[6 + len1 + len2..6 + len1 + len2 + len3],
            seg,
            huf,
            &mut out[seg * 2..seg * 3],
        )?;
        huf_decode_stream(
            &src[6 + len1 + len2 + len3..6 + len1 + len2 + len3 + len4],
            lit_len - seg * 3,
            huf,
            &mut out[seg * 3..lit_len],
        )
    }
}

fn huf_decode_stream(
    src: &[u8],
    lit_len: usize,
    huf: &HufTable,
    out: &mut [u8],
) -> Result<(), usize> {
    let mut bits = RevBits::new(src)?;
    let mut n = 0usize;
    while n < lit_len {
        let avail = bits.remaining() as u32;
        if avail == 0 {
            return Err(err(E_CORRUPT));
        }
        let take = avail.min(huf.table_log);
        let look = (bits.peek(take)? as usize) << (huf.table_log - take);
        let nb = huf.bits[look];
        if nb == 0 || u32::from(nb) > take {
            return Err(err(E_CORRUPT));
        }
        bits.read(u32::from(nb))?;
        out[n] = huf.symbol[look];
        n += 1;
    }
    if !bits.finished() {
        return Err(err(E_CORRUPT));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct RevBits<'a> {
    src: &'a [u8],
    consumed: usize,
    overflowed: bool,
}

impl<'a> RevBits<'a> {
    fn new(src: &'a [u8]) -> Result<Self, usize> {
        if src.is_empty() || src[src.len() - 1] == 0 {
            return Err(err(E_CORRUPT));
        }
        Ok(Self {
            src,
            consumed: src[src.len() - 1].leading_zeros() as usize + 1,
            overflowed: false,
        })
    }

    fn read(&mut self, n: u32) -> Result<u32, usize> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 {
            return Err(err(E_CORRUPT));
        }
        let mut value = 0u32;
        for _ in 0..n {
            value = (value << 1) | u32::from(self.next_bit()?);
        }
        Ok(value)
    }

    fn peek(&self, n: u32) -> Result<u32, usize> {
        let mut copy = *self;
        copy.read(n)
    }

    fn read_or_overflow(&mut self, n: u32) -> u32 {
        match self.read(n) {
            Ok(value) => value,
            Err(_) => {
                self.overflowed = true;
                0
            }
        }
    }

    fn next_bit(&mut self) -> Result<u8, usize> {
        let total = self.src.len() * 8;
        if self.consumed >= total {
            return Err(err(E_CORRUPT));
        }
        let from_end = self.consumed;
        let byte = self.src[self.src.len() - 1 - from_end / 8];
        let bit = (byte >> (7 - (from_end % 8))) & 1;
        self.consumed += 1;
        Ok(bit)
    }

    fn finished(&self) -> bool {
        self.consumed == self.src.len() * 8
    }

    fn remaining(&self) -> usize {
        (self.src.len() * 8).saturating_sub(self.consumed)
    }
}

struct FwdBits<'a> {
    src: &'a [u8],
    bit: usize,
}

impl<'a> FwdBits<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, bit: 0 }
    }

    fn read(&mut self, n: u32) -> Result<u32, usize> {
        let value = self.peek(n)?;
        self.bit += n as usize;
        Ok(value)
    }

    fn peek(&self, n: u32) -> Result<u32, usize> {
        if n == 0 {
            return Ok(0);
        }
        let mut value = 0u32;
        for i in 0..n {
            let pos = self.bit + i as usize;
            let byte = pos / 8;
            if byte >= self.src.len() {
                return Err(err(E_CORRUPT));
            }
            let bit = (self.src[byte] >> (pos % 8)) & 1;
            value |= u32::from(bit) << i;
        }
        Ok(value)
    }

    fn bytes_used(&self) -> usize {
        self.bit.div_ceil(8)
    }
}

fn read_le32(src: &[u8], pos: usize) -> Result<u32, usize> {
    let end = pos.checked_add(4).ok_or_else(|| err(E_SRC))?;
    let bytes: [u8; 4] = src
        .get(pos..end)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| err(E_SRC))?;
    Ok(u32::from_le_bytes(bytes))
}

fn highbit32(value: u32) -> u32 {
    31 - value.leading_zeros()
}

/// Dictionary bytes that matches may reference. Formatted dictionaries skip
/// the entropy header; raw dictionaries are used as-is.
pub(crate) fn zstd_dict_content(dict: &[u8]) -> &[u8] {
    let mut state = BlockState::new();
    load_dictionary(dict, &mut state).unwrap_or(&[])
}

/// Dictionary id stored in a formatted dictionary, or 0 for raw content.
pub(crate) fn zstd_dict_id(dict: &[u8]) -> u32 {
    dict_id(dict)
}

#[cfg(test)]
#[path = "zstd_tests.rs"]
mod tests;
