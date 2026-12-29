// SPDX-License-Identifier: GPL-2.0+ OR BSD-3-Clause
//! Zstandard compression matching Linux `lib/zstd` frame and block layout.
//!
//! Frames use raw literals and the predefined FSE sequence tables. A successful
//! call returns the compressed size. Failures return a Linux error code.

use crate::xxhash::xxh64;
use crate::zstd::{zstd_dict_content, zstd_dict_id};

const MAGIC: u32 = 0xFD2F_B528;
const BLOCK_MAX: usize = 128 * 1024;
const HASH_LEN: usize = 4096;
const HASH_BYTES: usize = HASH_LEN * 4;
const SEQ_BYTES: usize = 12;
const MIN_MATCH: usize = 3;
const WINDOW: usize = 1 << 18;
const E_DST: u32 = 70;
const E_GENERIC: u32 = 1;
const MAX_SEQUENCES: usize = 0x7F00 + 0xFFFF;

const LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000,
];
const LL_NORM: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 0x83, 0x103, 0x203,
    0x403, 0x803, 0x1003, 0x2003, 0x4003, 0x8003, 0x10003,
];
const ML_NORM: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const OF_NORM: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

/// Linux `ZSTD_compressBound`.
pub fn zstd_compress_bound(src_size: usize) -> usize {
    const MAX_INPUT: usize = 0xFF00_FF00_FF00_FF00;
    if src_size >= MAX_INPUT {
        return err(E_GENERIC);
    }
    let margin = if src_size < (128 << 10) {
        ((128 << 10) - src_size) >> 11
    } else {
        0
    };
    src_size + (src_size >> 8) + margin
}

/// Workspace bytes needed for the hash table and one block of sequences.
pub fn zstd_cctx_workspace_bound() -> usize {
    HASH_BYTES + (BLOCK_MAX / MIN_MATCH + 1) * SEQ_BYTES
}

/// Compress `src` into `dst`. `workspace` holds the match hash and sequences.
pub fn zstd_compress(dst: &mut [u8], src: &[u8], workspace: &mut [u8]) -> usize {
    compress_frame(dst, src, &[], false, workspace)
}

/// Compress `src` with a raw-content or formatted dictionary.
pub fn zstd_compress_using_dict(
    dst: &mut [u8],
    src: &[u8],
    dict: &[u8],
    workspace: &mut [u8],
) -> usize {
    compress_frame(dst, src, dict, false, workspace)
}

fn err(code: u32) -> usize {
    0usize.wrapping_sub(code as usize)
}

fn compress_frame(
    dst: &mut [u8],
    src: &[u8],
    dict: &[u8],
    checksum: bool,
    workspace: &mut [u8],
) -> usize {
    if workspace.len() < HASH_BYTES + SEQ_BYTES {
        return err(E_GENERIC);
    }
    let content = zstd_dict_content(dict);
    let mut pos = match write_frame_header(dst, src.len(), dict, content.len(), checksum) {
        Ok(n) => n,
        Err(code) => return code,
    };
    clear_hash(workspace);
    preload_dict(workspace, content);
    if src.is_empty() {
        return finish_empty(dst, pos, checksum, src);
    }
    let mut offset = 0usize;
    while offset < src.len() {
        let end = (offset + BLOCK_MAX).min(src.len());
        let last = end == src.len();
        let job = BlockJob {
            src,
            dict: content,
            start: offset,
            end,
            last,
        };
        pos = match write_block(dst, pos, &job, workspace) {
            Ok(next) => next,
            Err(code) => return code,
        };
        offset = end;
    }
    append_checksum(dst, pos, src, checksum)
}

fn finish_empty(dst: &mut [u8], pos: usize, checksum: bool, src: &[u8]) -> usize {
    if dst.len().saturating_sub(pos) < 3 {
        return err(E_DST);
    }
    write_block_header(dst, pos, true, 0, 0);
    append_checksum(dst, pos + 3, src, checksum)
}

fn append_checksum(dst: &mut [u8], pos: usize, src: &[u8], checksum: bool) -> usize {
    if !checksum {
        return pos;
    }
    if dst.len().saturating_sub(pos) < 4 {
        return err(E_DST);
    }
    let sum = (xxh64(src, 0) & 0xFFFF_FFFF) as u32;
    dst[pos..pos + 4].copy_from_slice(&sum.to_le_bytes());
    pos + 4
}

fn write_frame_header(
    dst: &mut [u8],
    src_len: usize,
    dict: &[u8],
    dict_len: usize,
    checksum: bool,
) -> Result<usize, usize> {
    let id = zstd_dict_id(dict);
    let dict_code = dict_code_of(id);
    let single = src_len < 256;
    let fcs_id = if single {
        0u8
    } else if src_len < 256 + 65536 {
        1
    } else {
        2
    };
    let mut fhd = dict_code | (fcs_id << 6);
    if checksum {
        fhd |= 0x04;
    }
    if single {
        fhd |= 0x20;
    }
    let dict_bytes = [0usize, 1, 2, 4][dict_code as usize];
    let fcs_bytes = if single {
        1
    } else if fcs_id == 1 {
        2
    } else {
        4
    };
    let need = 5 + usize::from(!single) + dict_bytes + fcs_bytes;
    if dst.len() < need {
        return Err(err(E_DST));
    }
    dst[..4].copy_from_slice(&MAGIC.to_le_bytes());
    dst[4] = fhd;
    let mut pos = 5usize;
    if !single {
        dst[pos] = window_descriptor(src_len, dict_len);
        pos += 1;
    }
    pos = write_dict_id(dst, pos, id, dict_code);
    write_content_size(dst, pos, src_len, single, fcs_id)
}

fn dict_code_of(id: u32) -> u8 {
    if id == 0 {
        0
    } else if id < 256 {
        1
    } else if id < 65536 {
        2
    } else {
        3
    }
}

fn window_descriptor(src_len: usize, dict_len: usize) -> u8 {
    let window = src_len.saturating_add(dict_len).max(1 << 10);
    let mut log = 10u32;
    while (1usize << log) < window && log < 31 {
        log += 1;
    }
    ((log - 10) as u8) << 3
}

fn write_dict_id(dst: &mut [u8], pos: usize, id: u32, dict_code: u8) -> usize {
    match dict_code {
        1 => {
            dst[pos] = id as u8;
            pos + 1
        }
        2 => {
            dst[pos..pos + 2].copy_from_slice(&(id as u16).to_le_bytes());
            pos + 2
        }
        3 => {
            dst[pos..pos + 4].copy_from_slice(&id.to_le_bytes());
            pos + 4
        }
        _ => pos,
    }
}

fn write_content_size(
    dst: &mut [u8],
    pos: usize,
    src_len: usize,
    single: bool,
    fcs_id: u8,
) -> Result<usize, usize> {
    if single {
        dst[pos] = src_len as u8;
        Ok(pos + 1)
    } else if fcs_id == 1 {
        dst[pos..pos + 2].copy_from_slice(&((src_len - 256) as u16).to_le_bytes());
        Ok(pos + 2)
    } else {
        dst[pos..pos + 4].copy_from_slice(&(src_len as u32).to_le_bytes());
        Ok(pos + 4)
    }
}

struct BlockJob<'a> {
    src: &'a [u8],
    dict: &'a [u8],
    start: usize,
    end: usize,
    last: bool,
}

fn write_block(
    dst: &mut [u8],
    pos: usize,
    job: &BlockJob<'_>,
    workspace: &mut [u8],
) -> Result<usize, usize> {
    let block = &job.src[job.start..job.end];
    if !block.is_empty() && block.iter().all(|byte| *byte == block[0]) {
        return write_rle_block(dst, pos, job.last, block.len(), block[0]);
    }
    let seq_cap = (workspace.len() - HASH_BYTES) / SEQ_BYTES;
    let found = find_sequences(job, workspace, seq_cap);
    if found == 0 {
        return write_raw_block(dst, pos, job.last, block);
    }
    match write_compressed_block(dst, pos, job, workspace, found) {
        Ok(next) if next - pos < 3 + block.len() => Ok(next),
        _ => write_raw_block(dst, pos, job.last, block),
    }
}

fn write_raw_block(dst: &mut [u8], pos: usize, last: bool, block: &[u8]) -> Result<usize, usize> {
    if dst.len().saturating_sub(pos) < 3 + block.len() {
        return Err(err(E_DST));
    }
    write_block_header(dst, pos, last, 0, block.len());
    dst[pos + 3..pos + 3 + block.len()].copy_from_slice(block);
    Ok(pos + 3 + block.len())
}

fn write_rle_block(
    dst: &mut [u8],
    pos: usize,
    last: bool,
    size: usize,
    byte: u8,
) -> Result<usize, usize> {
    if dst.len().saturating_sub(pos) < 4 {
        return Err(err(E_DST));
    }
    write_block_header(dst, pos, last, 1, size);
    dst[pos + 3] = byte;
    Ok(pos + 4)
}

fn write_block_header(dst: &mut [u8], pos: usize, last: bool, kind: u32, size: usize) {
    let header = u32::from(last) | (kind << 1) | ((size as u32) << 3);
    dst[pos] = header as u8;
    dst[pos + 1] = (header >> 8) as u8;
    dst[pos + 2] = (header >> 16) as u8;
}

fn find_sequences(job: &BlockJob<'_>, workspace: &mut [u8], seq_cap: usize) -> usize {
    let mut ip = job.start;
    let mut anchor = job.start;
    let mut nseq = 0usize;
    if job.end < job.start + MIN_MATCH {
        return 0;
    }
    let limit = job.end - MIN_MATCH;
    while ip <= limit && nseq < seq_cap && nseq < MAX_SEQUENCES {
        let hash = hash3(job.src[ip], job.src[ip + 1], job.src[ip + 2]);
        let found = hash_get(workspace, hash);
        hash_set(workspace, hash, (job.dict.len() + ip + 1) as u32);
        if let Some((match_len, offset)) = best_match(job, ip, found) {
            store_seq(workspace, nseq, ip - anchor, match_len, offset);
            nseq += 1;
            insert_range(job, workspace, ip + 1, ip + match_len, limit);
            ip += match_len;
            anchor = ip;
        } else {
            ip += 1;
        }
    }
    nseq
}

fn insert_range(
    job: &BlockJob<'_>,
    workspace: &mut [u8],
    mut at: usize,
    stop: usize,
    limit: usize,
) {
    while at < stop && at <= limit {
        let hash = hash3(job.src[at], job.src[at + 1], job.src[at + 2]);
        hash_set(workspace, hash, (job.dict.len() + at + 1) as u32);
        at += 1;
    }
}

fn best_match(job: &BlockJob<'_>, ip: usize, found: u32) -> Option<(usize, usize)> {
    if found == 0 {
        return None;
    }
    let abs = (found - 1) as usize;
    let cur = job.dict.len() + ip;
    if abs >= cur {
        return None;
    }
    let offset = cur - abs;
    if offset == 0 || offset > WINDOW {
        return None;
    }
    let mut len = 0usize;
    while ip + len < job.end && abs + len < job.dict.len() + job.src.len() {
        if byte_at(job.src, job.dict, abs + len) != job.src[ip + len] {
            break;
        }
        len += 1;
    }
    if len >= MIN_MATCH {
        Some((len, offset))
    } else {
        None
    }
}

fn byte_at(src: &[u8], dict: &[u8], abs: usize) -> u8 {
    if abs < dict.len() {
        dict[abs]
    } else {
        src[abs - dict.len()]
    }
}

fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
    let value = u32::from(b0) | (u32::from(b1) << 8) | (u32::from(b2) << 16);
    ((value.wrapping_mul(2_654_435_761)) >> 20) as usize & (HASH_LEN - 1)
}

fn preload_dict(workspace: &mut [u8], dict: &[u8]) {
    let mut i = 0usize;
    while i + MIN_MATCH <= dict.len() {
        hash_set(
            workspace,
            hash3(dict[i], dict[i + 1], dict[i + 2]),
            (i + 1) as u32,
        );
        i += 1;
    }
}

fn clear_hash(workspace: &mut [u8]) {
    workspace[..HASH_BYTES].fill(0);
}

fn hash_get(workspace: &[u8], hash: usize) -> u32 {
    let at = hash * 4;
    u32::from_le_bytes([
        workspace[at],
        workspace[at + 1],
        workspace[at + 2],
        workspace[at + 3],
    ])
}

fn hash_set(workspace: &mut [u8], hash: usize, value: u32) {
    let at = hash * 4;
    workspace[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn store_seq(workspace: &mut [u8], index: usize, lit: usize, match_len: usize, offset: usize) {
    let at = HASH_BYTES + index * SEQ_BYTES;
    workspace[at..at + 4].copy_from_slice(&(lit as u32).to_le_bytes());
    workspace[at + 4..at + 8].copy_from_slice(&(match_len as u32).to_le_bytes());
    workspace[at + 8..at + 12].copy_from_slice(&(offset as u32).to_le_bytes());
}

fn load_seq(workspace: &[u8], index: usize) -> (usize, usize, usize) {
    let at = HASH_BYTES + index * SEQ_BYTES;
    (
        read_u32(workspace, at) as usize,
        read_u32(workspace, at + 4) as usize,
        read_u32(workspace, at + 8) as usize,
    )
}

fn read_u32(src: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]])
}

fn write_compressed_block(
    dst: &mut [u8],
    pos: usize,
    job: &BlockJob<'_>,
    workspace: &[u8],
    nseq: usize,
) -> Result<usize, usize> {
    if dst.len().saturating_sub(pos) < 4 {
        return Err(err(E_DST));
    }
    let payload = pos + 3;
    let after_lits = write_literals(dst, payload, job, workspace, nseq)?;
    let cursor = write_sequences(dst, after_lits, workspace, nseq)?;
    let csize = cursor - payload;
    if csize == 0 || csize > BLOCK_MAX {
        return Err(err(E_DST));
    }
    write_block_header(dst, pos, job.last, 2, csize);
    Ok(cursor)
}

fn write_literals(
    dst: &mut [u8],
    pos: usize,
    job: &BlockJob<'_>,
    workspace: &[u8],
    nseq: usize,
) -> Result<usize, usize> {
    let src = job.src;
    let start = job.start;
    let end = job.end;
    let lit_len = literal_count(start, end, workspace, nseq);
    let header = lit_header_size(lit_len);
    if dst.len().saturating_sub(pos) < header + lit_len {
        return Err(err(E_DST));
    }
    write_lit_header(dst, pos, lit_len);
    let mut out = pos + header;
    let mut src_pos = start;
    let mut seq = 0usize;
    while seq < nseq {
        let (lit, match_len, _) = load_seq(workspace, seq);
        dst[out..out + lit].copy_from_slice(&src[src_pos..src_pos + lit]);
        out += lit;
        src_pos += lit + match_len;
        seq += 1;
    }
    let tail = end - src_pos;
    dst[out..out + tail].copy_from_slice(&src[src_pos..end]);
    Ok(out + tail)
}

fn literal_count(start: usize, end: usize, workspace: &[u8], nseq: usize) -> usize {
    let mut src_pos = start;
    let mut total = 0usize;
    let mut seq = 0usize;
    while seq < nseq {
        let (lit, match_len, _) = load_seq(workspace, seq);
        total += lit;
        src_pos += lit + match_len;
        seq += 1;
    }
    total + (end - src_pos)
}

fn lit_header_size(lit_len: usize) -> usize {
    if lit_len < 32 {
        1
    } else if lit_len < 4096 {
        2
    } else {
        3
    }
}

fn write_lit_header(dst: &mut [u8], pos: usize, lit_len: usize) {
    if lit_len < 32 {
        dst[pos] = (lit_len as u8) << 3;
    } else if lit_len < 4096 {
        let value = ((lit_len as u16) << 4) | (1 << 2);
        dst[pos..pos + 2].copy_from_slice(&value.to_le_bytes());
    } else {
        let value = ((lit_len as u32) << 4) | (3 << 2);
        dst[pos] = value as u8;
        dst[pos + 1] = (value >> 8) as u8;
        dst[pos + 2] = (value >> 16) as u8;
    }
}

struct CTable {
    table_log: u32,
    state: [u16; 64],
    delta_bits: [u32; 53],
    delta_find: [i32; 53],
}

struct BitC<'a> {
    dst: &'a mut [u8],
    ptr: usize,
    container: u64,
    bit_pos: u32,
}

fn write_sequences(
    dst: &mut [u8],
    pos: usize,
    workspace: &[u8],
    nseq: usize,
) -> Result<usize, usize> {
    let mut cursor = write_seq_count(dst, pos, nseq)?;
    if cursor >= dst.len() {
        return Err(err(E_DST));
    }
    dst[cursor] = 0;
    cursor += 1;
    let tables = SeqTables {
        ll: build_ctable(&LL_NORM, 6)?,
        of: build_ctable(&OF_NORM, 5)?,
        ml: build_ctable(&ML_NORM, 6)?,
    };
    encode_bitstream(dst, cursor, workspace, nseq, &tables)
}

fn write_seq_count(dst: &mut [u8], pos: usize, nseq: usize) -> Result<usize, usize> {
    if nseq < 128 {
        if pos >= dst.len() {
            return Err(err(E_DST));
        }
        dst[pos] = nseq as u8;
        Ok(pos + 1)
    } else if nseq < 0x7F00 {
        if dst.len().saturating_sub(pos) < 2 {
            return Err(err(E_DST));
        }
        dst[pos] = ((nseq >> 8) as u8) + 128;
        dst[pos + 1] = nseq as u8;
        Ok(pos + 2)
    } else {
        if dst.len().saturating_sub(pos) < 3 {
            return Err(err(E_DST));
        }
        dst[pos] = 255;
        dst[pos + 1..pos + 3].copy_from_slice(&((nseq - 0x7F00) as u16).to_le_bytes());
        Ok(pos + 3)
    }
}

struct SeqTables {
    ll: CTable,
    of: CTable,
    ml: CTable,
}

struct SeqStates {
    ll: u32,
    of: u32,
    ml: u32,
}

fn encode_bitstream(
    dst: &mut [u8],
    pos: usize,
    workspace: &[u8],
    nseq: usize,
    tables: &SeqTables,
) -> Result<usize, usize> {
    let mut bits = BitC {
        dst,
        ptr: pos,
        container: 0,
        bit_pos: 0,
    };
    let mut states = SeqStates {
        ll: 0,
        of: 0,
        ml: 0,
    };
    start_last_sequence(&mut bits, workspace, nseq - 1, tables, &mut states)?;
    let mut n = nseq - 1;
    while n > 0 {
        n -= 1;
        encode_one(&mut bits, workspace, n, tables, &mut states)?;
    }
    bits.add(states.ml, tables.ml.table_log as u8)?;
    bits.flush()?;
    bits.add(states.of, tables.of.table_log as u8)?;
    bits.flush()?;
    bits.add(states.ll, tables.ll.table_log as u8)?;
    bits.flush()?;
    bits.close()
}

fn start_last_sequence(
    bits: &mut BitC<'_>,
    workspace: &[u8],
    index: usize,
    tables: &SeqTables,
    states: &mut SeqStates,
) -> Result<(), usize> {
    let codes = sequence_codes(workspace, index);
    states.ml = init_cstate(&tables.ml, codes.ml)?;
    states.of = init_cstate(&tables.of, codes.of)?;
    states.ll = init_cstate(&tables.ll, codes.ll)?;
    bits.add(codes.ll_extra, codes.ll_bits)?;
    bits.flush()?;
    bits.add(codes.ml_extra, codes.ml_bits)?;
    bits.flush()?;
    bits.add(codes.of_extra, codes.of_bits)?;
    bits.flush()
}

fn encode_one(
    bits: &mut BitC<'_>,
    workspace: &[u8],
    index: usize,
    tables: &SeqTables,
    states: &mut SeqStates,
) -> Result<(), usize> {
    let codes = sequence_codes(workspace, index);
    encode_symbol(bits, &tables.of, &mut states.of, codes.of)?;
    encode_symbol(bits, &tables.ml, &mut states.ml, codes.ml)?;
    encode_symbol(bits, &tables.ll, &mut states.ll, codes.ll)?;
    bits.add(codes.ll_extra, codes.ll_bits)?;
    bits.add(codes.ml_extra, codes.ml_bits)?;
    bits.add(codes.of_extra, codes.of_bits)?;
    bits.flush()
}

struct SeqCodes {
    ll: u8,
    ml: u8,
    of: u8,
    ll_extra: u32,
    ml_extra: u32,
    of_extra: u32,
    ll_bits: u8,
    ml_bits: u8,
    of_bits: u8,
}

fn sequence_codes(workspace: &[u8], index: usize) -> SeqCodes {
    let (lit, match_len, offset) = load_seq(workspace, index);
    let ll = code_of(lit as u32, &LL_BASE, &LL_BITS);
    let ml = code_of(match_len as u32, &ML_BASE, &ML_BITS);
    let off_base = offset as u32 + 3;
    let of = highbit32(off_base) as u8;
    SeqCodes {
        ll,
        ml,
        of,
        ll_extra: lit as u32 - LL_BASE[ll as usize],
        ml_extra: match_len as u32 - ML_BASE[ml as usize],
        of_extra: off_base & bit_mask(u32::from(of)),
        ll_bits: LL_BITS[ll as usize],
        ml_bits: ML_BITS[ml as usize],
        of_bits: of,
    }
}

fn code_of(value: u32, base: &[u32], bits: &[u8]) -> u8 {
    let mut code = 0usize;
    while code + 1 < base.len() {
        let span = 1u32 << bits[code];
        if value < base[code] + span {
            break;
        }
        code += 1;
    }
    code as u8
}

fn bit_mask(bits: u32) -> u32 {
    if bits >= 32 {
        u32::MAX
    } else {
        (1u32 << bits) - 1
    }
}

fn highbit32(value: u32) -> u32 {
    31 - value.leading_zeros()
}

fn build_ctable(norm: &[i16], table_log: u32) -> Result<CTable, usize> {
    let table_size = 1usize << table_log;
    let mut table = CTable {
        table_log,
        state: [0; 64],
        delta_bits: [0; 53],
        delta_find: [0; 53],
    };
    let mut symbols = [0u8; 64];
    let high = place_lowprob(norm, table_size, &mut symbols);
    spread_symbols(norm, table_size, high, &mut symbols);
    build_state_table(&mut table, norm, &symbols, table_size);
    fill_symbol_tt(&mut table, norm, table_log);
    Ok(table)
}

fn place_lowprob(norm: &[i16], table_size: usize, symbols: &mut [u8]) -> usize {
    let mut high = table_size - 1;
    let mut symbol = 0usize;
    while symbol < norm.len() {
        if norm[symbol] == -1 {
            symbols[high] = symbol as u8;
            high = high.saturating_sub(1);
        }
        symbol += 1;
    }
    high
}

fn spread_symbols(norm: &[i16], table_size: usize, high: usize, symbols: &mut [u8]) {
    let step = (table_size >> 1) + (table_size >> 3) + 3;
    let mask = table_size - 1;
    let mut position = 0usize;
    let mut symbol = 0usize;
    while symbol < norm.len() {
        let mut left = norm[symbol];
        while left > 0 {
            symbols[position] = symbol as u8;
            position = (position + step) & mask;
            while position > high {
                position = (position + step) & mask;
            }
            left -= 1;
        }
        symbol += 1;
    }
}

fn build_state_table(table: &mut CTable, norm: &[i16], symbols: &[u8], table_size: usize) {
    let mut next = [0u16; 54];
    let mut cumul = 0u16;
    let mut symbol = 0usize;
    while symbol < norm.len() {
        next[symbol] = cumul;
        cumul += if norm[symbol] == -1 {
            1
        } else {
            norm[symbol] as u16
        };
        symbol += 1;
    }
    let mut i = 0usize;
    while i < table_size {
        let sym = symbols[i] as usize;
        let slot = next[sym] as usize;
        if slot < table.state.len() {
            table.state[slot] = (table_size + i) as u16;
        }
        next[sym] = next[sym].saturating_add(1);
        i += 1;
    }
}

fn fill_symbol_tt(table: &mut CTable, norm: &[i16], table_log: u32) {
    let table_size = 1u32 << table_log;
    let mut total = 0u32;
    let mut symbol = 0usize;
    while symbol < norm.len() {
        match norm[symbol] {
            0 => table.delta_bits[symbol] = ((table_log + 1) << 16) - table_size,
            -1 | 1 => {
                table.delta_bits[symbol] = (table_log << 16) - table_size;
                table.delta_find[symbol] = total as i32 - 1;
                total += 1;
            }
            count => {
                let max_bits = table_log - highbit32(count as u32 - 1);
                let min_state = (count as u32) << max_bits;
                table.delta_bits[symbol] = (max_bits << 16) - min_state;
                table.delta_find[symbol] = total as i32 - i32::from(count);
                total += count as u32;
            }
        }
        symbol += 1;
    }
}

fn init_cstate(table: &CTable, symbol: u8) -> Result<u32, usize> {
    let delta = table.delta_bits[symbol as usize];
    let nb = (delta + (1 << 15)) >> 16;
    let value = (nb << 16).wrapping_sub(delta);
    let idx = (value >> nb) as i32 + table.delta_find[symbol as usize];
    state_at(table, idx)
}

fn encode_symbol(
    bits: &mut BitC<'_>,
    table: &CTable,
    state: &mut u32,
    symbol: u8,
) -> Result<(), usize> {
    let delta = table.delta_bits[symbol as usize];
    let nb = (*state).wrapping_add(delta) >> 16;
    bits.add(*state, nb as u8)?;
    let idx = (*state >> nb) as i32 + table.delta_find[symbol as usize];
    *state = state_at(table, idx)?;
    Ok(())
}

fn state_at(table: &CTable, idx: i32) -> Result<u32, usize> {
    if idx < 0 {
        return Err(err(E_GENERIC));
    }
    table
        .state
        .get(idx as usize)
        .copied()
        .map(u32::from)
        .ok_or_else(|| err(E_GENERIC))
}

impl BitC<'_> {
    fn add(&mut self, value: u32, nb: u8) -> Result<(), usize> {
        if nb == 0 {
            return Ok(());
        }
        if self.bit_pos + u32::from(nb) >= 64 {
            self.flush()?;
        }
        self.container |= u64::from(value & bit_mask(u32::from(nb))) << self.bit_pos;
        self.bit_pos += u32::from(nb);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), usize> {
        let nbytes = (self.bit_pos >> 3) as usize;
        let mut i = 0usize;
        while i < nbytes {
            if self.ptr >= self.dst.len() {
                return Err(err(E_DST));
            }
            self.dst[self.ptr] = (self.container >> (8 * i)) as u8;
            self.ptr += 1;
            i += 1;
        }
        self.bit_pos &= 7;
        self.container >>= nbytes * 8;
        Ok(())
    }

    fn close(&mut self) -> Result<usize, usize> {
        self.add(1, 1)?;
        self.flush()?;
        if self.bit_pos > 0 {
            if self.ptr >= self.dst.len() {
                return Err(err(E_DST));
            }
            self.dst[self.ptr] = self.container as u8;
            self.ptr += 1;
        }
        Ok(self.ptr)
    }
}

#[cfg(test)]
#[path = "zstd_compress_tests.rs"]
mod tests;
