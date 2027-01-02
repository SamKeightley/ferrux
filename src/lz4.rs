// SPDX-License-Identifier: BSD-2-Clause
//! LZ4 compression and safe decompression matching Linux `lib/lz4`.
//!
//! `LZ4_decompress_safe` returns the number of bytes written, or a negative
//! value on error. `LZ4_compress_default` returns the compressed size, or 0
//! when the output buffer is too small. Match copies walk forward one byte at
//! a time so overlapping offsets work.

const MINMATCH: usize = 4;
const LASTLITERALS: usize = 5;
const MFLIMIT: usize = 12;
const MATCH_SAFEGUARD_DISTANCE: usize = 12;
const ML_MASK: usize = 15;
const RUN_MASK: usize = 15;

fn error_at(ip: usize) -> i32 {
    let clamped = ip.min((i32::MAX - 1) as usize) as i32;
    -(clamped + 1)
}

fn read_length(src: &[u8], ip: &mut usize, mut length: usize) -> Result<usize, i32> {
    if *ip >= src.len().saturating_sub(RUN_MASK) {
        return Err(error_at(*ip));
    }
    loop {
        if *ip >= src.len() {
            return Err(error_at(*ip));
        }
        let extra = usize::from(src[*ip]);
        *ip += 1;
        length = length.checked_add(extra).ok_or_else(|| error_at(*ip))?;
        if !(*ip < src.len().saturating_sub(RUN_MASK) && extra == 255) {
            break;
        }
    }
    Ok(length)
}

fn copy_literals(
    src: &[u8],
    ip: &mut usize,
    dst: &mut [u8],
    op: &mut usize,
    length: usize,
) -> Result<(), i32> {
    if length > src.len().saturating_sub(*ip) || length > dst.len().saturating_sub(*op) {
        return Err(error_at(*ip));
    }
    dst[*op..*op + length].copy_from_slice(&src[*ip..*ip + length]);
    *ip += length;
    *op += length;
    Ok(())
}

fn copy_match(dst: &mut [u8], op: &mut usize, offset: usize, length: usize) -> Result<(), i32> {
    if offset == 0 || offset > *op || length > dst.len().saturating_sub(*op) {
        return Err(-1);
    }
    for _ in 0..length {
        let byte = dst[*op - offset];
        dst[*op] = byte;
        *op += 1;
    }
    Ok(())
}

fn decompress(src: &[u8], dst: &mut [u8], partial: bool) -> i32 {
    if dst.is_empty() {
        return if src.len() == 1 && src[0] == 0 { 0 } else { -1 };
    }
    if src.is_empty() {
        return -1;
    }

    let mut ip = 0usize;
    let mut op = 0usize;
    loop {
        if ip >= src.len() {
            return error_at(ip);
        }
        let token = usize::from(src[ip]);
        ip += 1;
        let mut lit_len = token >> 4;
        if lit_len == RUN_MASK {
            match read_length(src, &mut ip, lit_len) {
                Ok(length) => lit_len = length,
                Err(code) => return code,
            }
        }

        let Some(lit_end) = op.checked_add(lit_len) else {
            return error_at(ip);
        };
        let src_lit_end = ip.checked_add(lit_len);
        let near_end = lit_end > dst.len().saturating_sub(MFLIMIT)
            || src_lit_end.is_none_or(|end| end > src.len().saturating_sub(2 + 1 + LASTLITERALS));
        if near_end {
            if partial {
                let take = lit_len.min(dst.len().saturating_sub(op));
                if take > src.len().saturating_sub(ip) {
                    return error_at(ip);
                }
                if copy_literals(src, &mut ip, dst, &mut op, take).is_err() {
                    return error_at(ip);
                }
                if op == dst.len() || ip >= src.len().saturating_sub(2) {
                    return i32::try_from(op).unwrap_or(-1);
                }
            } else {
                if src_lit_end != Some(src.len()) || lit_end > dst.len() {
                    return error_at(ip);
                }
                if copy_literals(src, &mut ip, dst, &mut op, lit_len).is_err() {
                    return error_at(ip);
                }
                return i32::try_from(op).unwrap_or(-1);
            }
        } else if copy_literals(src, &mut ip, dst, &mut op, lit_len).is_err() {
            return error_at(ip);
        }

        if src.len().saturating_sub(ip) < 2 {
            return error_at(ip);
        }
        let offset = usize::from(src[ip]) | (usize::from(src[ip + 1]) << 8);
        ip += 2;
        if offset == 0 || offset > op {
            return error_at(ip);
        }

        let mut match_len = token & ML_MASK;
        if match_len == ML_MASK {
            loop {
                if ip >= src.len() || ip > src.len().saturating_sub(LASTLITERALS) {
                    return error_at(ip);
                }
                let extra = usize::from(src[ip]);
                ip += 1;
                match_len = match match_len.checked_add(extra) {
                    Some(length) => length,
                    None => return error_at(ip),
                };
                if extra != 255 {
                    break;
                }
            }
        }
        match_len = match match_len.checked_add(MINMATCH) {
            Some(length) => length,
            None => return error_at(ip),
        };

        let Some(match_end) = op.checked_add(match_len) else {
            return error_at(ip);
        };
        if partial && match_end > dst.len().saturating_sub(MATCH_SAFEGUARD_DISTANCE) {
            let take = match_len.min(dst.len().saturating_sub(op));
            if copy_match(dst, &mut op, offset, take).is_err() {
                return error_at(ip);
            }
            if op == dst.len() {
                return i32::try_from(op).unwrap_or(-1);
            }
            continue;
        }
        if match_end > dst.len().saturating_sub(LASTLITERALS) {
            return error_at(ip);
        }
        if copy_match(dst, &mut op, offset, match_len).is_err() {
            return error_at(ip);
        }
    }
}

/// Linux `LZ4_decompress_safe`.
pub fn lz4_decompress_safe(src: &[u8], dst: &mut [u8]) -> i32 {
    decompress(src, dst, false)
}

/// Linux `LZ4_decompress_safe_partial`.
pub fn lz4_decompress_safe_partial(src: &[u8], dst: &mut [u8], target_output_size: usize) -> i32 {
    let capacity = target_output_size.min(dst.len());
    decompress(src, &mut dst[..capacity], true)
}

/// Linux `LZ4_MEMORY_USAGE`.
pub const LZ4_MEMORY_USAGE: usize = 14;
/// Linux `LZ4_HASHLOG`.
pub const LZ4_HASHLOG: usize = LZ4_MEMORY_USAGE - 2;
/// Linux `LZ4_HASH_SIZE_U32`.
pub const LZ4_HASH_SIZE_U32: usize = 1 << LZ4_HASHLOG;
/// Linux `LZ4_MAX_INPUT_SIZE`.
pub const LZ4_MAX_INPUT_SIZE: usize = 0x7e00_0000;
/// Linux `LZ4_ACCELERATION_DEFAULT`.
pub const LZ4_ACCELERATION_DEFAULT: i32 = 1;

const LZ4_MIN_LENGTH: usize = MFLIMIT + 1;
const LZ4_64K_LIMIT: usize = (64 * 1024) + (MFLIMIT - 1);
const LZ4_SKIPTRIGGER: u32 = 6;
const MAX_DISTANCE: usize = 65535;
const HASH_U16_LEN: usize = 1 << (LZ4_HASHLOG + 1);

/// Linux `LZ4_compressBound`.
pub fn lz4_compress_bound(input_size: usize) -> usize {
    if input_size > LZ4_MAX_INPUT_SIZE {
        0
    } else {
        input_size + (input_size / 255) + 16
    }
}

fn read32(src: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([src[at], src[at + 1], src[at + 2], src[at + 3]])
}

fn hash4(sequence: u32, by_u16: bool) -> usize {
    let shift = if by_u16 {
        (MINMATCH * 8) - (LZ4_HASHLOG + 1)
    } else {
        (MINMATCH * 8) - LZ4_HASHLOG
    };
    (sequence.wrapping_mul(2_654_435_761) >> shift) as usize
}

fn hash5(sequence: u64) -> usize {
    let hash_log = LZ4_HASHLOG;
    ((sequence << 24).wrapping_mul(889_523_592_379) >> (64 - hash_log)) as usize
}

fn hash_position(src: &[u8], at: usize, by_u16: bool) -> usize {
    if !by_u16 && at + 8 <= src.len() {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&src[at..at + 8]);
        hash5(u64::from_le_bytes(bytes))
    } else {
        hash4(read32(src, at), by_u16)
    }
}

fn count_match(src: &[u8], input: usize, matched: usize, limit: usize) -> usize {
    let mut n = 0usize;
    while input + n < limit && src[input + n] == src[matched + n] {
        n += 1;
    }
    n
}

struct Out<'a> {
    dst: &'a mut [u8],
    op: usize,
    limited: bool,
}

impl Out<'_> {
    fn push(&mut self, byte: u8) -> bool {
        if self.op >= self.dst.len() {
            return false;
        }
        self.dst[self.op] = byte;
        self.op += 1;
        true
    }
}

fn encode_literals(out: &mut Out<'_>, src: &[u8], anchor: usize, lit_len: usize) -> bool {
    let overhead = lit_len
        .checked_add(1 + (2 + 1 + LASTLITERALS))
        .and_then(|n| n.checked_add(lit_len / 255));
    if out.limited && overhead.is_none_or(|need| need > out.dst.len().saturating_sub(out.op)) {
        return false;
    }
    if lit_len >= RUN_MASK {
        if !out.push((RUN_MASK as u8) << 4) {
            return false;
        }
        let mut len = lit_len - RUN_MASK;
        while len >= 255 {
            if !out.push(255) {
                return false;
            }
            len -= 255;
        }
        if !out.push(len as u8) {
            return false;
        }
    } else if !out.push((lit_len as u8) << 4) {
        return false;
    }
    if lit_len > out.dst.len().saturating_sub(out.op) {
        return false;
    }
    out.dst[out.op..out.op + lit_len].copy_from_slice(&src[anchor..anchor + lit_len]);
    out.op += lit_len;
    true
}

fn encode_match(out: &mut Out<'_>, token_at: usize, mut match_code: usize) -> bool {
    let need = (1 + LASTLITERALS).saturating_add(match_code >> 8);
    if out.limited && need > out.dst.len().saturating_sub(out.op) {
        return false;
    }
    if match_code >= ML_MASK {
        out.dst[token_at] += ML_MASK as u8;
        match_code -= ML_MASK;
        while match_code >= 255 {
            if !out.push(255) {
                return false;
            }
            match_code -= 255;
        }
        out.push(match_code as u8)
    } else {
        out.dst[token_at] += match_code as u8;
        true
    }
}

fn compress_generic(
    src: &[u8],
    dst: &mut [u8],
    limited: bool,
    by_u16: bool,
    acceleration: u32,
    table_u16: &mut [u16],
    table_u32: &mut [u32],
) -> usize {
    if src.len() > LZ4_MAX_INPUT_SIZE {
        return 0;
    }
    if by_u16 && src.len() >= LZ4_64K_LIMIT {
        return 0;
    }
    let mut out = Out {
        dst,
        op: 0,
        limited,
    };
    if src.len() < LZ4_MIN_LENGTH {
        return finish_literals(src, &mut out, 0);
    }

    let mflimit = src.len() - MFLIMIT;
    let matchlimit = src.len() - LASTLITERALS;
    let mut ip = 0usize;
    let mut anchor = 0usize;
    put_hash(src, ip, by_u16, table_u16, table_u32);
    ip += 1;
    let mut forward_h = hash_position(src, ip, by_u16);

    loop {
        let mut forward_ip = ip;
        let mut step = 1u32;
        let mut search_match_nb = acceleration << LZ4_SKIPTRIGGER;
        let matched;
        loop {
            let h = forward_h;
            ip = forward_ip;
            forward_ip += step as usize;
            step = search_match_nb >> LZ4_SKIPTRIGGER;
            search_match_nb += 1;
            if forward_ip > mflimit {
                return finish_literals(src, &mut out, anchor);
            }
            let candidate = get_hash(h, by_u16, table_u16, table_u32);
            forward_h = hash_position(src, forward_ip, by_u16);
            put_hash_at(h, ip, by_u16, table_u16, table_u32);
            let too_far = !by_u16 && candidate + MAX_DISTANCE < ip;
            if !too_far && ip + 4 <= src.len() && read32(src, candidate) == read32(src, ip) {
                matched = candidate;
                break;
            }
        }

        let mut match_pos = matched;
        while ip > anchor && match_pos > 0 && src[ip - 1] == src[match_pos - 1] {
            ip -= 1;
            match_pos -= 1;
        }

        let lit_len = ip - anchor;
        if !encode_literals(&mut out, src, anchor, lit_len) {
            return 0;
        }
        let token_at = out.op - lit_len - 1 - literal_extra(lit_len);
        if !emit_offset_and_match(src, &mut out, &mut ip, match_pos, matchlimit, token_at) {
            return 0;
        }
        anchor = ip;
        if ip > mflimit {
            break;
        }
        put_hash(src, ip - 2, by_u16, table_u16, table_u32);
        let next = get_hash(hash_position(src, ip, by_u16), by_u16, table_u16, table_u32);
        put_hash(src, ip, by_u16, table_u16, table_u32);
        let too_far = !by_u16 && next + MAX_DISTANCE < ip;
        if !too_far && ip + 4 <= src.len() && read32(src, next) == read32(src, ip) {
            if !out.push(0) {
                return 0;
            }
            let token_at = out.op - 1;
            if !emit_offset_and_match(src, &mut out, &mut ip, next, matchlimit, token_at) {
                return 0;
            }
            anchor = ip;
            if ip > mflimit {
                break;
            }
            put_hash(src, ip - 2, by_u16, table_u16, table_u32);
        }
        ip += 1;
        if ip >= src.len() {
            break;
        }
        forward_h = hash_position(src, ip, by_u16);
    }
    finish_literals(src, &mut out, anchor)
}

fn literal_extra(lit_len: usize) -> usize {
    if lit_len < RUN_MASK {
        0
    } else {
        1 + (lit_len - RUN_MASK) / 255
    }
}

fn emit_offset_and_match(
    src: &[u8],
    out: &mut Out<'_>,
    ip: &mut usize,
    match_pos: usize,
    matchlimit: usize,
    token_at: usize,
) -> bool {
    let offset = (*ip - match_pos) as u16;
    if out.op + 2 > out.dst.len() {
        return false;
    }
    out.dst[out.op..out.op + 2].copy_from_slice(&offset.to_le_bytes());
    out.op += 2;
    let match_code = count_match(src, *ip + MINMATCH, match_pos + MINMATCH, matchlimit);
    *ip += MINMATCH + match_code;
    encode_match(out, token_at, match_code)
}

fn finish_literals(src: &[u8], out: &mut Out<'_>, anchor: usize) -> usize {
    let last_run = src.len() - anchor;
    if out.limited {
        let extra = if last_run >= RUN_MASK {
            (last_run + 255 - RUN_MASK) / 255
        } else {
            0
        };
        if out.op + last_run + 1 + extra > out.dst.len() {
            return 0;
        }
    }
    if last_run >= RUN_MASK {
        if !out.push((RUN_MASK as u8) << 4) {
            return 0;
        }
        let mut acc = last_run - RUN_MASK;
        while acc >= 255 {
            if !out.push(255) {
                return 0;
            }
            acc -= 255;
        }
        if !out.push(acc as u8) {
            return 0;
        }
    } else if !out.push((last_run as u8) << 4) {
        return 0;
    }
    if out.op + last_run > out.dst.len() {
        return 0;
    }
    out.dst[out.op..out.op + last_run].copy_from_slice(&src[anchor..]);
    out.op += last_run;
    out.op
}

fn put_hash(src: &[u8], at: usize, by_u16: bool, table_u16: &mut [u16], table_u32: &mut [u32]) {
    let h = hash_position(src, at, by_u16);
    put_hash_at(h, at, by_u16, table_u16, table_u32);
}

fn put_hash_at(h: usize, at: usize, by_u16: bool, table_u16: &mut [u16], table_u32: &mut [u32]) {
    if by_u16 {
        table_u16[h] = at as u16;
    } else {
        table_u32[h] = at as u32;
    }
}

fn get_hash(h: usize, by_u16: bool, table_u16: &[u16], table_u32: &[u32]) -> usize {
    if by_u16 {
        usize::from(table_u16[h])
    } else {
        table_u32[h] as usize
    }
}

/// Linux `LZ4_compress_fast`.
pub fn lz4_compress_fast(src: &[u8], dst: &mut [u8], acceleration: i32) -> usize {
    let acceleration = if acceleration < 1 {
        LZ4_ACCELERATION_DEFAULT as u32
    } else {
        acceleration as u32
    };
    let mut table_u16 = [0u16; HASH_U16_LEN];
    let mut table_u32 = [0u32; LZ4_HASH_SIZE_U32];
    let by_u16 = src.len() < LZ4_64K_LIMIT;
    let limited = dst.len() < lz4_compress_bound(src.len());
    compress_generic(
        src,
        dst,
        limited,
        by_u16,
        acceleration,
        &mut table_u16,
        &mut table_u32,
    )
}

/// Linux `LZ4_compress_default`.
pub fn lz4_compress_default(src: &[u8], dst: &mut [u8]) -> usize {
    lz4_compress_fast(src, dst, LZ4_ACCELERATION_DEFAULT)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LZ4_COMPRESSED: &[u8] = &[
        0xf9, 0x21, 0x4c, 0x5a, 0x34, 0x20, 0x69, 0x73, 0x20, 0x6c, 0x6f, 0x73, 0x73, 0x6c, 0x65,
        0x73, 0x73, 0x20, 0x63, 0x6f, 0x6d, 0x70, 0x72, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x20,
        0x61, 0x6c, 0x67, 0x6f, 0x72, 0x69, 0x74, 0x68, 0x6d, 0x2c, 0x20, 0x70, 0x72, 0x6f, 0x76,
        0x69, 0x64, 0x69, 0x6e, 0x67, 0x21, 0x00, 0xf0, 0x21, 0x73, 0x70, 0x65, 0x65, 0x64, 0x20,
        0x61, 0x74, 0x20, 0x34, 0x30, 0x30, 0x20, 0x4d, 0x42, 0x2f, 0x73, 0x20, 0x70, 0x65, 0x72,
        0x20, 0x63, 0x6f, 0x72, 0x65, 0x2c, 0x20, 0x73, 0x63, 0x61, 0x6c, 0x61, 0x62, 0x6c, 0x65,
        0x20, 0x77, 0x69, 0x74, 0x68, 0x20, 0x6d, 0x75, 0x6c, 0x74, 0x69, 0x2d, 0x1a, 0x00, 0xf0,
        0x00, 0x73, 0x20, 0x43, 0x50, 0x55, 0x2e, 0x20, 0x49, 0x74, 0x20, 0x66, 0x65, 0x61, 0x74,
        0x75, 0x11, 0x00, 0xf2, 0x0b, 0x61, 0x6e, 0x20, 0x65, 0x78, 0x74, 0x72, 0x65, 0x6d, 0x65,
        0x6c, 0x79, 0x20, 0x66, 0x61, 0x73, 0x74, 0x20, 0x64, 0x65, 0x63, 0x6f, 0x64, 0x65, 0x72,
        0x2c, 0x3d, 0x00, 0x02, 0x67, 0x00, 0x22, 0x69, 0x6e, 0x46, 0x00, 0x5a, 0x70, 0x6c, 0x65,
        0x20, 0x47, 0x6c, 0x00, 0xf0, 0x00, 0x74, 0x79, 0x70, 0x69, 0x63, 0x61, 0x6c, 0x6c, 0x79,
        0x20, 0x72, 0x65, 0x61, 0x63, 0x68, 0xa7, 0x00, 0x33, 0x52, 0x41, 0x4d, 0x38, 0x00, 0x83,
        0x6c, 0x69, 0x6d, 0x69, 0x74, 0x73, 0x20, 0x6f, 0x3f, 0x00, 0x01, 0x85, 0x00, 0x90, 0x20,
        0x73, 0x79, 0x73, 0x74, 0x65, 0x6d, 0x73, 0x2e,
    ];
    const LZ4HC_COMPRESSED: &[u8] = &[
        0xf9, 0x21, 0x4c, 0x5a, 0x34, 0x20, 0x69, 0x73, 0x20, 0x6c, 0x6f, 0x73, 0x73, 0x6c, 0x65,
        0x73, 0x73, 0x20, 0x63, 0x6f, 0x6d, 0x70, 0x72, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x20,
        0x61, 0x6c, 0x67, 0x6f, 0x72, 0x69, 0x74, 0x68, 0x6d, 0x2c, 0x20, 0x70, 0x72, 0x6f, 0x76,
        0x69, 0x64, 0x69, 0x6e, 0x67, 0x21, 0x00, 0xf0, 0x21, 0x73, 0x70, 0x65, 0x65, 0x64, 0x20,
        0x61, 0x74, 0x20, 0x34, 0x30, 0x30, 0x20, 0x4d, 0x42, 0x2f, 0x73, 0x20, 0x70, 0x65, 0x72,
        0x20, 0x63, 0x6f, 0x72, 0x65, 0x2c, 0x20, 0x73, 0x63, 0x61, 0x6c, 0x61, 0x62, 0x6c, 0x65,
        0x20, 0x77, 0x69, 0x74, 0x68, 0x20, 0x6d, 0x75, 0x6c, 0x74, 0x69, 0x2d, 0x1a, 0x00, 0xf0,
        0x00, 0x73, 0x20, 0x43, 0x50, 0x55, 0x2e, 0x20, 0x49, 0x74, 0x20, 0x66, 0x65, 0x61, 0x74,
        0x75, 0x11, 0x00, 0xf2, 0x0b, 0x61, 0x6e, 0x20, 0x65, 0x78, 0x74, 0x72, 0x65, 0x6d, 0x65,
        0x6c, 0x79, 0x20, 0x66, 0x61, 0x73, 0x74, 0x20, 0x64, 0x65, 0x63, 0x6f, 0x64, 0x65, 0x72,
        0x2c, 0x3d, 0x00, 0x02, 0x67, 0x00, 0x22, 0x69, 0x6e, 0x46, 0x00, 0x5a, 0x70, 0x6c, 0x65,
        0x20, 0x47, 0x6c, 0x00, 0xf0, 0x00, 0x74, 0x79, 0x70, 0x69, 0x63, 0x61, 0x6c, 0x6c, 0x79,
        0x20, 0x72, 0x65, 0x61, 0x63, 0x68, 0xa7, 0x00, 0x33, 0x52, 0x41, 0x4d, 0x38, 0x00, 0x97,
        0x6c, 0x69, 0x6d, 0x69, 0x74, 0x73, 0x20, 0x6f, 0x6e, 0x85, 0x00, 0x90, 0x20, 0x73, 0x79,
        0x73, 0x74, 0x65, 0x6d, 0x73, 0x2e,
    ];
    const PLAIN: &[u8] = b"LZ4 is lossless compression algorithm, providing compression speed at 400 MB/s per core, scalable with multi-cores CPU. It features an extremely fast decoder, with speed in multiple GB/s per core, typically reaching RAM speed limits on multi-core systems.";

    fn decompress_ok(input: &[u8]) {
        let mut out = [0u8; 255];
        let written = lz4_decompress_safe(input, &mut out);
        assert_eq!(written, 255);
        assert_eq!(&out, PLAIN);
    }

    #[test]
    fn lz4_matches_linux_testmgr_vectors() {
        assert_eq!(LZ4_COMPRESSED.len(), 218);
        assert_eq!(LZ4HC_COMPRESSED.len(), 216);
        assert_eq!(PLAIN.len(), 255);
        decompress_ok(LZ4_COMPRESSED);
        decompress_ok(LZ4HC_COMPRESSED);
    }

    #[test]
    fn lz4_rejects_truncated_input_and_short_output() {
        let mut out = [0u8; 255];
        assert!(lz4_decompress_safe(&LZ4_COMPRESSED[..8], &mut out) < 0);
        let mut short = [0u8; 16];
        assert!(lz4_decompress_safe(LZ4_COMPRESSED, &mut short) < 0);
    }

    #[test]
    fn lz4_partial_stops_at_target() {
        let mut out = [0u8; 255];
        let written = lz4_decompress_safe_partial(LZ4_COMPRESSED, &mut out, 32);
        assert!(written > 0);
        assert!(written <= 32);
        assert_eq!(&out[..written as usize], &PLAIN[..written as usize]);
    }

    #[test]
    fn lz4_compress_matches_linux_testmgr_vector() {
        let mut compressed = [0u8; 512];
        let written = lz4_compress_default(PLAIN, &mut compressed);
        assert_eq!(written, LZ4_COMPRESSED.len());
        assert_eq!(&compressed[..written], LZ4_COMPRESSED);

        let mut round = [0u8; 255];
        assert_eq!(lz4_decompress_safe(&compressed[..written], &mut round), 255);
        assert_eq!(&round, PLAIN);
    }

    #[test]
    fn lz4_compress_short_input_and_small_output() {
        let mut compressed = [0u8; 32];
        let written = lz4_compress_default(b"abc", &mut compressed);
        assert!(written > 0);
        let mut round = [0u8; 3];
        assert_eq!(lz4_decompress_safe(&compressed[..written], &mut round), 3);
        assert_eq!(&round, b"abc");

        let mut tiny = [0u8; 1];
        assert_eq!(lz4_compress_default(PLAIN, &mut tiny), 0);
    }

    #[test]
    fn lz4_rejects_malformed_and_overflowing_streams_without_panicking() {
        let mut out = [0u8; 64];
        // Truncated literal run extension (all 0xFF bytes)
        let bad1 = [0xf0u8; 32];
        assert!(lz4_decompress_safe(&bad1, &mut out) < 0);
        // Zero offset
        let bad2 = [
            0x40, b'a', b'b', b'c', b'd', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(lz4_decompress_safe(&bad2, &mut out) < 0);
        // Offset larger than output produced so far
        let bad3 = [
            0x40, b'a', b'b', b'c', b'd', 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(lz4_decompress_safe(&bad3, &mut out) < 0);
        // Match length extension running past end of input
        let bad4 = [
            0x4f, b'a', b'b', b'c', b'd', 0x01, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert!(lz4_decompress_safe(&bad4, &mut out) < 0);
        // Partial decompression on malformed streams must also not panic
        assert!(lz4_decompress_safe_partial(&bad2, &mut out, 32) < 0);
        assert!(lz4_decompress_safe_partial(&bad3, &mut out, 32) < 0);
    }
}
