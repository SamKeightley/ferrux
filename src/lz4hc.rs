// SPDX-License-Identifier: BSD-2-Clause
//! LZ4 HC compression matching Linux `lib/lz4/lz4hc_compress.c`.
//!
//! `LZ4_compress_HC` returns the compressed size, or 0 when the output buffer
//! is too small. The default compression level is 9.

use crate::lz4::{LZ4_MAX_INPUT_SIZE, lz4_compress_bound};

/// Linux `LZ4HC_DEFAULT_CLEVEL`.
pub const LZ4HC_DEFAULT_CLEVEL: i32 = 9;
/// Linux `LZ4HC_MAX_CLEVEL`.
pub const LZ4HC_MAX_CLEVEL: i32 = 16;
/// Linux `LZ4HC_HASHTABLESIZE`.
pub const LZ4HC_HASHTABLESIZE: usize = 1 << 15;
/// Linux `LZ4HC_MAXD`.
pub const LZ4HC_MAXD: usize = 1 << 16;

const MINMATCH: usize = 4;
const LASTLITERALS: usize = 5;
const MFLIMIT: usize = 12;
const ML_MASK: usize = 15;
const RUN_MASK: usize = 15;
const MAX_DISTANCE: u32 = 65535;
const OPTIMAL_ML: usize = (ML_MASK - 1) + MINMATCH;
const INDEX_BASE: u32 = 64 * 1024;

struct Hc {
    hash: [u32; LZ4HC_HASHTABLESIZE],
    chain: [u16; LZ4HC_MAXD],
    next_to_update: u32,
}

impl Hc {
    fn new() -> Self {
        Self {
            hash: [0; LZ4HC_HASHTABLESIZE],
            chain: [0xff; LZ4HC_MAXD],
            next_to_update: INDEX_BASE,
        }
    }
}

fn read32(src: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([src[at], src[at + 1], src[at + 2], src[at + 3]])
}

fn hash_ptr(src: &[u8], at: usize) -> usize {
    let value = read32(src, at).wrapping_mul(2_654_435_761);
    (value >> (32 - 15)) as usize
}

fn pos_of(index: u32) -> usize {
    (index - INDEX_BASE) as usize
}

fn insert(hc: &mut Hc, src: &[u8], ip: usize) {
    let target = INDEX_BASE.saturating_add(ip as u32);
    let mut idx = hc.next_to_update;
    while idx < target {
        let at = pos_of(idx);
        if src.len().saturating_sub(at) < 4 {
            break;
        }
        let h = hash_ptr(src, at);
        let delta = idx.saturating_sub(hc.hash[h]).min(MAX_DISTANCE);
        hc.chain[(idx as u16) as usize] = delta as u16;
        hc.hash[h] = idx;
        idx += 1;
    }
    hc.next_to_update = target;
}

fn count_match(src: &[u8], input: usize, matched: usize, limit: usize) -> usize {
    let mut n = 0usize;
    while input + n < limit && matched + n < src.len() && src[input + n] == src[matched + n] {
        n += 1;
    }
    n
}

fn find_best_match(
    hc: &mut Hc,
    src: &[u8],
    ip: usize,
    match_limit: usize,
    attempts: u32,
) -> (usize, usize) {
    insert(hc, src, ip);
    let mut match_index = hc.hash[hash_ptr(src, ip)];
    let ip_index = INDEX_BASE + ip as u32;
    let low_limit = if INDEX_BASE + INDEX_BASE > ip_index {
        INDEX_BASE
    } else {
        ip_index - (INDEX_BASE - 1)
    };
    let mut ml = 0usize;
    let mut match_pos = 0usize;
    let mut left = attempts;
    while match_index >= low_limit && left > 0 {
        left -= 1;
        if match_index >= INDEX_BASE {
            let matched = pos_of(match_index);
            if matched + ml < src.len()
                && ip + ml < src.len()
                && src[matched + ml] == src[ip + ml]
                && matched + 4 <= src.len()
                && ip + 4 <= src.len()
                && read32(src, matched) == read32(src, ip)
            {
                let mlt =
                    MINMATCH + count_match(src, ip + MINMATCH, matched + MINMATCH, match_limit);
                if mlt > ml {
                    ml = mlt;
                    match_pos = matched;
                }
            }
        }
        let step = u32::from(hc.chain[(match_index as u16) as usize]);
        if step == 0 {
            break;
        }
        match_index = match_index.saturating_sub(step);
    }
    (ml, match_pos)
}

fn find_wider_match(
    hc: &mut Hc,
    src: &[u8],
    ip: usize,
    low_limit_pos: usize,
    high_limit: usize,
    longest: usize,
    attempts: u32,
) -> (usize, usize, usize) {
    insert(hc, src, ip);
    let mut match_index = hc.hash[hash_ptr(src, ip)];
    let ip_index = INDEX_BASE + ip as u32;
    let low_limit = if INDEX_BASE + INDEX_BASE > ip_index {
        INDEX_BASE
    } else {
        ip_index - (INDEX_BASE - 1)
    };
    let delta = ip - low_limit_pos;
    let mut best = longest;
    let mut match_pos = 0usize;
    let mut start_pos = ip;
    let mut left = attempts;
    while match_index >= low_limit && left > 0 {
        left -= 1;
        if match_index >= INDEX_BASE {
            let matched = pos_of(match_index);
            if low_limit_pos + longest < src.len()
                && matched >= delta
                && matched - delta + longest < src.len()
                && src[low_limit_pos + longest] == src[matched - delta + longest]
                && matched + 4 <= src.len()
                && ip + 4 <= src.len()
                && read32(src, matched) == read32(src, ip)
            {
                let mut mlt =
                    MINMATCH + count_match(src, ip + MINMATCH, matched + MINMATCH, high_limit);
                let mut back = 0isize;
                while ip as isize + back > low_limit_pos as isize
                    && matched as isize + back > 0
                    && src[(ip as isize + back - 1) as usize]
                        == src[(matched as isize + back - 1) as usize]
                {
                    back -= 1;
                }
                mlt = (mlt as isize - back) as usize;
                if mlt > best {
                    best = mlt;
                    match_pos = (matched as isize + back) as usize;
                    start_pos = (ip as isize + back) as usize;
                }
            }
        }
        let step = u32::from(hc.chain[(match_index as u16) as usize]);
        if step == 0 {
            break;
        }
        match_index = match_index.saturating_sub(step);
    }
    (best, match_pos, start_pos)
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

fn encode_sequence(
    src: &[u8],
    out: &mut Out<'_>,
    ip: &mut usize,
    anchor: &mut usize,
    match_len: usize,
    match_pos: usize,
) -> bool {
    let lit_len = match ip.checked_sub(*anchor) {
        Some(n) => n,
        None => return false,
    };
    let lit_need = lit_len
        .checked_add(lit_len >> 8)
        .and_then(|n| n.checked_add(2 + 1 + LASTLITERALS));
    if out.limited && lit_need.is_none_or(|need| need > out.dst.len().saturating_sub(out.op)) {
        return false;
    }
    if lit_len >= RUN_MASK {
        if !out.push((RUN_MASK as u8) << 4) {
            return false;
        }
        let mut len = lit_len - RUN_MASK;
        while len > 254 {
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
    let token_at = out.op
        - 1
        - if lit_len >= RUN_MASK {
            1 + (lit_len - RUN_MASK) / 255
        } else {
            0
        };
    if lit_len > out.dst.len().saturating_sub(out.op) {
        return false;
    }
    out.dst[out.op..out.op + lit_len].copy_from_slice(&src[*anchor..*anchor + lit_len]);
    out.op += lit_len;

    let Some(off) = ip.checked_sub(match_pos) else {
        return false;
    };
    let offset = off as u16;
    if out.dst.len().saturating_sub(out.op) < 2 {
        return false;
    }
    out.dst[out.op..out.op + 2].copy_from_slice(&offset.to_le_bytes());
    out.op += 2;

    let Some(mut length) = match_len.checked_sub(MINMATCH) else {
        return false;
    };
    let ml_need = (length >> 8).saturating_add(1 + LASTLITERALS);
    if out.limited && ml_need > out.dst.len().saturating_sub(out.op) {
        return false;
    }
    if length >= ML_MASK {
        out.dst[token_at] += ML_MASK as u8;
        length -= ML_MASK;
        while length > 509 {
            if !out.push(255) || !out.push(255) {
                return false;
            }
            length -= 510;
        }
        if length > 254 {
            length -= 255;
            if !out.push(255) {
                return false;
            }
        }
        if !out.push(length as u8) {
            return false;
        }
    } else {
        out.dst[token_at] += length as u8;
    }
    *ip += match_len;
    *anchor = *ip;
    true
}

fn finish(src: &[u8], out: &mut Out<'_>, anchor: usize) -> usize {
    let mut last_run = src.len().saturating_sub(anchor);
    if out.limited {
        let extra = if last_run >= RUN_MASK {
            (last_run + 255 - RUN_MASK) / 255
        } else {
            0
        };
        let need = last_run.saturating_add(1).saturating_add(extra);
        if need > out.dst.len().saturating_sub(out.op) {
            return 0;
        }
    }
    if last_run >= RUN_MASK {
        if !out.push((RUN_MASK as u8) << 4) {
            return 0;
        }
        last_run -= RUN_MASK;
        while last_run > 254 {
            if !out.push(255) {
                return 0;
            }
            last_run -= 255;
        }
        if !out.push(last_run as u8) {
            return 0;
        }
    } else if !out.push((last_run as u8) << 4) {
        return 0;
    }
    let tail = src.len().saturating_sub(anchor);
    if tail > out.dst.len().saturating_sub(out.op) {
        return 0;
    }
    out.dst[out.op..out.op + tail].copy_from_slice(&src[anchor..]);
    out.op + tail
}

fn compress_generic(src: &[u8], dst: &mut [u8], level: i32, limited: bool) -> usize {
    if src.len() > LZ4_MAX_INPUT_SIZE {
        return 0;
    }
    let mut level = level;
    if level > LZ4HC_MAX_CLEVEL {
        level = LZ4HC_MAX_CLEVEL;
    }
    if level < 1 {
        level = LZ4HC_DEFAULT_CLEVEL;
    }
    let attempts = 1u32 << (level - 1);
    let mut hc = Hc::new();
    let mut out = Out {
        dst,
        op: 0,
        limited,
    };
    if src.len() < MFLIMIT + 1 {
        return finish(src, &mut out, 0);
    }
    let mflimit = src.len() - MFLIMIT;
    let match_limit = src.len() - LASTLITERALS;
    let mut ip = 1usize;
    let mut anchor = 0usize;

    while ip < mflimit {
        let (mut ml, mut ref_pos) = find_best_match(&mut hc, src, ip, match_limit, attempts);
        if ml == 0 {
            ip += 1;
            continue;
        }
        let mut start0 = ip;
        let mut ref0 = ref_pos;
        let mut ml0 = ml;

        'search2: loop {
            let (ml2, ref2, start2) = if ip + ml < mflimit {
                find_wider_match(&mut hc, src, ip + ml - 2, ip, match_limit, ml, attempts)
            } else {
                (ml, ref_pos, ip)
            };
            if ml2 == ml {
                if !encode_sequence(src, &mut out, &mut ip, &mut anchor, ml, ref_pos) {
                    return 0;
                }
                break;
            }
            if start0 < ip && start2 < ip + ml0 {
                ip = start0;
                ref_pos = ref0;
                ml = ml0;
            }
            if start2 < ip || start2 - ip < 3 {
                ml = ml2;
                ip = start2;
                ref_pos = ref2;
                continue;
            }

            let mut start2 = start2;
            let mut ref2 = ref2;
            let mut ml2 = ml2;
            loop {
                if start2 - ip < OPTIMAL_ML {
                    let mut new_ml = ml;
                    if new_ml > OPTIMAL_ML {
                        new_ml = OPTIMAL_ML;
                    }
                    if ip + new_ml > start2 + ml2 - MINMATCH {
                        new_ml = (start2 - ip) + ml2 - MINMATCH;
                    }
                    let correction = new_ml as isize - (start2 - ip) as isize;
                    if correction > 0 {
                        start2 += correction as usize;
                        ref2 += correction as usize;
                        ml2 -= correction as usize;
                    }
                }
                let (ml3, ref3, start3) = if start2 + ml2 < mflimit {
                    find_wider_match(
                        &mut hc,
                        src,
                        start2 + ml2 - 3,
                        start2,
                        match_limit,
                        ml2,
                        attempts,
                    )
                } else {
                    (ml2, ref2, start2)
                };
                if ml3 == ml2 {
                    if start2 < ip + ml {
                        ml = start2 - ip;
                    }
                    if !encode_sequence(src, &mut out, &mut ip, &mut anchor, ml, ref_pos) {
                        return 0;
                    }
                    ip = start2;
                    if !encode_sequence(src, &mut out, &mut ip, &mut anchor, ml2, ref2) {
                        return 0;
                    }
                    break 'search2;
                }
                if start3 < ip + ml + 3 {
                    if start3 >= ip + ml {
                        if start2 < ip + ml {
                            let correction = ip + ml - start2;
                            start2 += correction;
                            ref2 += correction;
                            ml2 -= correction;
                            if ml2 < MINMATCH {
                                start2 = start3;
                                ref2 = ref3;
                                ml2 = ml3;
                            }
                        }
                        if !encode_sequence(src, &mut out, &mut ip, &mut anchor, ml, ref_pos) {
                            return 0;
                        }
                        ip = start3;
                        ref_pos = ref3;
                        ml = ml3;
                        start0 = start2;
                        ref0 = ref2;
                        ml0 = ml2;
                        continue 'search2;
                    }
                    start2 = start3;
                    ref2 = ref3;
                    ml2 = ml3;
                    continue;
                }
                if start2 < ip + ml {
                    if start2 - ip < ML_MASK {
                        let mut new_ml = ml;
                        if new_ml > OPTIMAL_ML {
                            new_ml = OPTIMAL_ML;
                        }
                        if ip + new_ml > start2 + ml2 - MINMATCH {
                            new_ml = (start2 - ip) + ml2 - MINMATCH;
                        }
                        let correction = new_ml as isize - (start2 - ip) as isize;
                        if correction > 0 {
                            start2 += correction as usize;
                            ref2 += correction as usize;
                            ml2 -= correction as usize;
                        }
                        ml = new_ml;
                    } else {
                        ml = start2 - ip;
                    }
                }
                if !encode_sequence(src, &mut out, &mut ip, &mut anchor, ml, ref_pos) {
                    return 0;
                }
                ip = start2;
                ref_pos = ref2;
                ml = ml2;
                start2 = start3;
                ref2 = ref3;
                ml2 = ml3;
            }
        }
    }
    finish(src, &mut out, anchor)
}

/// Linux `LZ4_compress_HC`.
pub fn lz4_compress_hc(src: &[u8], dst: &mut [u8], compression_level: i32) -> usize {
    let limited = dst.len() < lz4_compress_bound(src.len());
    compress_generic(src, dst, compression_level, limited)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lz4::lz4_decompress_safe;

    const PLAIN: &[u8] = b"LZ4 is lossless compression algorithm, providing compression speed at 400 MB/s per core, scalable with multi-cores CPU. It features an extremely fast decoder, with speed in multiple GB/s per core, typically reaching RAM speed limits on multi-core systems.";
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

    #[test]
    fn lz4hc_matches_linux_testmgr_vector() {
        let mut compressed = [0u8; 512];
        let written = lz4_compress_hc(PLAIN, &mut compressed, LZ4HC_DEFAULT_CLEVEL);
        assert_eq!(written, LZ4HC_COMPRESSED.len());
        assert_eq!(&compressed[..written], LZ4HC_COMPRESSED);
        let mut round = [0u8; 255];
        assert_eq!(lz4_decompress_safe(&compressed[..written], &mut round), 255);
        assert_eq!(&round, PLAIN);
    }

    #[test]
    fn lz4hc_handles_short_input_and_undersized_dst() {
        let mut out = [0u8; 16];
        let n = lz4_compress_hc(b"hello", &mut out, 9);
        assert!(n > 0);
        let mut dec = [0u8; 5];
        assert_eq!(lz4_decompress_safe(&out[..n], &mut dec), 5);
        assert_eq!(&dec, b"hello");

        let mut tiny = [0u8; 4];
        assert_eq!(lz4_compress_hc(PLAIN, &mut tiny, 9), 0);
    }
}
