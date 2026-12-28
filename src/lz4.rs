// SPDX-License-Identifier: BSD-2-Clause
//! LZ4 safe decompression matching Linux `lib/lz4/lz4_decompress.c`.
//!
//! `LZ4_decompress_safe` returns the number of bytes written, or a negative
//! value on error. Match copies walk forward one byte at a time so overlapping
//! offsets work.

const MINMATCH: usize = 4;
const LASTLITERALS: usize = 5;
const MFLIMIT: usize = 12;
const MATCH_SAFEGUARD_DISTANCE: usize = 12;
const ML_MASK: usize = 15;
const RUN_MASK: usize = 15;

fn error_at(ip: usize) -> i32 {
    -((ip as i32) + 1)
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
    if *ip + length > src.len() || *op + length > dst.len() {
        return Err(error_at(*ip));
    }
    dst[*op..*op + length].copy_from_slice(&src[*ip..*ip + length]);
    *ip += length;
    *op += length;
    Ok(())
}

fn copy_match(dst: &mut [u8], op: &mut usize, offset: usize, length: usize) -> Result<(), i32> {
    if offset == 0 || offset > *op || *op + length > dst.len() {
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

        let lit_end = op + lit_len;
        let near_end = lit_end > dst.len().saturating_sub(MFLIMIT)
            || ip + lit_len > src.len().saturating_sub(2 + 1 + LASTLITERALS);
        if near_end {
            if partial {
                let take = lit_len.min(dst.len().saturating_sub(op));
                if ip + take > src.len() {
                    return error_at(ip);
                }
                if copy_literals(src, &mut ip, dst, &mut op, take).is_err() {
                    return error_at(ip);
                }
                if op == dst.len() || ip >= src.len().saturating_sub(2) {
                    return op as i32;
                }
            } else {
                if ip + lit_len != src.len() || lit_end > dst.len() {
                    return error_at(ip);
                }
                if copy_literals(src, &mut ip, dst, &mut op, lit_len).is_err() {
                    return error_at(ip);
                }
                return op as i32;
            }
        } else if copy_literals(src, &mut ip, dst, &mut op, lit_len).is_err() {
            return error_at(ip);
        }

        if ip + 2 > src.len() {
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
        match_len += MINMATCH;

        let match_end = op + match_len;
        if partial && match_end > dst.len().saturating_sub(MATCH_SAFEGUARD_DISTANCE) {
            let take = match_len.min(dst.len().saturating_sub(op));
            if copy_match(dst, &mut op, offset, take).is_err() {
                return error_at(ip);
            }
            if op == dst.len() {
                return op as i32;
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
}
