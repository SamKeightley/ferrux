// SPDX-License-Identifier: GPL-2.0-or-later
//! lzop decompression matching Linux `lib/decompress_unlzo.c`.
//!
//! `unlzo` parses the lzop header and inflates each LZO block. A block whose
//! compressed size equals its uncompressed size is copied. Checksums are
//! skipped, matching the Linux wrapper.

use crate::lzo::{LZO_E_OK, lzo1x_decompress_safe};

const MAGIC: [u8; 9] = [0x89, 0x4c, 0x5a, 0x4f, 0x00, 0x0d, 0x0a, 0x1a, 0x0a];
const BLOCK_SIZE: u32 = 256 * 1024;
const HEADER_MIN: usize = 9 + 7 + 4 + 8 + 1 + 4;
const FILTER: u32 = 0x0000_0800;

/// Linux `unlzo` for an in-memory lzop stream.
///
/// On success the return value is the number of bytes written.
pub fn unlzo(input: &[u8], output: &mut [u8]) -> Result<usize, i32> {
    let skip = parse_header(input).ok_or(-1)?;
    let mut pos = skip;
    let mut written = 0usize;
    loop {
        let dst_len = read_be32(input, pos).ok_or(-1)?;
        pos += 4;
        if dst_len == 0 {
            return Ok(written);
        }
        if dst_len > BLOCK_SIZE {
            return Err(-1);
        }
        let src_len = read_be32(input, pos).ok_or(-1)?;
        pos += 8;
        if src_len == 0 || src_len > dst_len {
            return Err(-1);
        }
        let end = pos.checked_add(src_len as usize).ok_or(-1)?;
        if end > input.len() {
            return Err(-1);
        }
        let dst_end = written.checked_add(dst_len as usize).ok_or(-1)?;
        if dst_end > output.len() {
            return Err(-1);
        }
        if dst_len == src_len {
            output[written..dst_end].copy_from_slice(&input[pos..end]);
        } else {
            let (code, produced) =
                lzo1x_decompress_safe(&input[pos..end], &mut output[written..dst_end]);
            if code != LZO_E_OK || produced != dst_len as usize {
                return Err(-1);
            }
        }
        written = dst_end;
        pos = end;
    }
}

fn parse_header(input: &[u8]) -> Option<usize> {
    if input.len() < HEADER_MIN {
        return None;
    }
    let mut pos = 0usize;
    while pos < MAGIC.len() {
        if input[pos] != MAGIC[pos] {
            return None;
        }
        pos += 1;
    }
    let version = read_be16(input, pos)?;
    pos += 7;
    if version >= 0x0940 {
        pos = pos.checked_add(1)?;
    }
    let flags = read_be32(input, pos)?;
    pos = pos.checked_add(if flags & FILTER != 0 { 8 } else { 4 })?;
    if input.len().saturating_sub(pos) < 8 + 1 + 4 {
        return None;
    }
    pos += 8;
    if version >= 0x0940 {
        pos = pos.checked_add(4)?;
    }
    let name_len = *input.get(pos)? as usize;
    pos += 1;
    if input.len().saturating_sub(pos) < name_len + 4 {
        return None;
    }
    Some(pos + name_len + 4)
}

fn read_be16(input: &[u8], pos: usize) -> Option<u16> {
    let bytes = input.get(pos..pos + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_be32(input: &[u8], pos: usize) -> Option<u32> {
    let bytes = input.get(pos..pos + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
#[path = "unlzo_tests.rs"]
mod tests;
