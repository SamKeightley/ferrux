// SPDX-License-Identifier: GPL-2.0-only
//! LZ4 legacy-frame decompression matching Linux `lib/decompress_unlz4.c`.
//!
//! `unlz4` reads the `0x184C2102` magic and inflates each chunk with
//! `LZ4_decompress_safe`. A repeated magic marks a concatenated frame, and a
//! zero chunk size ends the stream.

use crate::lz4::lz4_decompress_safe;

const ARCHIVE_MAGIC: u32 = 0x184C_2102;
const UNCOMP_CHUNK: usize = 8 << 20;

/// Linux `unlz4` for an in-memory LZ4 legacy frame.
///
/// On success the return value is the number of bytes written.
pub fn unlz4(input: &[u8], output: &mut [u8]) -> Result<usize, i32> {
    if read_le32(input, 0) != Some(ARCHIVE_MAGIC) {
        return Err(-1);
    }
    let mut pos = 4usize;
    let mut written = 0usize;
    loop {
        if input.len().saturating_sub(pos) < 4 {
            return Ok(written);
        }
        let chunk = read_le32(input, pos).ok_or(-1)?;
        if chunk == ARCHIVE_MAGIC {
            pos += 4;
            continue;
        }
        if chunk == 0 {
            return Ok(written);
        }
        pos += 4;
        let chunk = chunk as usize;
        let end = pos.checked_add(chunk).ok_or(-1)?;
        if end > input.len() {
            return Err(-1);
        }
        let room = output.len().saturating_sub(written).min(UNCOMP_CHUNK);
        let produced = lz4_decompress_safe(&input[pos..end], &mut output[written..written + room]);
        if produced < 0 {
            return Err(-1);
        }
        written = written.checked_add(produced as usize).ok_or(-1)?;
        pos = end;
        if pos == input.len() {
            return Ok(written);
        }
    }
}

fn read_le32(input: &[u8], pos: usize) -> Option<u32> {
    let bytes = input.get(pos..pos + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
#[path = "unlz4_tests.rs"]
mod tests;
