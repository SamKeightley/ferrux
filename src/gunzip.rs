// SPDX-License-Identifier: GPL-2.0
//! gzip decompression matching Linux `lib/decompress_inflate.c`.
//!
//! `gunzip` checks the `1f 8b 08` header, skips an optional file name, and
//! inflates the raw deflate body. The CRC and size trailer are not checked,
//! matching the Linux wrapper.

use crate::zlib_inflate::{Z_NO_FLUSH, Z_OK, Z_STREAM_END, ZInflate};

/// Linux `gunzip` for an in-memory stream.
///
/// On success the return value is the number of bytes written.
pub fn gunzip(input: &[u8], output: &mut [u8]) -> Result<usize, i32> {
    if input.len() < 10 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 0x08 {
        return Err(-1);
    }
    let mut pos = 10usize;
    if input[3] & 0x08 != 0 {
        loop {
            if pos >= input.len() {
                return Err(-1);
            }
            let byte = input[pos];
            pos += 1;
            if byte == 0 {
                break;
            }
        }
    }
    let mut stream = ZInflate::new();
    if stream.init2(-15) != 0 {
        return Err(-1);
    }
    let mut written = 0usize;
    let mut consumed = pos;
    loop {
        let (ret, used, wrote) =
            stream.inflate(&input[consumed..], &mut output[written..], Z_NO_FLUSH);
        consumed += used;
        written += wrote;
        if ret == Z_STREAM_END {
            return Ok(written);
        }
        if ret != Z_OK || (used == 0 && wrote == 0) {
            return Err(-1);
        }
    }
}

#[cfg(test)]
#[path = "gunzip_tests.rs"]
mod tests;
