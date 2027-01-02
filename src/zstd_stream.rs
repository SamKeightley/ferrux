// SPDX-License-Identifier: GPL-2.0+ OR BSD-3-Clause
//! Streaming Zstandard decompression matching Linux `ZSTD_decompressStream`.
//!
//! Input and output buffers may be any size. A return of 0 means the current
//! frame is fully decoded and flushed.

use crate::zstd::{zstd_decompress_using_dict, zstd_is_error};

const MAGIC_SKIPPABLE: u32 = 0x184D_2A50;
const MAGIC_SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;

/// Linux `ZSTD_inBuffer`.
#[derive(Debug)]
pub struct ZstdInBuffer<'a> {
    pub src: &'a [u8],
    pub pos: usize,
}

/// Linux `ZSTD_outBuffer`.
#[derive(Debug)]
pub struct ZstdOutBuffer<'a> {
    pub dst: &'a mut [u8],
    pub pos: usize,
}

/// Linux `ZSTD_DStream` backed by a caller workspace.
#[derive(Debug)]
pub struct ZstdDStream<'a> {
    workspace: &'a mut [u8],
    dict: &'a [u8],
    in_len: usize,
    out_len: usize,
    out_pos: usize,
    frame_ready: bool,
}

/// Linux `zstd_init_dstream`. The workspace holds one compressed frame and its
/// decoded bytes. `dict` may be empty.
pub fn zstd_init_dstream<'a>(workspace: &'a mut [u8], dict: &'a [u8]) -> Option<ZstdDStream<'a>> {
    if workspace.len() < 64 {
        return None;
    }
    Some(ZstdDStream {
        workspace,
        dict,
        in_len: 0,
        out_len: 0,
        out_pos: 0,
        frame_ready: false,
    })
}

/// Linux `zstd_reset_dstream`.
pub fn zstd_reset_dstream(stream: &mut ZstdDStream<'_>) -> usize {
    stream.in_len = 0;
    stream.out_len = 0;
    stream.out_pos = 0;
    stream.frame_ready = false;
    0
}

/// Linux `zstd_decompress_stream`.
pub fn zstd_decompress_stream(
    stream: &mut ZstdDStream<'_>,
    output: &mut ZstdOutBuffer<'_>,
    input: &mut ZstdInBuffer<'_>,
) -> usize {
    if input.pos > input.src.len() || output.pos > output.dst.len() {
        return err(72);
    }
    if stream.frame_ready {
        return flush(stream, output);
    }
    let split = stream.workspace.len() / 2;
    while input.pos < input.src.len() && stream.in_len < split {
        stream.workspace[stream.in_len] = input.src[input.pos];
        stream.in_len += 1;
        input.pos += 1;
        match frame_span(&stream.workspace[..stream.in_len]) {
            Ok(Some(size)) => {
                if is_skippable(&stream.workspace[..size]) {
                    stream.workspace.copy_within(size..stream.in_len, 0);
                    stream.in_len -= size;
                    continue;
                }
                let out_cap = stream.workspace.len() - split;
                let decoded = {
                    let (input_buf, output_buf) = stream.workspace.split_at_mut(split);
                    zstd_decompress_using_dict(
                        &mut output_buf[..out_cap],
                        &input_buf[..size],
                        stream.dict,
                    )
                };
                if zstd_is_error(decoded) {
                    return decoded;
                }
                stream.workspace.copy_within(size..stream.in_len, 0);
                stream.in_len -= size;
                stream.out_len = decoded;
                stream.out_pos = 0;
                stream.frame_ready = true;
                return flush(stream, output);
            }
            Ok(None) => {}
            Err(code) => return code,
        }
    }
    if stream.in_len == split {
        return err(72);
    }
    1
}

fn flush(stream: &mut ZstdDStream<'_>, output: &mut ZstdOutBuffer<'_>) -> usize {
    let split = stream.workspace.len() / 2;
    while stream.out_pos < stream.out_len && output.pos < output.dst.len() {
        output.dst[output.pos] = stream.workspace[split + stream.out_pos];
        output.pos += 1;
        stream.out_pos += 1;
    }
    if stream.out_pos == stream.out_len {
        stream.frame_ready = false;
        stream.out_len = 0;
        stream.out_pos = 0;
        0
    } else {
        1
    }
}

fn is_skippable(src: &[u8]) -> bool {
    src.len() >= 4
        && u32::from_le_bytes([src[0], src[1], src[2], src[3]]) & MAGIC_SKIPPABLE_MASK
            == MAGIC_SKIPPABLE
}

fn frame_span(src: &[u8]) -> Result<Option<usize>, usize> {
    if src.len() < 4 {
        return Ok(None);
    }
    let magic = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
    if magic & MAGIC_SKIPPABLE_MASK == MAGIC_SKIPPABLE {
        if src.len() < 8 {
            return Ok(None);
        }
        let skip = u32::from_le_bytes([src[4], src[5], src[6], src[7]]) as usize;
        if src.len() < 8 + skip {
            return Ok(None);
        }
        return Ok(Some(8 + skip));
    }
    let header = frame_header_size(src)?;
    let Some(header) = header else {
        return Ok(None);
    };
    let mut pos = header;
    let checksum = src[4] & 0x04 != 0;
    loop {
        if src.len().saturating_sub(pos) < 3 {
            return Ok(None);
        }
        let bh =
            u32::from(src[pos]) | (u32::from(src[pos + 1]) << 8) | (u32::from(src[pos + 2]) << 16);
        pos += 3;
        let last = bh & 1 != 0;
        let kind = (bh >> 1) & 3;
        let size = (bh >> 3) as usize;
        let payload = if kind == 1 { 1 } else { size };
        if src.len().saturating_sub(pos) < payload {
            return Ok(None);
        }
        pos += payload;
        if last {
            break;
        }
    }
    if checksum {
        if src.len().saturating_sub(pos) < 4 {
            return Ok(None);
        }
        pos += 4;
    }
    Ok(Some(pos))
}

fn frame_header_size(src: &[u8]) -> Result<Option<usize>, usize> {
    if src.len() < 5 {
        return Ok(None);
    }
    let fhd = src[4];
    if fhd & 0x08 != 0 {
        return Err(err(14));
    }
    let single = fhd & 0x20 != 0;
    let mut size = 5usize;
    if !single {
        size += 1;
    }
    size += [0usize, 1, 2, 4][(fhd & 3) as usize];
    size += match fhd >> 6 {
        0 => usize::from(single),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if src.len() < size {
        Ok(None)
    } else {
        Ok(Some(size))
    }
}

fn err(code: u32) -> usize {
    0usize.wrapping_sub(code as usize)
}
