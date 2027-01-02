// SPDX-License-Identifier: GPL-2.0+ OR BSD-3-Clause
//! Streaming Zstandard decompression matching Linux `ZSTD_decompressStream`.
//!
//! Input and output buffers may be any size. A return of 0 means the current
//! frame is fully decoded and flushed.

use crate::zstd::{zstd_decompress_using_dict, zstd_is_error};

const MAGIC: u32 = 0xFD2F_B528;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseStage {
    Magic,
    SkippableLen,
    SkippableSkip,
    FrameHeaderPrefix,
    FrameHeader,
    BlockHeader,
    BlockPayload,
    Checksum,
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
    stage: ParseStage,
    parse_pos: usize,
    need_bytes: usize,
    skip_remaining: usize,
    has_checksum: bool,
    last_block: bool,
}

impl ZstdDStream<'_> {
    fn reset_parser(&mut self) {
        self.in_len = 0;
        self.stage = ParseStage::Magic;
        self.parse_pos = 0;
        self.need_bytes = 4;
        self.skip_remaining = 0;
        self.has_checksum = false;
        self.last_block = false;
    }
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
        stage: ParseStage::Magic,
        parse_pos: 0,
        need_bytes: 4,
        skip_remaining: 0,
        has_checksum: false,
        last_block: false,
    })
}

/// Linux `zstd_reset_dstream`.
pub fn zstd_reset_dstream(stream: &mut ZstdDStream<'_>) -> usize {
    stream.reset_parser();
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
    loop {
        if stream.stage == ParseStage::SkippableSkip {
            let avail = input.src.len() - input.pos;
            let take = stream.skip_remaining.min(avail);
            input.pos += take;
            stream.skip_remaining -= take;
            if stream.skip_remaining > 0 {
                return 1;
            }
            stream.reset_parser();
            continue;
        }

        if stream.need_bytes > split {
            return err(72);
        }
        if stream.in_len < stream.need_bytes {
            let avail = input.src.len() - input.pos;
            if avail == 0 {
                return 1;
            }
            let take = (stream.need_bytes - stream.in_len).min(avail);
            stream.workspace[stream.in_len..stream.in_len + take]
                .copy_from_slice(&input.src[input.pos..input.pos + take]);
            stream.in_len += take;
            input.pos += take;
            if stream.in_len < stream.need_bytes {
                return 1;
            }
        }

        match advance_stage(stream) {
            Ok(false) => {}
            Ok(true) => {
                let frame_size = stream.parse_pos;
                let out_cap = stream.workspace.len() - split;
                let decoded = {
                    let (input_buf, output_buf) = stream.workspace.split_at_mut(split);
                    zstd_decompress_using_dict(
                        &mut output_buf[..out_cap],
                        &input_buf[..frame_size],
                        stream.dict,
                    )
                };
                stream.reset_parser();
                if zstd_is_error(decoded) {
                    return decoded;
                }
                stream.out_len = decoded;
                stream.out_pos = 0;
                stream.frame_ready = true;
                return flush(stream, output);
            }
            Err(code) => return code,
        }
    }
}

fn advance_stage(stream: &mut ZstdDStream<'_>) -> Result<bool, usize> {
    match stream.stage {
        ParseStage::Magic => {
            let ws = &stream.workspace;
            let magic = u32::from_le_bytes([ws[0], ws[1], ws[2], ws[3]]);
            if magic & MAGIC_SKIPPABLE_MASK == MAGIC_SKIPPABLE {
                stream.stage = ParseStage::SkippableLen;
                stream.need_bytes = 8;
            } else if magic == MAGIC {
                stream.stage = ParseStage::FrameHeaderPrefix;
                stream.need_bytes = 5;
            } else {
                return Err(err(10));
            }
            Ok(false)
        }
        ParseStage::SkippableLen => {
            let ws = &stream.workspace;
            let skip = u32::from_le_bytes([ws[4], ws[5], ws[6], ws[7]]) as usize;
            stream.in_len = 0;
            stream.parse_pos = 0;
            stream.need_bytes = 0;
            stream.skip_remaining = skip;
            stream.stage = ParseStage::SkippableSkip;
            Ok(false)
        }
        ParseStage::SkippableSkip => Ok(false),
        ParseStage::FrameHeaderPrefix => {
            let fhd = stream.workspace[4];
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
            stream.has_checksum = fhd & 0x04 != 0;
            stream.stage = ParseStage::FrameHeader;
            stream.need_bytes = size;
            Ok(false)
        }
        ParseStage::FrameHeader => {
            stream.parse_pos = stream.need_bytes;
            stream.stage = ParseStage::BlockHeader;
            stream.need_bytes = stream.parse_pos.checked_add(3).ok_or_else(|| err(20))?;
            Ok(false)
        }
        ParseStage::BlockHeader => {
            let pos = stream.parse_pos;
            let ws = &stream.workspace;
            let bh =
                u32::from(ws[pos]) | (u32::from(ws[pos + 1]) << 8) | (u32::from(ws[pos + 2]) << 16);
            let last = bh & 1 != 0;
            let kind = (bh >> 1) & 3;
            if kind == 3 {
                return Err(err(20));
            }
            let size = (bh >> 3) as usize;
            let payload = if kind == 1 { 1 } else { size };
            stream.parse_pos = pos + 3;
            stream.last_block = last;
            stream.stage = ParseStage::BlockPayload;
            stream.need_bytes = stream
                .parse_pos
                .checked_add(payload)
                .ok_or_else(|| err(20))?;
            Ok(false)
        }
        ParseStage::BlockPayload => {
            stream.parse_pos = stream.need_bytes;
            if stream.last_block {
                if stream.has_checksum {
                    stream.stage = ParseStage::Checksum;
                    stream.need_bytes = stream.parse_pos.checked_add(4).ok_or_else(|| err(20))?;
                    Ok(false)
                } else {
                    Ok(true)
                }
            } else {
                stream.stage = ParseStage::BlockHeader;
                stream.need_bytes = stream.parse_pos.checked_add(3).ok_or_else(|| err(20))?;
                Ok(false)
            }
        }
        ParseStage::Checksum => {
            stream.parse_pos = stream.need_bytes;
            Ok(true)
        }
    }
}

fn flush(stream: &mut ZstdDStream<'_>, output: &mut ZstdOutBuffer<'_>) -> usize {
    let split = stream.workspace.len() / 2;
    let take = (stream.out_len - stream.out_pos).min(output.dst.len() - output.pos);
    if take > 0 {
        output.dst[output.pos..output.pos + take].copy_from_slice(
            &stream.workspace[split + stream.out_pos..split + stream.out_pos + take],
        );
        output.pos += take;
        stream.out_pos += take;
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

fn err(code: u32) -> usize {
    0usize.wrapping_sub(code as usize)
}
