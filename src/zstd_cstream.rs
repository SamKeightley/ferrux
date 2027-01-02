// SPDX-License-Identifier: GPL-2.0+ OR BSD-3-Clause
//! Streaming Zstandard compression matching Linux `ZSTD_compressStream`.
//!
//! Input is buffered until `zstd_end_stream`, then the frame is drained through
//! the caller's output buffer. `zstd_flush_stream` drains bytes already produced.

use crate::zstd::zstd_is_error;
use crate::zstd_compress::{zstd_compress, zstd_compress_bound, zstd_compress_using_dict};
use crate::zstd_stream::{ZstdInBuffer, ZstdOutBuffer};

/// Linux `ZSTD_CStream` backed by a caller workspace.
#[derive(Debug)]
pub struct ZstdCStream<'a> {
    workspace: &'a mut [u8],
    dict: &'a [u8],
    in_len: usize,
    out_len: usize,
    out_pos: usize,
    ended: bool,
}

/// Bytes needed to buffer one frame and its compressed form.
pub fn zstd_cstream_workspace_bound() -> usize {
    256 * 1024
}

/// Linux `zstd_init_cstream`. `dict` may be empty.
pub fn zstd_init_cstream<'a>(workspace: &'a mut [u8], dict: &'a [u8]) -> Option<ZstdCStream<'a>> {
    if workspace.len() < 1024 {
        return None;
    }
    Some(ZstdCStream {
        workspace,
        dict,
        in_len: 0,
        out_len: 0,
        out_pos: 0,
        ended: false,
    })
}

/// Linux `zstd_reset_cstream`.
pub fn zstd_reset_cstream(stream: &mut ZstdCStream<'_>) -> usize {
    stream.in_len = 0;
    stream.out_len = 0;
    stream.out_pos = 0;
    stream.ended = false;
    0
}

/// Linux `zstd_compress_stream`. Buffers input and reports a hint.
pub fn zstd_compress_stream(
    stream: &mut ZstdCStream<'_>,
    output: &mut ZstdOutBuffer<'_>,
    input: &mut ZstdInBuffer<'_>,
) -> usize {
    if stream.ended || input.pos > input.src.len() || output.pos > output.dst.len() {
        return err(72);
    }
    let room = input_capacity(stream.workspace.len());
    while input.pos < input.src.len() && stream.in_len < room {
        stream.workspace[stream.in_len] = input.src[input.pos];
        stream.in_len += 1;
        input.pos += 1;
    }
    if input.pos < input.src.len() && stream.in_len == room {
        return err(70);
    }
    0
}

/// Linux `zstd_flush_stream`. Returns bytes still waiting in the output half.
pub fn zstd_flush_stream(stream: &mut ZstdCStream<'_>, output: &mut ZstdOutBuffer<'_>) -> usize {
    drain(stream, output)
}

/// Linux `zstd_end_stream`. Compresses buffered input, then drains the frame.
pub fn zstd_end_stream(stream: &mut ZstdCStream<'_>, output: &mut ZstdOutBuffer<'_>) -> usize {
    if !stream.ended {
        if let Err(code) = finish_frame(stream) {
            return code;
        }
        stream.ended = true;
    }
    drain(stream, output)
}

fn finish_frame(stream: &mut ZstdCStream<'_>) -> Result<(), usize> {
    let split = input_capacity(stream.workspace.len());
    if stream.workspace.len() <= split {
        return Err(err(1));
    }
    let bound = zstd_compress_bound(stream.in_len);
    if zstd_is_error(bound) || bound > stream.workspace.len() - split {
        return Err(err(70));
    }
    let (input, output) = stream.workspace.split_at_mut(split);
    let mut scratch = [0u8; 0];
    let _ = &mut scratch;
    let mut hash = [0u8; 64 * 1024];
    let written = if stream.dict.is_empty() {
        zstd_compress(&mut output[..bound], &input[..stream.in_len], &mut hash)
    } else {
        zstd_compress_using_dict(
            &mut output[..bound],
            &input[..stream.in_len],
            stream.dict,
            &mut hash,
        )
    };
    if zstd_is_error(written) {
        return Err(written);
    }
    stream.out_len = written;
    stream.out_pos = 0;
    Ok(())
}

fn drain(stream: &mut ZstdCStream<'_>, output: &mut ZstdOutBuffer<'_>) -> usize {
    if output.pos > output.dst.len() {
        return err(72);
    }
    let split = input_capacity(stream.workspace.len());
    while stream.out_pos < stream.out_len && output.pos < output.dst.len() {
        output.dst[output.pos] = stream.workspace[split + stream.out_pos];
        output.pos += 1;
        stream.out_pos += 1;
    }
    stream.out_len - stream.out_pos
}

fn input_capacity(workspace: usize) -> usize {
    workspace / 2
}

fn err(code: u32) -> usize {
    0usize.wrapping_sub(code as usize)
}
