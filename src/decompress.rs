// SPDX-License-Identifier: GPL-2.0
//! Compressed-stream dispatcher matching Linux `lib/decompress.c`.
//!
//! `decompress_method` selects a format from the first two magic bytes.
//! `decompress` calls a decoder already present in this crate. LZ4 is detected
//! by magic, and its container wrapper is not ported yet.

use crate::bunzip2::bunzip2;
use crate::gunzip::gunzip;
use crate::unlzma::unlzma;
use crate::unlzo::unlzo;
use crate::xz_dec::{XzDec, XzMode, XzRet};
use crate::zstd::{zstd_decompress, zstd_is_error};

/// A format named by Linux `compressed_formats`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecompressFormat {
    /// gzip, magic `1f 8b` or `1f 9e`.
    Gzip,
    /// bzip2, magic `42 5a`.
    Bzip2,
    /// LZMA-alone, magic `5d 00`.
    Lzma,
    /// xz, magic `fd 37`.
    Xz,
    /// lzop, magic `89 4c`.
    Lzo,
    /// LZ4 legacy frame, magic `02 21`.
    Lz4,
    /// zstd, magic `28 b5`.
    Zstd,
}

/// Result of Linux `decompress_method`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecompressMatch {
    /// Format name, or `None` when the input is shorter than two bytes or unmatched.
    pub name: Option<&'static str>,
    /// Decoder selected for that name. `None` when unmatched.
    pub format: Option<DecompressFormat>,
}

/// Caller buffers used by bzip2, LZMA, and xz.
pub struct DecompressWorkspace<'a> {
    /// Burrows-Wheeler buffer for `bunzip2`.
    pub bzip2: &'a mut [u32],
    /// Probability model for `unlzma`.
    pub lzma: &'a mut [u16],
    /// Dictionary buffer for `xz_dec`.
    pub xz: &'a mut [u8],
}

/// Linux `decompress_method`.
pub fn decompress_method(input: &[u8]) -> DecompressMatch {
    if input.len() < 2 {
        return DecompressMatch {
            name: None,
            format: None,
        };
    }
    let magic = [input[0], input[1]];
    let (name, format) = match magic {
        [0x1f, 0x8b] | [0x1f, 0x9e] => ("gzip", DecompressFormat::Gzip),
        [0x42, 0x5a] => ("bzip2", DecompressFormat::Bzip2),
        [0x5d, 0x00] => ("lzma", DecompressFormat::Lzma),
        [0xfd, 0x37] => ("xz", DecompressFormat::Xz),
        [0x89, 0x4c] => ("lzo", DecompressFormat::Lzo),
        [0x02, 0x21] => ("lz4", DecompressFormat::Lz4),
        [0x28, 0xb5] => ("zstd", DecompressFormat::Zstd),
        _ => {
            return DecompressMatch {
                name: None,
                format: None,
            };
        }
    };
    DecompressMatch {
        name: Some(name),
        format: Some(format),
    }
}

/// Decompress `input` with the decoder selected by `decompress_method`.
///
/// Returns the number of bytes written. LZ4 returns `Err(-2)` because that
/// container wrapper is not in this crate yet.
pub fn decompress(
    input: &[u8],
    output: &mut [u8],
    workspace: &mut DecompressWorkspace<'_>,
) -> Result<usize, i32> {
    match decompress_method(input).format {
        Some(DecompressFormat::Gzip) => gunzip(input, output),
        Some(DecompressFormat::Bzip2) => bunzip2(input, output, workspace.bzip2),
        Some(DecompressFormat::Lzma) => unlzma(input, output, workspace.lzma),
        Some(DecompressFormat::Xz) => unxz(input, output, workspace.xz),
        Some(DecompressFormat::Lzo) => unlzo(input, output),
        Some(DecompressFormat::Zstd) => unzstd(input, output),
        Some(DecompressFormat::Lz4) => Err(-2),
        None => Err(-1),
    }
}

fn unxz(input: &[u8], output: &mut [u8], dict: &mut [u8]) -> Result<usize, i32> {
    let mut dec = XzDec::new(XzMode::Single, 0);
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    match dec.run(input, &mut in_pos, output, &mut out_pos, dict) {
        XzRet::StreamEnd => Ok(out_pos),
        XzRet::Ok
        | XzRet::MemlimitError
        | XzRet::FormatError
        | XzRet::OptionsError
        | XzRet::DataError
        | XzRet::BufError => Err(-1),
    }
}

fn unzstd(input: &[u8], output: &mut [u8]) -> Result<usize, i32> {
    let written = zstd_decompress(output, input);
    if zstd_is_error(written) {
        Err(-1)
    } else {
        Ok(written)
    }
}

#[cfg(test)]
#[path = "decompress_tests.rs"]
mod tests;
