//! Deterministic, zero-allocation RFC 1055 SLIP (Serial Line IP) framing codec.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// SLIP frame terminator byte (`END = 0xC0`).
pub const END: u8 = 0xC0;

/// SLIP escape prefix byte (`ESC = 0xDB`).
pub const ESC: u8 = 0xDB;

/// Escaped representation of [`END`] following [`ESC`] (`ESC_END = 0xDC`).
pub const ESC_END: u8 = 0xDC;

/// Escaped representation of [`ESC`] following [`ESC`] (`ESC_ESC = 0xDD`).
pub const ESC_ESC: u8 = 0xDD;

/// Compute the overflow-safe maximum encoded byte length for `source_len` payload bytes,
/// accounting for optional leading `END`, worst-case escaping, and trailing `END`.
pub const fn max_encoded_len(source_len: usize) -> usize {
    source_len.saturating_mul(2).saturating_add(2)
}

fn write_byte(dest: &mut [u8], pos: &mut usize, byte: u8) -> Result<(), Errno> {
    let slot = dest.get_mut(*pos).ok_or(Errno::Einval)?;
    *slot = byte;
    *pos = pos.checked_add(1).ok_or(Errno::Einval)?;
    Ok(())
}

fn encode_inner(source: &[u8], dest: &mut [u8], leading_end: bool) -> Result<usize, Errno> {
    let mut out_pos: usize = 0;
    if leading_end {
        write_byte(dest, &mut out_pos, END)?;
    }
    for &b in source {
        match b {
            END => {
                write_byte(dest, &mut out_pos, ESC)?;
                write_byte(dest, &mut out_pos, ESC_END)?;
            }
            ESC => {
                write_byte(dest, &mut out_pos, ESC)?;
                write_byte(dest, &mut out_pos, ESC_ESC)?;
            }
            other => {
                write_byte(dest, &mut out_pos, other)?;
            }
        }
    }
    write_byte(dest, &mut out_pos, END)?;
    Ok(out_pos)
}

/// Encode `source` into `dest` with a trailing [`END`] byte, returning bytes written.
pub fn encode(source: &[u8], dest: &mut [u8]) -> Result<usize, Errno> {
    encode_inner(source, dest, false)
}

/// Encode `source` into `dest` with both leading and trailing [`END`] bytes, returning bytes written.
pub fn encode_with_leading_end(source: &[u8], dest: &mut [u8]) -> Result<usize, Errno> {
    encode_inner(source, dest, true)
}

/// Decode a single SLIP frame from `source` into `dest`.
///
/// Returns `(bytes_written, bytes_consumed)` including the terminating [`END`] byte.
/// Rejects dangling [`ESC`], invalid escape sequences, missing [`END`], and undersized `dest`.
pub fn decode(source: &[u8], dest: &mut [u8]) -> Result<(usize, usize), Errno> {
    let mut out_pos: usize = 0;
    let mut in_pos: usize = 0;
    let mut escaped = false;

    while let Some(&b) = source.get(in_pos) {
        in_pos = in_pos.checked_add(1).ok_or(Errno::Einval)?;
        if escaped {
            let decoded = match b {
                ESC_END => END,
                ESC_ESC => ESC,
                _ => return Err(Errno::Einval),
            };
            write_byte(dest, &mut out_pos, decoded)?;
            escaped = false;
            continue;
        }
        match b {
            END => return Ok((out_pos, in_pos)),
            ESC => escaped = true,
            other => write_byte(dest, &mut out_pos, other)?,
        }
    }

    // Either dangling ESC or missing terminating END.
    Err(Errno::Einval)
}