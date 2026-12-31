//! Deterministic, zero-allocation PackBits (TIFF / Apple TN1023 / PDF) run-length encoding codec.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum length of a single PackBits literal or repeat run.
pub const MAX_RUN_LEN: usize = 128;

/// PackBits no-op control byte (`0x80`).
pub const NOOP_BYTE: u8 = 0x80;

/// Compute an overflow-safe worst-case encoded byte length for `source_len` input bytes.
pub const fn max_encoded_len(source_len: usize) -> usize {
    let overhead = source_len.div_ceil(MAX_RUN_LEN);
    source_len.saturating_add(overhead)
}

fn write_byte(out: &mut [u8], pos: &mut usize, byte: u8) -> Result<(), Errno> {
    let slot = out.get_mut(*pos).ok_or(Errno::Einval)?;
    *slot = byte;
    *pos = pos.checked_add(1).ok_or(Errno::Einval)?;
    Ok(())
}

fn count_repeat(input: &[u8], start: usize) -> usize {
    let Some(&first) = input.get(start) else {
        return 0;
    };
    let mut len: usize = 1;
    while len < MAX_RUN_LEN {
        let idx = start.saturating_add(len);
        if input.get(idx).copied() == Some(first) {
            len = len.saturating_add(1);
        } else {
            break;
        }
    }
    len
}

/// Encode `input` using PackBits run-length encoding into `out`, returning bytes written.
pub fn packbits_encode(input: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let mut in_pos: usize = 0;
    let mut out_pos: usize = 0;

    while in_pos < input.len() {
        let repeat = count_repeat(input, in_pos);
        if repeat >= 2 {
            let val = input.get(in_pos).copied().ok_or(Errno::Einval)?;
            let header = 257u16
                .checked_sub(repeat as u16)
                .ok_or(Errno::Einval)? as u8;
            write_byte(out, &mut out_pos, header)?;
            write_byte(out, &mut out_pos, val)?;
            in_pos = in_pos.checked_add(repeat).ok_or(Errno::Einval)?;
            continue;
        }

        // Accumulate literal run up to 128 bytes, stopping before a run of 3+ equal bytes.
        let lit_start = in_pos;
        let mut lit_len: usize = 1;
        while lit_len < MAX_RUN_LEN {
            let next_pos = lit_start.saturating_add(lit_len);
            if next_pos >= input.len() {
                break;
            }
            if count_repeat(input, next_pos) >= 3 {
                break;
            }
            lit_len = lit_len.saturating_add(1);
        }

        let header = lit_len.checked_sub(1).ok_or(Errno::Einval)? as u8;
        write_byte(out, &mut out_pos, header)?;
        let lit_end = lit_start.checked_add(lit_len).ok_or(Errno::Einval)?;
        let src = input.get(lit_start..lit_end).ok_or(Errno::Einval)?;
        let dst_end = out_pos.checked_add(lit_len).ok_or(Errno::Einval)?;
        let dst = out.get_mut(out_pos..dst_end).ok_or(Errno::Einval)?;
        dst.copy_from_slice(src);
        out_pos = dst_end;
        in_pos = lit_end;
    }

    Ok(out_pos)
}

/// Decode PackBits-encoded `input` into `out`, returning bytes written.
///
/// Handles literal runs (`0..=127`), no-op (`128`), and repeat runs (`129..=255`).
/// Rejects truncated streams and undersized output buffers with `Errno::Einval`.
pub fn packbits_decode(input: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let mut in_pos: usize = 0;
    let mut out_pos: usize = 0;

    while let Some(&header) = input.get(in_pos) {
        in_pos = in_pos.checked_add(1).ok_or(Errno::Einval)?;
        if header == NOOP_BYTE {
            continue;
        }
        if header <= 127 {
            let count = usize::from(header).checked_add(1).ok_or(Errno::Einval)?;
            let in_end = in_pos.checked_add(count).ok_or(Errno::Einval)?;
            let src = input.get(in_pos..in_end).ok_or(Errno::Einval)?;
            let out_end = out_pos.checked_add(count).ok_or(Errno::Einval)?;
            let dst = out.get_mut(out_pos..out_end).ok_or(Errno::Einval)?;
            dst.copy_from_slice(src);
            in_pos = in_end;
            out_pos = out_end;
        } else {
            let count = 257usize
                .checked_sub(usize::from(header))
                .ok_or(Errno::Einval)?;
            let &val = input.get(in_pos).ok_or(Errno::Einval)?;
            in_pos = in_pos.checked_add(1).ok_or(Errno::Einval)?;
            let out_end = out_pos.checked_add(count).ok_or(Errno::Einval)?;
            let dst = out.get_mut(out_pos..out_end).ok_or(Errno::Einval)?;
            dst.fill(val);
            out_pos = out_end;
        }
    }

    Ok(out_pos)
}
