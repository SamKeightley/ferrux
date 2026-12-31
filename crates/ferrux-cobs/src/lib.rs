//! Deterministic, zero-allocation COBS (Consistent Overhead Byte Stuffing) framing codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Returns the overflow-safe maximum encoded byte length for a payload of `source_len` bytes.
#[must_use]
pub const fn max_encoded_len(source_len: usize) -> usize {
    if source_len == 0 {
        1
    } else {
        source_len
            .saturating_add(source_len / 254)
            .saturating_add(1)
    }
}

/// Encodes `source` using standard COBS (zero sentinel) into `dest`.
///
/// Returns the number of bytes written to `dest`.
pub fn encode(source: &[u8], dest: &mut [u8]) -> Result<usize, Errno> {
    if dest.is_empty() {
        return Err(Errno::Eoverflow);
    }

    let mut read_idx: usize = 0;
    let mut write_idx: usize = 1;
    let mut code_idx: usize = 0;
    let mut code: u8 = 1;

    while let Some(&b) = source.get(read_idx) {
        read_idx = read_idx.saturating_add(1);
        if b == 0 {
            let code_slot = dest.get_mut(code_idx).ok_or(Errno::Eoverflow)?;
            *code_slot = code;
            code_idx = write_idx;
            write_idx = write_idx.checked_add(1).ok_or(Errno::Eoverflow)?;
            code = 1;
        } else {
            let dst = dest.get_mut(write_idx).ok_or(Errno::Eoverflow)?;
            *dst = b;
            write_idx = write_idx.checked_add(1).ok_or(Errno::Eoverflow)?;
            code = code.saturating_add(1);
            if code == 0xff && read_idx < source.len() {
                let code_slot = dest.get_mut(code_idx).ok_or(Errno::Eoverflow)?;
                *code_slot = code;
                code_idx = write_idx;
                write_idx = write_idx.checked_add(1).ok_or(Errno::Eoverflow)?;
                code = 1;
            }
        }
    }

    let code_slot = dest.get_mut(code_idx).ok_or(Errno::Eoverflow)?;
    *code_slot = code;
    Ok(write_idx)
}

/// Decodes a standard COBS (zero sentinel) frame from `source` into `dest`.
///
/// Returns the number of decoded bytes written to `dest`.
pub fn decode(source: &[u8], dest: &mut [u8]) -> Result<usize, Errno> {
    decode_with_sentinel(source, 0, dest)
}

/// Encodes `source` using the XOR-masked `sentinel` COBS variant into `dest`.
///
/// The resulting frame is guaranteed never to contain `sentinel`.
pub fn encode_with_sentinel(source: &[u8], sentinel: u8, dest: &mut [u8]) -> Result<usize, Errno> {
    let written = encode(source, dest)?;
    if sentinel != 0
        && let Some(slice) = dest.get_mut(..written)
    {
        for byte in slice {
            *byte ^= sentinel;
        }
    }
    Ok(written)
}

/// Decodes an XOR-masked `sentinel` COBS frame from `source` into `dest`.
///
/// Rejects empty frames, unexpected sentinel bytes, and truncated blocks with [`Errno::Einval`],
/// and undersized `dest` buffers with [`Errno::Eoverflow`].
pub fn decode_with_sentinel(source: &[u8], sentinel: u8, dest: &mut [u8]) -> Result<usize, Errno> {
    if source.is_empty() {
        return Err(Errno::Einval);
    }

    let mut read_idx: usize = 0;
    let mut write_idx: usize = 0;

    while let Some(&raw_code) = source.get(read_idx) {
        let code = raw_code ^ sentinel;
        if code == 0 {
            return Err(Errno::Einval);
        }
        read_idx = read_idx.saturating_add(1);

        let data_len = usize::from(code).saturating_sub(1);
        let end = read_idx.checked_add(data_len).ok_or(Errno::Einval)?;
        let chunk = source.get(read_idx..end).ok_or(Errno::Einval)?;

        for &raw in chunk {
            let b = raw ^ sentinel;
            if b == 0 {
                return Err(Errno::Einval);
            }
            let dst = dest.get_mut(write_idx).ok_or(Errno::Eoverflow)?;
            *dst = b;
            write_idx = write_idx.checked_add(1).ok_or(Errno::Eoverflow)?;
        }

        read_idx = end;
        if code < 0xff && read_idx < source.len() {
            let dst = dest.get_mut(write_idx).ok_or(Errno::Eoverflow)?;
            *dst = 0;
            write_idx = write_idx.checked_add(1).ok_or(Errno::Eoverflow)?;
        }
    }

    Ok(write_idx)
}
