//! Deterministic, zero-allocation HTTP/1.1 Chunked Transfer-Encoding (RFC 9112 §7.1) codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single decoded HTTP/1.1 chunk borrowing slices directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chunk<'a> {
    /// Non-empty data chunk with optional chunk extension (without the leading `;`).
    Data {
        /// Decoded chunk payload bytes.
        data: &'a [u8],
        /// Optional chunk extension slice after `;` (empty if none).
        ext: &'a [u8],
    },
    /// Terminating zero-length chunk with optional raw trailer section.
    End {
        /// Raw trailer headers block (excluding the terminating `\r\n\r\n`).
        trailers: &'a [u8],
    },
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    let last_start = haystack.len().checked_sub(needle.len())?;
    let mut i = 0usize;
    while i <= last_start {
        let end = i.checked_add(needle.len())?;
        if haystack.get(i..end) == Some(needle) {
            return Some(i);
        }
        i = i.checked_add(1)?;
    }
    None
}

fn parse_hex_size(bytes: &[u8]) -> Result<usize, Errno> {
    if bytes.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc = 0usize;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => b.checked_sub(b'0').ok_or(Errno::Einval)?,
            b'a'..=b'f' => b
                .checked_sub(b'a')
                .and_then(|v| v.checked_add(10))
                .ok_or(Errno::Einval)?,
            b'A'..=b'F' => b
                .checked_sub(b'A')
                .and_then(|v| v.checked_add(10))
                .ok_or(Errno::Einval)?,
            _ => return Err(Errno::Einval),
        };
        acc = acc
            .checked_mul(16)
            .and_then(|v| v.checked_add(usize::from(digit)))
            .ok_or(Errno::Einval)?;
    }
    Ok(acc)
}

/// Decodes the next HTTP/1.1 chunk from `buf`.
///
/// Parses `<hex-size>[;ext]\r\n<data>\r\n`, returning `Ok(Some((Chunk::Data { .. }, rest)))`.
/// On `0[;ext]\r\n`, parses the optional trailer section terminated by `\r\n` and returns
/// `Ok(Some((Chunk::End { trailers }, rest)))`. Returns `Ok(None)` when `buf` is empty, and
/// [`Errno::Einval`] on invalid hex sizes, overflow, missing CRLFs, or truncated input.
pub fn next_chunk(buf: &[u8]) -> Result<Option<(Chunk<'_>, &[u8])>, Errno> {
    if buf.is_empty() {
        return Ok(None);
    }

    let line_end = find_bytes(buf, b"\r\n").ok_or(Errno::Einval)?;
    let size_line = buf.get(..line_end).ok_or(Errno::Einval)?;
    let after_line_idx = line_end.checked_add(2).ok_or(Errno::Einval)?;
    let after_line = buf.get(after_line_idx..).ok_or(Errno::Einval)?;

    let (size_hex, ext) = match size_line.iter().position(|&b| b == b';') {
        Some(semi) => {
            let h = size_line.get(..semi).ok_or(Errno::Einval)?;
            let ext_idx = semi.checked_add(1).ok_or(Errno::Einval)?;
            let e = size_line.get(ext_idx..).ok_or(Errno::Einval)?;
            (h, e)
        }
        None => (size_line, &[][..]),
    };

    let size = parse_hex_size(size_hex)?;

    if size == 0 {
        if let Some(rest) = after_line.strip_prefix(b"\r\n") {
            return Ok(Some((Chunk::End { trailers: &[] }, rest)));
        }
        let end_idx = find_bytes(after_line, b"\r\n\r\n").ok_or(Errno::Einval)?;
        let trailers = after_line.get(..end_idx).ok_or(Errno::Einval)?;
        let rest_idx = end_idx.checked_add(4).ok_or(Errno::Einval)?;
        let rest = after_line.get(rest_idx..).ok_or(Errno::Einval)?;
        return Ok(Some((Chunk::End { trailers }, rest)));
    }

    let data = after_line.get(..size).ok_or(Errno::Einval)?;
    let after_data = after_line.get(size..).ok_or(Errno::Einval)?;
    let rest = after_data.strip_prefix(b"\r\n").ok_or(Errno::Einval)?;

    Ok(Some((Chunk::Data { data, ext }, rest)))
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Encodes `data` as an HTTP/1.1 chunk into `out`, returning the number of bytes written.
///
/// Writes `<HEX-SIZE>\r\n<data>\r\n` using uppercase hexadecimal digits. When `data` is empty,
/// writes the terminating chunk `0\r\n\r\n`. Returns [`Errno::Enomem`] if `out` is too short.
pub fn encode_chunk(data: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if data.is_empty() {
        let end = b"0\r\n\r\n";
        out.get_mut(..end.len())
            .ok_or(Errno::Enomem)?
            .copy_from_slice(end);
        return Ok(end.len());
    }

    let mut hex_buf = [0u8; 16];
    let mut n = data.len();
    let mut pos = hex_buf.len();
    while n > 0 {
        let digit = n & 0x0F;
        n >>= 4;
        pos = pos.checked_sub(1).ok_or(Errno::Enomem)?;
        let ch = HEX_UPPER.get(digit).copied().ok_or(Errno::Enomem)?;
        *hex_buf.get_mut(pos).ok_or(Errno::Enomem)? = ch;
    }
    let hex = hex_buf.get(pos..).ok_or(Errno::Enomem)?;

    let after_hex = hex.len();
    let after_hdr = after_hex.checked_add(2).ok_or(Errno::Enomem)?;
    let after_data = after_hdr.checked_add(data.len()).ok_or(Errno::Enomem)?;
    let total = after_data.checked_add(2).ok_or(Errno::Enomem)?;

    out.get_mut(..after_hex)
        .ok_or(Errno::Enomem)?
        .copy_from_slice(hex);
    out.get_mut(after_hex..after_hdr)
        .ok_or(Errno::Enomem)?
        .copy_from_slice(b"\r\n");
    out.get_mut(after_hdr..after_data)
        .ok_or(Errno::Enomem)?
        .copy_from_slice(data);
    out.get_mut(after_data..total)
        .ok_or(Errno::Enomem)?
        .copy_from_slice(b"\r\n");

    Ok(total)
}
