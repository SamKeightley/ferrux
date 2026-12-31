//! Deterministic, zero-allocation Redis RESP2 wire protocol frame parser and
//! encoder.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Redis RESP2 frame borrowing byte slices directly from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespFrame<'a> {
    /// Simple string (`+<bytes>\r\n`).
    SimpleString(&'a [u8]),
    /// Error string (`-<bytes>\r\n`).
    Error(&'a [u8]),
    /// Signed 64-bit integer (`:<i64>\r\n`).
    Integer(i64),
    /// Bulk string (`$<len>\r\n<bytes>\r\n`) or null bulk string (`$-1\r\n`).
    BulkString(Option<&'a [u8]>),
    /// Non-recursive array header (`*<count>\r\n`) or null array (`*-1\r\n`).
    ArrayHeader(Option<usize>),
}

/// Parses a single RESP2 frame from the front of `buf`.
///
/// Validates CRLF termination on every frame and bulk payload, rejects
/// malformed integers, negative lengths other than `-1`, unknown prefixes, and
/// truncated buffers with [`Errno::Einval`]. Returns `(frame, remaining)`.
pub fn parse_frame(buf: &[u8]) -> Result<(RespFrame<'_>, &[u8]), Errno> {
    let prefix = buf.first().copied().ok_or(Errno::Einval)?;
    let after_prefix = buf.get(1..).ok_or(Errno::Einval)?;
    let (line, rest) = read_crlf_line(after_prefix)?;

    match prefix {
        b'+' => Ok((RespFrame::SimpleString(line), rest)),
        b'-' => Ok((RespFrame::Error(line), rest)),
        b':' => {
            let val = parse_i64(line)?;
            Ok((RespFrame::Integer(val), rest))
        }
        b'$' => {
            let len_i64 = parse_i64(line)?;
            if len_i64 == -1 {
                return Ok((RespFrame::BulkString(None), rest));
            }
            if len_i64 < -1 {
                return Err(Errno::Einval);
            }
            let len = usize::try_from(len_i64).map_err(|_| Errno::Einval)?;
            let crlf_end = len.checked_add(2).ok_or(Errno::Einval)?;
            if rest.len() < crlf_end {
                return Err(Errno::Einval);
            }
            let data = rest.get(..len).ok_or(Errno::Einval)?;
            if rest.get(len..crlf_end) != Some(b"\r\n") {
                return Err(Errno::Einval);
            }
            let remaining = rest.get(crlf_end..).unwrap_or(&[]);
            Ok((RespFrame::BulkString(Some(data)), remaining))
        }
        b'*' => {
            let count_i64 = parse_i64(line)?;
            if count_i64 == -1 {
                return Ok((RespFrame::ArrayHeader(None), rest));
            }
            if count_i64 < -1 {
                return Err(Errno::Einval);
            }
            let count = usize::try_from(count_i64).map_err(|_| Errno::Einval)?;
            Ok((RespFrame::ArrayHeader(Some(count)), rest))
        }
        _ => Err(Errno::Einval),
    }
}

/// Encodes a RESP2 simple string (`+<data>\r\n`) into `out`.
///
/// Rejects embedded `\r` or `\n` with [`Errno::Einval`] and returns
/// [`Errno::Enomem`] if `out` is too small.
pub fn encode_simple_string(data: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if data.contains(&b'\r') || data.contains(&b'\n') {
        return Err(Errno::Einval);
    }
    let total = 1usize
        .checked_add(data.len())
        .and_then(|v| v.checked_add(2))
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;
    if let Some(b0) = dst.first_mut() {
        *b0 = b'+';
    }
    let data_end = 1usize.checked_add(data.len()).ok_or(Errno::Enomem)?;
    if let Some(s) = dst.get_mut(1..data_end) {
        s.copy_from_slice(data);
    }
    if let Some(crlf) = dst.get_mut(data_end..total) {
        crlf.copy_from_slice(b"\r\n");
    }
    Ok(total)
}

/// Encodes a RESP2 integer (`:<val>\r\n`) into `out`.
///
/// Returns [`Errno::Enomem`] if `out` is too small.
pub fn encode_integer(val: i64, out: &mut [u8]) -> Result<usize, Errno> {
    let mut digits = [0u8; 24];
    let slice = format_i64(val, &mut digits)?;
    let total = 1usize
        .checked_add(slice.len())
        .and_then(|v| v.checked_add(2))
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;
    if let Some(b0) = dst.first_mut() {
        *b0 = b':';
    }
    let num_end = 1usize.checked_add(slice.len()).ok_or(Errno::Enomem)?;
    if let Some(s) = dst.get_mut(1..num_end) {
        s.copy_from_slice(slice);
    }
    if let Some(crlf) = dst.get_mut(num_end..total) {
        crlf.copy_from_slice(b"\r\n");
    }
    Ok(total)
}

/// Encodes a RESP2 bulk string (`$<len>\r\n<data>\r\n` or `$-1\r\n`) into `out`.
///
/// Returns [`Errno::Enomem`] if `out` is too small.
pub fn encode_bulk_string(data: Option<&[u8]>, out: &mut [u8]) -> Result<usize, Errno> {
    let Some(bytes) = data else {
        let null_lit = b"$-1\r\n";
        let dst = out.get_mut(..null_lit.len()).ok_or(Errno::Enomem)?;
        dst.copy_from_slice(null_lit);
        return Ok(null_lit.len());
    };
    let mut digits = [0u8; 24];
    let len_slice = format_usize(bytes.len(), &mut digits)?;
    let hdr_len = 1usize
        .checked_add(len_slice.len())
        .and_then(|v| v.checked_add(2))
        .ok_or(Errno::Enomem)?;
    let total = hdr_len
        .checked_add(bytes.len())
        .and_then(|v| v.checked_add(2))
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(b0) = dst.first_mut() {
        *b0 = b'$';
    }
    let num_end = 1usize.checked_add(len_slice.len()).ok_or(Errno::Enomem)?;
    if let Some(s) = dst.get_mut(1..num_end) {
        s.copy_from_slice(len_slice);
    }
    if let Some(crlf) = dst.get_mut(num_end..hdr_len) {
        crlf.copy_from_slice(b"\r\n");
    }
    let data_end = hdr_len.checked_add(bytes.len()).ok_or(Errno::Enomem)?;
    if let Some(s) = dst.get_mut(hdr_len..data_end) {
        s.copy_from_slice(bytes);
    }
    if let Some(crlf) = dst.get_mut(data_end..total) {
        crlf.copy_from_slice(b"\r\n");
    }
    Ok(total)
}

/// Encodes a RESP2 array header (`*<count>\r\n` or `*-1\r\n`) into `out`.
///
/// Returns [`Errno::Enomem`] if `out` is too small.
pub fn encode_array_header(count: Option<usize>, out: &mut [u8]) -> Result<usize, Errno> {
    let Some(n) = count else {
        let null_lit = b"*-1\r\n";
        let dst = out.get_mut(..null_lit.len()).ok_or(Errno::Enomem)?;
        dst.copy_from_slice(null_lit);
        return Ok(null_lit.len());
    };
    let mut digits = [0u8; 24];
    let slice = format_usize(n, &mut digits)?;
    let total = 1usize
        .checked_add(slice.len())
        .and_then(|v| v.checked_add(2))
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;
    if let Some(b0) = dst.first_mut() {
        *b0 = b'*';
    }
    let num_end = 1usize.checked_add(slice.len()).ok_or(Errno::Enomem)?;
    if let Some(s) = dst.get_mut(1..num_end) {
        s.copy_from_slice(slice);
    }
    if let Some(crlf) = dst.get_mut(num_end..total) {
        crlf.copy_from_slice(b"\r\n");
    }
    Ok(total)
}

fn read_crlf_line(buf: &[u8]) -> Result<(&[u8], &[u8]), Errno> {
    let mut i = 0usize;
    while i < buf.len() {
        let b = buf.get(i).copied().ok_or(Errno::Einval)?;
        if b == b'\r' {
            let next_i = i.checked_add(1).ok_or(Errno::Einval)?;
            if buf.get(next_i).copied() == Some(b'\n') {
                let line = buf.get(..i).ok_or(Errno::Einval)?;
                let rest_start = next_i.checked_add(1).ok_or(Errno::Einval)?;
                let rest = buf.get(rest_start..).unwrap_or(&[]);
                return Ok((line, rest));
            }
            return Err(Errno::Einval);
        }
        i = i.checked_add(1).ok_or(Errno::Einval)?;
    }
    Err(Errno::Einval)
}

fn parse_i64(bytes: &[u8]) -> Result<i64, Errno> {
    if bytes.is_empty() {
        return Err(Errno::Einval);
    }
    let (neg, digits) = if bytes.first().copied() == Some(b'-') {
        (true, bytes.get(1..).ok_or(Errno::Einval)?)
    } else if bytes.first().copied() == Some(b'+') {
        (false, bytes.get(1..).ok_or(Errno::Einval)?)
    } else {
        (false, bytes)
    };
    if digits.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc = 0i64;
    for b in digits {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = i64::from(b.wrapping_sub(b'0'));
        acc = acc.checked_mul(10).ok_or(Errno::Einval)?;
        acc = if neg {
            acc.checked_sub(d).ok_or(Errno::Einval)?
        } else {
            acc.checked_add(d).ok_or(Errno::Einval)?
        };
    }
    Ok(acc)
}

fn format_i64(val: i64, buf: &mut [u8; 24]) -> Result<&[u8], Errno> {
    let neg = val < 0;
    let abs = val.unsigned_abs();
    let mut pos = buf.len();
    let mut n = abs;
    if n == 0 {
        pos = pos.checked_sub(1).ok_or(Errno::Enomem)?;
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0';
        }
    } else {
        while n > 0 {
            pos = pos.checked_sub(1).ok_or(Errno::Enomem)?;
            let digit = u8::try_from(n.checked_rem(10).unwrap_or(0)).unwrap_or(0);
            if let Some(slot) = buf.get_mut(pos) {
                *slot = b'0'.wrapping_add(digit);
            }
            n = n.checked_div(10).unwrap_or(0);
        }
    }
    if neg {
        pos = pos.checked_sub(1).ok_or(Errno::Enomem)?;
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'-';
        }
    }
    buf.get(pos..).ok_or(Errno::Enomem)
}

fn format_usize(mut n: usize, buf: &mut [u8; 24]) -> Result<&[u8], Errno> {
    let mut pos = buf.len();
    if n == 0 {
        pos = pos.checked_sub(1).ok_or(Errno::Enomem)?;
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0';
        }
    } else {
        while n > 0 {
            pos = pos.checked_sub(1).ok_or(Errno::Enomem)?;
            let digit = u8::try_from(n.checked_rem(10).unwrap_or(0)).unwrap_or(0);
            if let Some(slot) = buf.get_mut(pos) {
                *slot = b'0'.wrapping_add(digit);
            }
            n = n.checked_div(10).unwrap_or(0);
        }
    }
    buf.get(pos..).ok_or(Errno::Enomem)
}
