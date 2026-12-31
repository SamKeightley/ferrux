//! Deterministic, zero-allocation HTTP Byte Range and Content-Range header
//! parser and formatter (RFC 9110 §14.1–§14.4).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A parsed HTTP byte range specifier from a `Range` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRangeSpec {
    FromTo { start: u64, end: u64 },
    FromStart { start: u64 },
    Suffix { length: u64 },
}

/// Inclusive resolved byte range bounds against a known resource length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedRange {
    pub start: u64,
    pub end: u64,
}

/// Structured HTTP `Content-Range` header value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentRange {
    Bytes {
        start: u64,
        end: u64,
        complete_length: Option<u64>,
    },
    Unsatisfied {
        complete_length: u64,
    },
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn parse_u64(bytes: &[u8]) -> Result<u64, Errno> {
    if bytes.is_empty() {
        return Err(Errno::Einval);
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let digit = u64::from(b.wrapping_sub(b'0'));
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(Errno::Einval)?;
    }
    Ok(val)
}

fn split_dash(s: &[u8]) -> Result<(&[u8], &[u8]), Errno> {
    let mut idx = 0usize;
    while let Some(&b) = s.get(idx) {
        if b == b'-' {
            let left = s.get(..idx).ok_or(Errno::Einval)?;
            let right_start = idx.checked_add(1).ok_or(Errno::Einval)?;
            let right = s.get(right_start..).ok_or(Errno::Einval)?;
            return Ok((left, right));
        }
        idx = idx.checked_add(1).ok_or(Errno::Einval)?;
    }
    Err(Errno::Einval)
}

/// Parses an HTTP `Range` header value (requiring the `bytes=` prefix) into `out`.
///
/// Returns the number of `ByteRangeSpec` items written. Rejects inverted ranges
/// (`start > end`), empty `-`, zero-length suffix (`-0`), non-digits, integer
/// overflow, or empty spec lists with `Errno::Einval`, and returns
/// `Errno::Enomem` if `out` cannot hold all parsed specs.
pub fn parse_range_header(val: &[u8], out: &mut [ByteRangeSpec]) -> Result<usize, Errno> {
    let trimmed = trim_ows(val);
    let rest = trimmed.strip_prefix(b"bytes=").ok_or(Errno::Einval)?;
    if rest.is_empty() {
        return Err(Errno::Einval);
    }

    let mut count = 0usize;
    for part in rest.split(|&b| b == b',') {
        let spec_bytes = trim_ows(part);
        let (left, right) = split_dash(spec_bytes)?;
        let spec = match (left.is_empty(), right.is_empty()) {
            (true, true) => return Err(Errno::Einval),
            (true, false) => {
                let length = parse_u64(right)?;
                if length == 0 {
                    return Err(Errno::Einval);
                }
                ByteRangeSpec::Suffix { length }
            }
            (false, true) => {
                let start = parse_u64(left)?;
                ByteRangeSpec::FromStart { start }
            }
            (false, false) => {
                let start = parse_u64(left)?;
                let end = parse_u64(right)?;
                if start > end {
                    return Err(Errno::Einval);
                }
                ByteRangeSpec::FromTo { start, end }
            }
        };
        let slot = out.get_mut(count).ok_or(Errno::Enomem)?;
        *slot = spec;
        count = count.checked_add(1).ok_or(Errno::Enomem)?;
    }

    if count == 0 {
        return Err(Errno::Einval);
    }
    Ok(count)
}

/// Resolves a `ByteRangeSpec` against a resource of `total_len` bytes.
///
/// Returns `None` when the range is unsatisfiable (`total_len == 0`,
/// `start >= total_len`, `start > end`, or zero-length suffix). Clamps `end`
/// to `total_len - 1`.
pub fn resolve_range(spec: ByteRangeSpec, total_len: u64) -> Option<ResolvedRange> {
    if total_len == 0 {
        return None;
    }
    let max_end = total_len.checked_sub(1)?;
    match spec {
        ByteRangeSpec::FromTo { start, end } => {
            if start > end || start >= total_len {
                None
            } else {
                Some(ResolvedRange {
                    start,
                    end: end.min(max_end),
                })
            }
        }
        ByteRangeSpec::FromStart { start } => {
            if start >= total_len {
                None
            } else {
                Some(ResolvedRange {
                    start,
                    end: max_end,
                })
            }
        }
        ByteRangeSpec::Suffix { length } => {
            if length == 0 {
                None
            } else {
                Some(ResolvedRange {
                    start: total_len.saturating_sub(length),
                    end: max_end,
                })
            }
        }
    }
}

fn write_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) -> Result<(), Errno> {
    let end = pos.checked_add(src.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(*pos..end).ok_or(Errno::Enomem)?;
    dst.copy_from_slice(src);
    *pos = end;
    Ok(())
}

fn write_u64(out: &mut [u8], pos: &mut usize, mut val: u64) -> Result<(), Errno> {
    let mut tmp = [0u8; 20];
    let mut idx = tmp.len();
    if val == 0 {
        return write_bytes(out, pos, b"0");
    }
    while val > 0 {
        idx = idx.checked_sub(1).ok_or(Errno::Enomem)?;
        let digit = (val % 10) as u8;
        let slot = tmp.get_mut(idx).ok_or(Errno::Enomem)?;
        *slot = b'0'.wrapping_add(digit);
        val /= 10;
    }
    let digits = tmp.get(idx..).ok_or(Errno::Enomem)?;
    write_bytes(out, pos, digits)
}

/// Formats an HTTP `Content-Range` header value into `out`.
///
/// Formats `bytes start-end/total`, `bytes start-end/*`, or `bytes */total`.
/// Returns `Errno::Einval` when `start > end` or `end >= complete_length`, and
/// `Errno::Enomem` if `out` is too short.
pub fn format_content_range(cr: ContentRange, out: &mut [u8]) -> Result<usize, Errno> {
    let mut pos = 0usize;
    match cr {
        ContentRange::Bytes {
            start,
            end,
            complete_length,
        } => {
            if start > end {
                return Err(Errno::Einval);
            }
            if let Some(total) = complete_length
                && end >= total
            {
                return Err(Errno::Einval);
            }
            write_bytes(out, &mut pos, b"bytes ")?;
            write_u64(out, &mut pos, start)?;
            write_bytes(out, &mut pos, b"-")?;
            write_u64(out, &mut pos, end)?;
            write_bytes(out, &mut pos, b"/")?;
            match complete_length {
                Some(total) => write_u64(out, &mut pos, total)?,
                None => write_bytes(out, &mut pos, b"*")?,
            }
        }
        ContentRange::Unsatisfied { complete_length } => {
            write_bytes(out, &mut pos, b"bytes */")?;
            write_u64(out, &mut pos, complete_length)?;
        }
    }
    Ok(pos)
}
