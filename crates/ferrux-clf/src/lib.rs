//! Deterministic, zero-allocation NCSA Common Log Format (CLF) access log line parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A borrowed NCSA Common Log Format (CLF) access log entry.
///
/// `bytes` is `None` when the size field is `-`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClfEntry<'a> {
    pub host: &'a [u8],
    pub ident: &'a [u8],
    pub authuser: &'a [u8],
    pub timestamp: &'a [u8],
    pub request: &'a [u8],
    pub status: u16,
    pub bytes: Option<u64>,
}

fn strip_eol(mut line: &[u8]) -> &[u8] {
    if let Some(rest) = line.strip_suffix(b"\n") {
        line = rest;
    }
    if let Some(rest) = line.strip_suffix(b"\r") {
        line = rest;
    }
    line
}

fn skip_spaces(mut buf: &[u8]) -> Result<&[u8], Errno> {
    let Some((&b, rest)) = buf.split_first() else {
        return Err(Errno::Einval);
    };
    if b != b' ' {
        return Err(Errno::Einval);
    }
    buf = rest;
    while let Some((&next, tail)) = buf.split_first() {
        if next == b' ' {
            buf = tail;
        } else {
            break;
        }
    }
    Ok(buf)
}

fn take_token(buf: &[u8]) -> Result<(&[u8], &[u8]), Errno> {
    let mut len = 0usize;
    while let Some(&b) = buf.get(len) {
        if b == b' ' {
            break;
        }
        len = len.checked_add(1).ok_or(Errno::Einval)?;
    }
    if len == 0 {
        return Err(Errno::Einval);
    }
    let tok = buf.get(..len).ok_or(Errno::Einval)?;
    let rest = buf.get(len..).ok_or(Errno::Einval)?;
    Ok((tok, rest))
}

fn take_delimited(buf: &[u8], open: u8, close: u8) -> Result<(&[u8], &[u8]), Errno> {
    let Some((&first, after_open)) = buf.split_first() else {
        return Err(Errno::Einval);
    };
    if first != open {
        return Err(Errno::Einval);
    }
    let mut len = 0usize;
    while let Some(&b) = after_open.get(len) {
        if b == close {
            if len == 0 {
                return Err(Errno::Einval);
            }
            let inner = after_open.get(..len).ok_or(Errno::Einval)?;
            let after_close_idx = len.checked_add(1).ok_or(Errno::Einval)?;
            let rest = after_open.get(after_close_idx..).ok_or(Errno::Einval)?;
            return Ok((inner, rest));
        }
        len = len.checked_add(1).ok_or(Errno::Einval)?;
    }
    Err(Errno::Einval)
}

fn parse_status(tok: &[u8]) -> Result<u16, Errno> {
    if tok.len() != 3 {
        return Err(Errno::Einval);
    }
    let mut val = 0u16;
    for &b in tok {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let digit = u16::from(b.wrapping_sub(b'0'));
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(Errno::Einval)?;
    }
    if !(100..=599).contains(&val) {
        return Err(Errno::Einval);
    }
    Ok(val)
}

fn parse_bytes(tok: &[u8]) -> Result<Option<u64>, Errno> {
    if tok == b"-" {
        return Ok(None);
    }
    if tok.is_empty() {
        return Err(Errno::Einval);
    }
    let mut val = 0u64;
    for &b in tok {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let digit = u64::from(b.wrapping_sub(b'0'));
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(Errno::Einval)?;
    }
    Ok(Some(val))
}

/// Parses a single NCSA Common Log Format (CLF) line.
///
/// Expected layout: `host ident authuser [timestamp] "request" status bytes`
/// with an optional trailing `\r\n` or `\n`. Rejects malformed brackets,
/// quotes, invalid HTTP status codes outside `100..=599`, invalid byte counts,
/// and trailing extra tokens with `Errno::Einval`.
pub fn parse_line(line: &[u8]) -> Result<ClfEntry<'_>, Errno> {
    let s = strip_eol(line);
    if s.is_empty() {
        return Err(Errno::Einval);
    }

    let (host, rest) = take_token(s)?;
    let rest = skip_spaces(rest)?;
    let (ident, rest) = take_token(rest)?;
    let rest = skip_spaces(rest)?;
    let (authuser, rest) = take_token(rest)?;
    let rest = skip_spaces(rest)?;
    let (timestamp, rest) = take_delimited(rest, b'[', b']')?;
    let rest = skip_spaces(rest)?;
    let (request, rest) = take_delimited(rest, b'"', b'"')?;
    let rest = skip_spaces(rest)?;
    let (status_tok, rest) = take_token(rest)?;
    let status = parse_status(status_tok)?;
    let rest = skip_spaces(rest)?;
    let (bytes_tok, rest) = take_token(rest)?;
    let bytes = parse_bytes(bytes_tok)?;

    if !rest.is_empty() {
        return Err(Errno::Einval);
    }

    Ok(ClfEntry {
        host,
        ident,
        authuser,
        timestamp,
        request,
        status,
        bytes,
    })
}