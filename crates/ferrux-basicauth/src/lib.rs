//! Deterministic, zero-allocation HTTP `Authorization` header parser and
//! encoder for Basic (RFC 7617) and Bearer (RFC 6750) schemes, with
//! self-contained standard Base64.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Parsed HTTP `Authorization` header scheme and raw token slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme<'a> {
    Basic(&'a [u8]),
    Bearer(&'a [u8]),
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

fn is_valid_token_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7f
}

/// Parses an HTTP `Authorization` header value into `AuthScheme`.
///
/// Trims ASCII OWS, matches `Basic` or `Bearer` case-insensitively, requires
/// one or more ASCII spaces before a non-empty token containing only printable
/// non-whitespace ASCII bytes (`0x21..=0x7e`). Rejects unknown schemes,
/// missing tokens, or invalid bytes with `Errno::Einval`.
pub fn parse_authorization(val: &[u8]) -> Result<AuthScheme<'_>, Errno> {
    let s = trim_ows(val);
    let mut scheme_len = 0usize;
    while let Some(&b) = s.get(scheme_len) {
        if b == b' ' {
            break;
        }
        scheme_len = scheme_len.checked_add(1).ok_or(Errno::Einval)?;
    }
    if scheme_len == 0 {
        return Err(Errno::Einval);
    }

    let scheme = s.get(..scheme_len).ok_or(Errno::Einval)?;
    let mut rest = s.get(scheme_len..).ok_or(Errno::Einval)?;
    let mut spaces = 0usize;
    while let Some((&b, tail)) = rest.split_first() {
        if b == b' ' {
            spaces = spaces.checked_add(1).ok_or(Errno::Einval)?;
            rest = tail;
        } else {
            break;
        }
    }
    if spaces == 0 || rest.is_empty() {
        return Err(Errno::Einval);
    }
    if !rest.iter().all(|&b| is_valid_token_byte(b)) {
        return Err(Errno::Einval);
    }

    if scheme.eq_ignore_ascii_case(b"Basic") {
        Ok(AuthScheme::Basic(rest))
    } else if scheme.eq_ignore_ascii_case(b"Bearer") {
        Ok(AuthScheme::Bearer(rest))
    } else {
        Err(Errno::Einval)
    }
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b.wrapping_sub(b'A')),
        b'a'..=b'z' => Some(b.wrapping_sub(b'a').wrapping_add(26)),
        b'0'..=b'9' => Some(b.wrapping_sub(b'0').wrapping_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_char(idx: u8) -> Result<u8, Errno> {
    B64_ALPHABET
        .get(usize::from(idx & 0x3f))
        .copied()
        .ok_or(Errno::Einval)
}

fn write_byte(out: &mut [u8], pos: &mut usize, b: u8) -> Result<(), Errno> {
    let slot = out.get_mut(*pos).ok_or(Errno::Enomem)?;
    *slot = b;
    *pos = pos.checked_add(1).ok_or(Errno::Enomem)?;
    Ok(())
}

fn write_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) -> Result<(), Errno> {
    let end = pos.checked_add(src.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(*pos..end).ok_or(Errno::Enomem)?;
    dst.copy_from_slice(src);
    *pos = end;
    Ok(())
}

/// Decodes a standard Base64 Basic auth token into `out` and splits on the
/// first `:` into `(user, pass)`.
///
/// Rejects invalid Base64, misplaced padding, or missing `:` with
/// `Errno::Einval`, and returns `Errno::Enomem` if `out` is too short.
pub fn decode_basic<'a>(token: &[u8], out: &'a mut [u8]) -> Result<(&'a [u8], &'a [u8]), Errno> {
    if token.is_empty() || token.len() % 4 != 0 {
        return Err(Errno::Einval);
    }

    let mut pos = 0usize;
    let (chunks, remainder) = token.as_chunks::<4>();
    if !remainder.is_empty() {
        return Err(Errno::Einval);
    }
    let total_chunks = chunks.len();
    for (chunk_idx, &[c0, c1, c2, c3]) in chunks.iter().enumerate() {
        let v0 = b64_val(c0).ok_or(Errno::Einval)?;
        let v1 = b64_val(c1).ok_or(Errno::Einval)?;

        let is_last = chunk_idx.checked_add(1) == Some(total_chunks);
        let b0 = (v0 << 2) | (v1 >> 4);
        write_byte(out, &mut pos, b0)?;

        match (c2, c3) {
            (b'=', b'=') => {
                if !is_last {
                    return Err(Errno::Einval);
                }
            }
            (b'=', _) => {
                return Err(Errno::Einval);
            }
            (_, b'=') => {
                if !is_last {
                    return Err(Errno::Einval);
                }
                let v2 = b64_val(c2).ok_or(Errno::Einval)?;
                let b1 = (v1 << 4) | (v2 >> 2);
                write_byte(out, &mut pos, b1)?;
            }
            _ => {
                let v2 = b64_val(c2).ok_or(Errno::Einval)?;
                let v3 = b64_val(c3).ok_or(Errno::Einval)?;
                let b1 = (v1 << 4) | (v2 >> 2);
                let b2 = (v2 << 6) | v3;
                write_byte(out, &mut pos, b1)?;
                write_byte(out, &mut pos, b2)?;
            }
        }
    }

    let decoded = out.get(..pos).ok_or(Errno::Enomem)?;
    let mut colon = None;
    for (i, &b) in decoded.iter().enumerate() {
        if b == b':' {
            colon = Some(i);
            break;
        }
    }
    let idx = colon.ok_or(Errno::Einval)?;
    let user = decoded.get(..idx).ok_or(Errno::Einval)?;
    let pass = decoded
        .get(idx.checked_add(1).ok_or(Errno::Einval)?..)
        .ok_or(Errno::Einval)?;
    Ok((user, pass))
}

struct CredIter<'a> {
    user: &'a [u8],
    pass: &'a [u8],
    idx: usize,
}

impl<'a> CredIter<'a> {
    fn next_byte(&mut self) -> Option<u8> {
        if let Some(&b) = self.user.get(self.idx) {
            self.idx = self.idx.checked_add(1)?;
            return Some(b);
        }
        if self.idx == self.user.len() {
            self.idx = self.idx.checked_add(1)?;
            return Some(b':');
        }
        let pass_idx = self.idx.checked_sub(self.user.len().checked_add(1)?)?;
        let b = *self.pass.get(pass_idx)?;
        self.idx = self.idx.checked_add(1)?;
        Some(b)
    }
}

/// Encodes `user:pass` as a `Basic <base64>` header value into `out`.
///
/// Rejects `:` in `user` with `Errno::Einval`, and returns `Errno::Enomem` if
/// `out` is too short.
pub fn encode_basic(user: &[u8], pass: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if user.contains(&b':') {
        return Err(Errno::Einval);
    }

    let mut pos = 0usize;
    write_bytes(out, &mut pos, b"Basic ")?;

    let mut iter = CredIter {
        user,
        pass,
        idx: 0,
    };
    while let Some(b0) = iter.next_byte() {
        let b1 = iter.next_byte();
        let b2 = if b1.is_some() {
            iter.next_byte()
        } else {
            None
        };

        let c0 = b64_char(b0 >> 2)?;
        let c1 = b64_char(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4))?;
        let c2 = match b1 {
            Some(v1) => b64_char(((v1 & 0x0f) << 2) | (b2.unwrap_or(0) >> 6))?,
            None => b'=',
        };
        let c3 = match b2 {
            Some(v2) => b64_char(v2 & 0x3f)?,
            None => b'=',
        };

        write_byte(out, &mut pos, c0)?;
        write_byte(out, &mut pos, c1)?;
        write_byte(out, &mut pos, c2)?;
        write_byte(out, &mut pos, c3)?;
    }

    Ok(pos)
}
