//! Deterministic, zero-allocation RFC 6266 HTTP `Content-Disposition` header
//! parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed HTTP `Content-Disposition` disposition type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispositionType<'a> {
    Inline,
    Attachment,
    FormData,
    Extension(&'a [u8]),
}

/// Parsed HTTP `Content-Disposition` header borrowing all slices from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentDisposition<'a> {
    pub ty: DispositionType<'a>,
    pub name: Option<&'a [u8]>,
    pub filename: Option<&'a [u8]>,
    pub filename_ext: Option<&'a [u8]>,
}

const fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

const fn is_token_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7f && !matches!(b, b';' | b'=' | b'"' | b',')
}

fn has_crlf(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b == b'\r' || b == b'\n')
}

fn skip_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if is_ows(b) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    s = skip_ows(s);
    while let Some((&b, rest)) = s.split_last() {
        if is_ows(b) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn parse_type(tok: &[u8]) -> Result<DispositionType<'_>, Errno> {
    if tok.is_empty() || !tok.iter().all(|&b| is_token_byte(b)) {
        return Err(Errno::Einval);
    }
    if tok.eq_ignore_ascii_case(b"inline") {
        Ok(DispositionType::Inline)
    } else if tok.eq_ignore_ascii_case(b"attachment") {
        Ok(DispositionType::Attachment)
    } else if tok.eq_ignore_ascii_case(b"form-data") {
        Ok(DispositionType::FormData)
    } else {
        Ok(DispositionType::Extension(tok))
    }
}

fn parse_param_value(s: &[u8]) -> Result<(&[u8], &[u8]), Errno> {
    let s = skip_ows(s);
    let Some(&first) = s.first() else {
        return Err(Errno::Einval);
    };
    if first == b';' {
        return Err(Errno::Einval);
    }
    if first == b'"' {
        let inner = s.get(1..).ok_or(Errno::Einval)?;
        let mut i = 0usize;
        let close = loop {
            let Some(&b) = inner.get(i) else {
                return Err(Errno::Einval);
            };
            if b == b'\\' {
                let next_idx = i.checked_add(1).ok_or(Errno::Einval)?;
                if inner.get(next_idx).is_none() {
                    return Err(Errno::Einval);
                }
                i = next_idx.checked_add(1).ok_or(Errno::Einval)?;
            } else if b == b'"' {
                break i;
            } else {
                i = i.checked_add(1).ok_or(Errno::Einval)?;
            }
        };
        let val = inner.get(..close).ok_or(Errno::Einval)?;
        let after_close = skip_ows(
            inner
                .get(close.checked_add(1).ok_or(Errno::Einval)?..)
                .ok_or(Errno::Einval)?,
        );
        let rest = match after_close.split_first() {
            None => &[][..],
            Some((&b';', tail)) => tail,
            Some(_) => return Err(Errno::Einval),
        };
        Ok((val, rest))
    } else {
        let mut len = 0usize;
        while let Some(&b) = s.get(len) {
            if is_ows(b) || b == b';' {
                break;
            }
            if b == b'"' || b == b'=' {
                return Err(Errno::Einval);
            }
            len = len.checked_add(1).ok_or(Errno::Einval)?;
        }
        if len == 0 {
            return Err(Errno::Einval);
        }
        let val = s.get(..len).ok_or(Errno::Einval)?;
        let after = skip_ows(s.get(len..).ok_or(Errno::Einval)?);
        let rest = match after.split_first() {
            None => &[][..],
            Some((&b';', tail)) => tail,
            Some(_) => return Err(Errno::Einval),
        };
        Ok((val, rest))
    }
}

/// Parses an RFC 6266 HTTP `Content-Disposition` header value.
///
/// Matches the disposition type case-insensitively and extracts `;`-delimited
/// parameters (`name`, `filename`, and raw RFC 5987 `filename*`), supporting
/// both unquoted tokens and double-quoted strings. Rejects empty headers,
/// CR/LF injection, missing `=`, empty parameter names, and unclosed quotes
/// with `Errno::Einval`.
pub fn parse_content_disposition(header: &[u8]) -> Result<ContentDisposition<'_>, Errno> {
    if has_crlf(header) {
        return Err(Errno::Einval);
    }
    let s = trim_ows(header);
    if s.is_empty() {
        return Err(Errno::Einval);
    }

    let mut ty_len = 0usize;
    while let Some(&b) = s.get(ty_len) {
        if b == b';' {
            break;
        }
        ty_len = ty_len.checked_add(1).ok_or(Errno::Einval)?;
    }

    let ty_tok = trim_ows(s.get(..ty_len).ok_or(Errno::Einval)?);
    let ty = parse_type(ty_tok)?;

    let mut rest = match s.get(ty_len) {
        Some(_) => s.get(ty_len.checked_add(1).ok_or(Errno::Einval)?..).ok_or(Errno::Einval)?,
        None => &[][..],
    };

    let mut name = None;
    let mut filename = None;
    let mut filename_ext = None;

    loop {
        rest = skip_ows(rest);
        if rest.is_empty() {
            break;
        }

        let mut pname_len = 0usize;
        while let Some(&b) = rest.get(pname_len) {
            if is_token_byte(b) {
                pname_len = pname_len.checked_add(1).ok_or(Errno::Einval)?;
            } else {
                break;
            }
        }
        if pname_len == 0 {
            return Err(Errno::Einval);
        }

        let pname = rest.get(..pname_len).ok_or(Errno::Einval)?;
        let after_pname = skip_ows(rest.get(pname_len..).ok_or(Errno::Einval)?);
        let Some((&b'=', after_eq)) = after_pname.split_first() else {
            return Err(Errno::Einval);
        };
        let (pval, next) = parse_param_value(after_eq)?;

        if pname.eq_ignore_ascii_case(b"name") {
            name = Some(pval);
        } else if pname.eq_ignore_ascii_case(b"filename") {
            filename = Some(pval);
        } else if pname.eq_ignore_ascii_case(b"filename*") {
            filename_ext = Some(pval);
        }

        rest = next;
    }

    Ok(ContentDisposition {
        ty,
        name,
        filename,
        filename_ext,
    })
}

/// Strips any leading directory components up to the last `/` or `\` to
/// prevent path traversal.
pub fn sanitize_filename(raw: &[u8]) -> &[u8] {
    let mut last_sep = None;
    for (i, &b) in raw.iter().enumerate() {
        if b == b'/' || b == b'\\' {
            last_sep = Some(i);
        }
    }
    match last_sep {
        Some(idx) => idx
            .checked_add(1)
            .and_then(|start| raw.get(start..))
            .unwrap_or(&[]),
        None => raw,
    }
}