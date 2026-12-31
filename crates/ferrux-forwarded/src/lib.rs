//! Deterministic, zero-allocation RFC 7239 HTTP `Forwarded` and `X-Forwarded-For` header parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single parsed RFC 7239 `Forwarded` element borrowing slices directly from the header value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ForwardedElement<'a> {
    /// Client address/identifier (`for=`).
    pub for_addr: Option<&'a [u8]>,
    /// Interface/proxy address (`by=`).
    pub by: Option<&'a [u8]>,
    /// Original `Host` header value (`host=`).
    pub host: Option<&'a [u8]>,
    /// Original protocol scheme (`proto=`).
    pub proto: Option<&'a [u8]>,
}

fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if is_ows(first) {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if is_ows(last) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn find_unquoted(buf: &[u8], delim: u8) -> Result<Option<usize>, Errno> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut i = 0usize;
    while let Some(&b) = buf.get(i) {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == delim {
            return Ok(Some(i));
        }
        i = i.checked_add(1).ok_or(Errno::Einval)?;
    }
    if in_quotes || escaped {
        return Err(Errno::Einval);
    }
    Ok(None)
}

fn parse_pair_value(raw: &[u8]) -> Result<&[u8], Errno> {
    let v = trim_ows(raw);
    if v.first().copied() == Some(b'"') {
        let inner = v.get(1..).ok_or(Errno::Einval)?;
        let mut i = 0usize;
        let mut escaped = false;
        while let Some(&b) = inner.get(i) {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                let value = inner.get(..i).ok_or(Errno::Einval)?;
                let after_q = i.checked_add(1).ok_or(Errno::Einval)?;
                let trailing = trim_ows(inner.get(after_q..).ok_or(Errno::Einval)?);
                if !trailing.is_empty() {
                    return Err(Errno::Einval);
                }
                return Ok(value);
            }
            i = i.checked_add(1).ok_or(Errno::Einval)?;
        }
        return Err(Errno::Einval);
    }
    Ok(v)
}

/// Parses the next comma-separated RFC 7239 `Forwarded` element from `header`.
///
/// Respects quoted strings (including `\"` and `\\` escapes), matches known keys
/// (`for`, `by`, `host`, `proto`) case-insensitively, ignores unknown extension keys,
/// and returns `Ok(None)` when `header` is empty or whitespace-only. Rejects malformed
/// pairs, empty keys, unclosed quotes, and duplicate known keys within an element with
/// [`Errno::Einval`].
pub fn next_element(header: &[u8]) -> Result<Option<(ForwardedElement<'_>, &[u8])>, Errno> {
    let s = trim_ows(header);
    if s.is_empty() {
        return Ok(None);
    }

    let (elem_raw, rest) = match find_unquoted(s, b',')? {
        Some(idx) => {
            let head = s.get(..idx).ok_or(Errno::Einval)?;
            let after = idx.checked_add(1).ok_or(Errno::Einval)?;
            let tail = s.get(after..).ok_or(Errno::Einval)?;
            (trim_ows(head), tail)
        }
        None => (s, &[][..]),
    };

    if elem_raw.is_empty() {
        return Err(Errno::Einval);
    }

    let mut elem = ForwardedElement::default();
    let mut pairs_rest = elem_raw;

    while !pairs_rest.is_empty() {
        let (pair_raw, next_pairs) = match find_unquoted(pairs_rest, b';')? {
            Some(idx) => {
                let head = pairs_rest.get(..idx).ok_or(Errno::Einval)?;
                let after = idx.checked_add(1).ok_or(Errno::Einval)?;
                let tail = pairs_rest.get(after..).ok_or(Errno::Einval)?;
                (trim_ows(head), trim_ows(tail))
            }
            None => (trim_ows(pairs_rest), &[][..]),
        };
        pairs_rest = next_pairs;

        if pair_raw.is_empty() {
            return Err(Errno::Einval);
        }

        let eq = pair_raw
            .iter()
            .position(|&b| b == b'=')
            .ok_or(Errno::Einval)?;
        let key = trim_ows(pair_raw.get(..eq).ok_or(Errno::Einval)?);
        if key.is_empty() {
            return Err(Errno::Einval);
        }
        let after_eq = eq.checked_add(1).ok_or(Errno::Einval)?;
        let value = parse_pair_value(pair_raw.get(after_eq..).ok_or(Errno::Einval)?)?;

        if key.eq_ignore_ascii_case(b"for") {
            if elem.for_addr.is_some() {
                return Err(Errno::Einval);
            }
            elem.for_addr = Some(value);
        } else if key.eq_ignore_ascii_case(b"by") {
            if elem.by.is_some() {
                return Err(Errno::Einval);
            }
            elem.by = Some(value);
        } else if key.eq_ignore_ascii_case(b"host") {
            if elem.host.is_some() {
                return Err(Errno::Einval);
            }
            elem.host = Some(value);
        } else if key.eq_ignore_ascii_case(b"proto") {
            if elem.proto.is_some() {
                return Err(Errno::Einval);
            }
            elem.proto = Some(value);
        }
    }

    Ok(Some((elem, rest)))
}

/// Returns the first trimmed non-empty client entry from an `X-Forwarded-For` header.
///
/// Rejects `\r` or `\n` injection anywhere in `header` with [`Errno::Einval`].
pub fn parse_first_xff(header: &[u8]) -> Result<Option<&[u8]>, Errno> {
    if header.iter().any(|&b| b == b'\r' || b == b'\n') {
        return Err(Errno::Einval);
    }
    for part in header.split(|&b| b == b',') {
        let trimmed = trim_ows(part);
        if !trimmed.is_empty() {
            return Ok(Some(trimmed));
        }
    }
    Ok(None)
}
