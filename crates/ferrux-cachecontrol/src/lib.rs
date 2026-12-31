//! Deterministic, zero-allocation HTTP `Cache-Control` header parser
//! (RFC 9111 §5.2).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A parsed HTTP `Cache-Control` directive borrowing slices from the input header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Directive<'a> {
    MaxAge(u64),
    SMaxAge(u64),
    MaxStale(Option<u64>),
    MinFresh(u64),
    StaleWhileRevalidate(u64),
    NoCache,
    NoStore,
    NoTransform,
    OnlyIfCached,
    MustRevalidate,
    ProxyRevalidate,
    Public,
    Private,
    Immutable,
    Extension {
        name: &'a [u8],
        value: Option<&'a [u8]>,
    },
}

const fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

const fn is_valid_token_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7f && !matches!(b, b',' | b'=' | b'"' | b';')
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

fn skip_ows_and_commas(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if is_ows(b) || b == b',' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn parse_delta_seconds(bytes: &[u8]) -> Result<u64, Errno> {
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

fn consume_after_value(s: &[u8]) -> Result<&[u8], Errno> {
    let s = skip_ows(s);
    match s.split_first() {
        None => Ok(&[]),
        Some((&b',', rest)) => Ok(rest),
        Some(_) => Err(Errno::Einval),
    }
}

fn parse_directive<'a>(name: &'a [u8], value: Option<&'a [u8]>) -> Result<Directive<'a>, Errno> {
    if name.eq_ignore_ascii_case(b"max-age") {
        let v = value.ok_or(Errno::Einval)?;
        Ok(Directive::MaxAge(parse_delta_seconds(v)?))
    } else if name.eq_ignore_ascii_case(b"s-maxage") {
        let v = value.ok_or(Errno::Einval)?;
        Ok(Directive::SMaxAge(parse_delta_seconds(v)?))
    } else if name.eq_ignore_ascii_case(b"max-stale") {
        match value {
            None => Ok(Directive::MaxStale(None)),
            Some(v) => Ok(Directive::MaxStale(Some(parse_delta_seconds(v)?))),
        }
    } else if name.eq_ignore_ascii_case(b"min-fresh") {
        let v = value.ok_or(Errno::Einval)?;
        Ok(Directive::MinFresh(parse_delta_seconds(v)?))
    } else if name.eq_ignore_ascii_case(b"stale-while-revalidate") {
        let v = value.ok_or(Errno::Einval)?;
        Ok(Directive::StaleWhileRevalidate(parse_delta_seconds(v)?))
    } else if name.eq_ignore_ascii_case(b"no-cache") {
        Ok(Directive::NoCache)
    } else if name.eq_ignore_ascii_case(b"no-store") {
        if value.is_some() {
            return Err(Errno::Einval);
        }
        Ok(Directive::NoStore)
    } else if name.eq_ignore_ascii_case(b"no-transform") {
        if value.is_some() {
            return Err(Errno::Einval);
        }
        Ok(Directive::NoTransform)
    } else if name.eq_ignore_ascii_case(b"only-if-cached") {
        if value.is_some() {
            return Err(Errno::Einval);
        }
        Ok(Directive::OnlyIfCached)
    } else if name.eq_ignore_ascii_case(b"must-revalidate") {
        if value.is_some() {
            return Err(Errno::Einval);
        }
        Ok(Directive::MustRevalidate)
    } else if name.eq_ignore_ascii_case(b"proxy-revalidate") {
        if value.is_some() {
            return Err(Errno::Einval);
        }
        Ok(Directive::ProxyRevalidate)
    } else if name.eq_ignore_ascii_case(b"public") {
        if value.is_some() {
            return Err(Errno::Einval);
        }
        Ok(Directive::Public)
    } else if name.eq_ignore_ascii_case(b"private") {
        Ok(Directive::Private)
    } else if name.eq_ignore_ascii_case(b"immutable") {
        if value.is_some() {
            return Err(Errno::Einval);
        }
        Ok(Directive::Immutable)
    } else {
        Ok(Directive::Extension { name, value })
    }
}

/// Scans the next `Cache-Control` directive from `header`.
///
/// Skips leading ASCII OWS and empty comma-separated elements, matches known
/// directive names case-insensitively, supports unquoted tokens and
/// double-quoted values, and validates delta-seconds as non-overflowing ASCII
/// digits. Returns `Ok(None)` when only empty/whitespace bytes remain.
pub fn next_directive(header: &[u8]) -> Result<Option<(Directive<'_>, &[u8])>, Errno> {
    let s = skip_ows_and_commas(header);
    if s.is_empty() {
        return Ok(None);
    }

    let mut name_len = 0usize;
    while let Some(&b) = s.get(name_len) {
        if is_valid_token_byte(b) {
            name_len = name_len.checked_add(1).ok_or(Errno::Einval)?;
        } else {
            break;
        }
    }
    if name_len == 0 {
        return Err(Errno::Einval);
    }

    let name = s.get(..name_len).ok_or(Errno::Einval)?;
    let after_name = skip_ows(s.get(name_len..).ok_or(Errno::Einval)?);

    let (value, rest) = match after_name.split_first() {
        None => (None, &[][..]),
        Some((&b',', tail)) => (None, tail),
        Some((&b'=', tail)) => {
            let vstart = skip_ows(tail);
            let Some(&first) = vstart.first() else {
                return Err(Errno::Einval);
            };
            if first == b',' {
                return Err(Errno::Einval);
            }
            if first == b'"' {
                let inner = vstart.get(1..).ok_or(Errno::Einval)?;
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
                let after_close = inner
                    .get(close.checked_add(1).ok_or(Errno::Einval)?..)
                    .ok_or(Errno::Einval)?;
                let rem = consume_after_value(after_close)?;
                (Some(val), rem)
            } else {
                let mut vlen = 0usize;
                while let Some(&b) = vstart.get(vlen) {
                    if is_ows(b) || b == b',' {
                        break;
                    }
                    if b == b'"' || b == b'=' {
                        return Err(Errno::Einval);
                    }
                    vlen = vlen.checked_add(1).ok_or(Errno::Einval)?;
                }
                if vlen == 0 {
                    return Err(Errno::Einval);
                }
                let val = vstart.get(..vlen).ok_or(Errno::Einval)?;
                let after_val = vstart.get(vlen..).ok_or(Errno::Einval)?;
                let rem = consume_after_value(after_val)?;
                (Some(val), rem)
            }
        }
        Some(_) => return Err(Errno::Einval),
    };

    let directive = parse_directive(name, value)?;
    Ok(Some((directive, rest)))
}

/// Returns `false` if `header` contains `no-store` or `private`, `true`
/// otherwise. Propagates `Errno::Einval` on any malformed directive.
pub fn is_cacheable(header: &[u8]) -> Result<bool, Errno> {
    let mut rest = header;
    let mut cacheable = true;
    while let Some((dir, next)) = next_directive(rest)? {
        if matches!(dir, Directive::NoStore | Directive::Private) {
            cacheable = false;
        }
        rest = next;
    }
    Ok(cacheable)
}