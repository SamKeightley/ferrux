//! Deterministic, zero-allocation Linux PAM `/etc/security/limits.conf` parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Limit enforcement kind in `/etc/security/limits.conf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitType {
    /// `soft` limit.
    Soft,
    /// `hard` limit.
    Hard,
    /// `-` (applies to both soft and hard limits).
    Both,
}

/// Parsed limit value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitValue {
    /// `unlimited` or `infinity`.
    Unlimited,
    /// Explicit numeric limit (`i64`).
    Value(i64),
}

/// A single parsed 4-field `/etc/security/limits.conf` entry borrowing slices from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitEntry<'a> {
    /// Domain (username, `@group`, `*`, `%group`, etc.).
    pub domain: &'a [u8],
    /// Enforcement kind (`soft`, `hard`, or `-`).
    pub limit_type: LimitType,
    /// Resource item name (e.g. `nofile`, `nproc`, `core`, `as`, `memlock`, `stack`, `fsize`).
    pub item: &'a [u8],
    /// Parsed value.
    pub value: LimitValue,
}

fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if is_ws(first) {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if is_ws(last) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn split_line(buf: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 0usize;
    while let Some(&b) = buf.get(i) {
        if b == b'\n' {
            let line = buf.get(..i).unwrap_or(buf);
            let next = i.checked_add(1).and_then(|n| buf.get(n..)).unwrap_or(&[]);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            return (line, next);
        }
        i = match i.checked_add(1) {
            Some(n) => n,
            None => break,
        };
    }
    let line = buf.strip_suffix(b"\r").unwrap_or(buf);
    (line, &[])
}

fn strip_comment(line: &[u8]) -> &[u8] {
    match line.iter().position(|&b| b == b'#') {
        Some(idx) => line.get(..idx).unwrap_or(line),
        None => line,
    }
}

fn split_token(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let trimmed = trim_ws(s);
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed
        .iter()
        .position(|&b| is_ws(b))
        .unwrap_or(trimmed.len());
    let tok = trimmed.get(..end)?;
    let rest = trim_ws(trimmed.get(end..).unwrap_or(&[]));
    Some((tok, rest))
}

fn parse_limit_type(tok: &[u8]) -> Result<LimitType, Errno> {
    if tok.eq_ignore_ascii_case(b"soft") {
        Ok(LimitType::Soft)
    } else if tok.eq_ignore_ascii_case(b"hard") {
        Ok(LimitType::Hard)
    } else if tok == b"-" {
        Ok(LimitType::Both)
    } else {
        Err(Errno::Einval)
    }
}

fn parse_i64(s: &[u8]) -> Result<i64, Errno> {
    let (negative, digits) = if let Some(rest) = s.strip_prefix(b"-") {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix(b"+") {
        (false, rest)
    } else {
        (false, s)
    };
    if digits.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc = 0i64;
    for &b in digits {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = i64::from(b.checked_sub(b'0').ok_or(Errno::Einval)?);
        acc = if negative {
            acc.checked_mul(10)
                .and_then(|v| v.checked_sub(d))
                .ok_or(Errno::Einval)?
        } else {
            acc.checked_mul(10)
                .and_then(|v| v.checked_add(d))
                .ok_or(Errno::Einval)?
        };
    }
    Ok(acc)
}

fn parse_value(tok: &[u8]) -> Result<LimitValue, Errno> {
    if tok.eq_ignore_ascii_case(b"unlimited") || tok.eq_ignore_ascii_case(b"infinity") {
        Ok(LimitValue::Unlimited)
    } else {
        Ok(LimitValue::Value(parse_i64(tok)?))
    }
}

/// Scans the next 4-field `/etc/security/limits.conf` entry from `buf`.
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comments, strips inline `#` comments,
/// returns `Ok(None)` at EOF, and rejects missing fields, extra trailing tokens, invalid limit
/// types, or malformed/overflowing values with [`Errno::Einval`].
pub fn next_limit(buf: &[u8]) -> Result<Option<(LimitEntry<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (raw_line, next) = split_line(rest);
        rest = next;

        let line = trim_ws(strip_comment(raw_line));
        if line.is_empty() {
            continue;
        }

        let (domain, r1) = split_token(line).ok_or(Errno::Einval)?;
        let (type_tok, r2) = split_token(r1).ok_or(Errno::Einval)?;
        let (item, r3) = split_token(r2).ok_or(Errno::Einval)?;
        let (val_tok, trailing) = split_token(r3).ok_or(Errno::Einval)?;

        if !trailing.is_empty() {
            return Err(Errno::Einval);
        }

        let limit_type = parse_limit_type(type_tok)?;
        let value = parse_value(val_tok)?;

        return Ok(Some((
            LimitEntry {
                domain,
                limit_type,
                item,
                value,
            },
            rest,
        )));
    }
    Ok(None)
}

/// Looks up the first entry matching `domain`, compatible `limit_type`, and `item`
/// (case-insensitive item match).
pub fn lookup_limit<'a>(
    buf: &'a [u8],
    domain: &[u8],
    limit_type: LimitType,
    item: &[u8],
) -> Result<Option<LimitEntry<'a>>, Errno> {
    let mut rest = buf;
    while let Some((entry, next)) = next_limit(rest)? {
        rest = next;
        let type_matches = entry.limit_type == limit_type || entry.limit_type == LimitType::Both;
        if entry.domain == domain && type_matches && entry.item.eq_ignore_ascii_case(item) {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
