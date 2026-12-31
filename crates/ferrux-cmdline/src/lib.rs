//! Deterministic, zero-allocation Linux kernel `/proc/cmdline` parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single parsed kernel command-line parameter borrowing slices from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmdlineParam<'a> {
    /// Parameter key (or bare flag name).
    pub key: &'a [u8],
    /// Optional parameter value (outer double quotes stripped when quoted).
    pub value: Option<&'a [u8]>,
}

fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r' || b == b'\n'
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

/// Compares two kernel parameter keys treating `-` and `_` as equivalent.
pub fn keys_match(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(&x, &y)| {
        let nx = if x == b'-' { b'_' } else { x };
        let ny = if y == b'-' { b'_' } else { y };
        nx == ny
    })
}

type TokenStep<'a> = (&'a [u8], &'a [u8]);

fn scan_token(input: &[u8]) -> Result<Option<TokenStep<'_>>, Errno> {
    let s = trim_ws(input);
    if s.is_empty() {
        return Ok(None);
    }

    let mut in_quotes = false;
    let mut i = 0usize;
    while let Some(&b) = s.get(i) {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && is_ws(b) {
            break;
        }
        i = i.checked_add(1).ok_or(Errno::Einval)?;
    }

    if in_quotes {
        return Err(Errno::Einval);
    }

    let tok = s.get(..i).ok_or(Errno::Einval)?;
    let rest = trim_ws(s.get(i..).unwrap_or(&[]));
    Ok(Some((tok, rest)))
}

fn parse_token(tok: &[u8]) -> Result<CmdlineParam<'_>, Errno> {
    if let Some(eq) = tok.iter().position(|&b| b == b'=') {
        let key = tok.get(..eq).ok_or(Errno::Einval)?;
        if key.is_empty() || key.contains(&b'"') {
            return Err(Errno::Einval);
        }
        let after_eq = eq.checked_add(1).ok_or(Errno::Einval)?;
        let raw_val = tok.get(after_eq..).ok_or(Errno::Einval)?;
        let value = if let Some(inner) = raw_val
            .strip_prefix(b"\"")
            .and_then(|v| v.strip_suffix(b"\""))
        {
            if inner.contains(&b'"') {
                return Err(Errno::Einval);
            }
            inner
        } else if raw_val.contains(&b'"') {
            return Err(Errno::Einval);
        } else {
            raw_val
        };
        Ok(CmdlineParam {
            key,
            value: Some(value),
        })
    } else {
        if tok.contains(&b'"') {
            return Err(Errno::Einval);
        }
        Ok(CmdlineParam {
            key: tok,
            value: None,
        })
    }
}

/// Scans the next kernel parameter from `buf`, stopping at EOF or the `--` init args separator.
///
/// Handles trailing `\r\n`/`\n`, double-quoted values containing spaces, and rejects unclosed or
/// malformed quotes and empty keys (`=val`) with [`Errno::Einval`].
pub fn next_param(buf: &[u8]) -> Result<Option<(CmdlineParam<'_>, &[u8])>, Errno> {
    let Some((tok, rest)) = scan_token(buf)? else {
        return Ok(None);
    };
    if tok == b"--" {
        return Ok(None);
    }
    let param = parse_token(tok)?;
    Ok(Some((param, rest)))
}

/// Returns the trimmed init arguments slice following the `--` separator, if present.
pub fn init_args(buf: &[u8]) -> Result<Option<&[u8]>, Errno> {
    let mut rest = buf;
    while let Some((tok, next)) = scan_token(rest)? {
        if tok == b"--" {
            return Ok(Some(next));
        }
        let _ = parse_token(tok)?;
        rest = next;
    }
    Ok(None)
}

/// Looks up the first kernel parameter matching `key` (normalizing `-` and `_`).
///
/// Returns `Ok(Some(None))` for a bare flag, `Ok(Some(Some(val)))` for `key=val`, and `Ok(None)`
/// if the parameter does not appear before `--`.
pub fn lookup_param<'a>(buf: &'a [u8], key: &[u8]) -> Result<Option<Option<&'a [u8]>>, Errno> {
    let mut rest = buf;
    while let Some((param, next)) = next_param(rest)? {
        rest = next;
        if keys_match(param.key, key) {
            return Ok(Some(param.value));
        }
    }
    Ok(None)
}
