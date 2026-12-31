//! Deterministic, zero-allocation logfmt structured key/value pair scanner and encoder.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A borrowed logfmt key/value pair.
///
/// Bare flag keys without `=` have `value == None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair<'a> {
    pub key: &'a [u8],
    pub value: Option<&'a [u8]>,
}

const fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

const fn is_valid_key_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7f && b != b'=' && b != b'"'
}

fn is_valid_key(key: &[u8]) -> bool {
    !key.is_empty() && key.iter().all(|&b| is_valid_key_byte(b))
}

fn needs_quoting(val: &[u8]) -> bool {
    val.is_empty()
        || val
            .iter()
            .any(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'"' | b'\\'))
}

fn skip_ws(mut buf: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = buf.split_first() {
        if is_ws(b) {
            buf = rest;
        } else {
            break;
        }
    }
    buf
}

fn split_at_checked(buf: &[u8], idx: usize) -> Option<(&[u8], &[u8])> {
    let head = buf.get(..idx)?;
    let tail = buf.get(idx..)?;
    Some((head, tail))
}

/// Scans the next logfmt key/value pair from `buf`.
///
/// Skips leading ASCII whitespace (` `, `\t`, `\r`, `\n`), borrows `key` and
/// `value` directly from `buf` (with `\"` / `\\` escapes validated and kept raw
/// inside double-quoted values), and returns `Ok(None)` when only empty or
/// whitespace bytes remain.
pub fn next_pair(buf: &[u8]) -> Result<Option<(Pair<'_>, &[u8])>, Errno> {
    let s = skip_ws(buf);
    if s.is_empty() {
        return Ok(None);
    }

    let mut key_len = 0usize;
    while let Some(&b) = s.get(key_len) {
        if is_valid_key_byte(b) {
            key_len = key_len.checked_add(1).ok_or(Errno::Einval)?;
        } else {
            break;
        }
    }
    if key_len == 0 {
        return Err(Errno::Einval);
    }

    let (key, after_key) = split_at_checked(s, key_len).ok_or(Errno::Einval)?;
    let Some((&sep, after_sep)) = after_key.split_first() else {
        return Ok(Some((Pair { key, value: None }, after_key)));
    };

    if is_ws(sep) {
        return Ok(Some((Pair { key, value: None }, after_key)));
    }
    if sep != b'=' {
        return Err(Errno::Einval);
    }

    let Some(&first_val) = after_sep.first() else {
        return Err(Errno::Einval);
    };
    if is_ws(first_val) {
        return Err(Errno::Einval);
    }

    if first_val == b'"' {
        let inner_start = after_sep.get(1..).ok_or(Errno::Einval)?;
        let mut i = 0usize;
        while let Some(&b) = inner_start.get(i) {
            if b == b'\\' {
                let next_idx = i.checked_add(1).ok_or(Errno::Einval)?;
                let Some(&esc) = inner_start.get(next_idx) else {
                    return Err(Errno::Einval);
                };
                if esc != b'"' && esc != b'\\' {
                    return Err(Errno::Einval);
                }
                i = next_idx.checked_add(1).ok_or(Errno::Einval)?;
            } else if b == b'"' {
                let val = inner_start.get(..i).ok_or(Errno::Einval)?;
                let after_close_idx = i.checked_add(1).ok_or(Errno::Einval)?;
                let rest = inner_start.get(after_close_idx..).ok_or(Errno::Einval)?;
                if let Some(&trail) = rest.first()
                    && !is_ws(trail)
                {
                    return Err(Errno::Einval);
                }
                return Ok(Some((
                    Pair {
                        key,
                        value: Some(val),
                    },
                    rest,
                )));
            } else {
                i = i.checked_add(1).ok_or(Errno::Einval)?;
            }
        }
        return Err(Errno::Einval);
    }

    let mut val_len = 0usize;
    while let Some(&b) = after_sep.get(val_len) {
        if is_ws(b) {
            break;
        }
        if b == b'"' {
            return Err(Errno::Einval);
        }
        val_len = val_len.checked_add(1).ok_or(Errno::Einval)?;
    }

    let (val, rest) = split_at_checked(after_sep, val_len).ok_or(Errno::Einval)?;
    Ok(Some((
        Pair {
            key,
            value: Some(val),
        },
        rest,
    )))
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

/// Encodes a single logfmt key/value pair into `out`.
///
/// Writes `key` when `value` is `None`, or `key=value` otherwise. Values
/// that are empty or contain space, tab, CR, LF, `=`, `"`, or `\` are
/// automatically double-quoted with `"` and `\` escaped.
pub fn encode_pair(key: &[u8], value: Option<&[u8]>, out: &mut [u8]) -> Result<usize, Errno> {
    if !is_valid_key(key) {
        return Err(Errno::Einval);
    }

    let mut pos = 0usize;
    write_bytes(out, &mut pos, key)?;

    if let Some(val) = value {
        write_byte(out, &mut pos, b'=')?;
        if needs_quoting(val) {
            write_byte(out, &mut pos, b'"')?;
            for &b in val {
                if b == b'"' || b == b'\\' {
                    write_byte(out, &mut pos, b'\\')?;
                }
                write_byte(out, &mut pos, b)?;
            }
            write_byte(out, &mut pos, b'"')?;
        } else {
            write_bytes(out, &mut pos, val)?;
        }
    }

    Ok(pos)
}