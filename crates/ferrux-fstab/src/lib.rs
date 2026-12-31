//! Deterministic, zero-allocation POSIX `/etc/fstab` filesystem mount table parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single parsed `/etc/fstab` record borrowing slices directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FstabEntry<'a> {
    /// Device specification, UUID, LABEL, or remote export.
    pub spec: &'a [u8],
    /// Target mount point path (may contain octal escapes such as `\040`).
    pub mount_point: &'a [u8],
    /// Filesystem type name.
    pub fs_type: &'a [u8],
    /// Raw comma-separated mount options slice.
    pub options: &'a [u8],
    /// `dump` backup frequency (defaults to `0` when omitted).
    pub dump: u32,
    /// `fsck` pass number (defaults to `0` when omitted).
    pub passno: u32,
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

fn parse_u32_digits(s: &[u8]) -> Result<u32, Errno> {
    if s.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc = 0u32;
    for &b in s {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = u32::from(b.checked_sub(b'0').ok_or(Errno::Einval)?);
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(Errno::Einval)?;
    }
    Ok(acc)
}

/// Scans the next `/etc/fstab` entry from `buf`.
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comments, requires `spec`, `mount_point`,
/// `fs_type`, and `options`, and allows optional `dump` and `passno` (defaulting to `0`).
/// Returns `Ok(None)` at EOF and [`Errno::Einval`] on fewer than 4 fields, more than 6 fields,
/// or non-numeric/overflowing `dump`/`passno`.
pub fn next_entry(buf: &[u8]) -> Result<Option<(FstabEntry<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (raw_line, next) = split_line(rest);
        rest = next;

        let line = trim_ws(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }

        let (spec, r) = split_token(line).ok_or(Errno::Einval)?;
        let (mount_point, r) = split_token(r).ok_or(Errno::Einval)?;
        let (fs_type, r) = split_token(r).ok_or(Errno::Einval)?;
        let (options, r) = split_token(r).ok_or(Errno::Einval)?;

        let (dump, r) = match split_token(r) {
            Some((tok, after)) => (parse_u32_digits(tok)?, after),
            None => (0, &[][..]),
        };
        let (passno, r) = match split_token(r) {
            Some((tok, after)) => (parse_u32_digits(tok)?, after),
            None => (0, &[][..]),
        };

        if !r.is_empty() {
            return Err(Errno::Einval);
        }

        return Ok(Some((
            FstabEntry {
                spec,
                mount_point,
                fs_type,
                options,
                dump,
                passno,
            },
            rest,
        )));
    }
    Ok(None)
}

/// Iterates the next non-empty comma-separated mount option from `options`.
#[must_use]
pub fn next_option(options: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut s = options;
    while !s.is_empty() {
        match s.iter().position(|&b| b == b',') {
            Some(idx) => {
                let item = s.get(..idx)?;
                let after = idx.checked_add(1)?;
                let rest = s.get(after..).unwrap_or(&[]);
                if item.is_empty() {
                    s = rest;
                    continue;
                }
                return Some((item, rest));
            }
            None => return Some((s, &[])),
        }
    }
    None
}

/// Unescapes `fstab` octal escape sequences (`\040`, `\011`, `\012`, `\134`, or any valid
/// 3-digit octal `\OOO` byte <= `0o377`) from `raw` into `out`, returning the bytes written.
///
/// Rejects truncated or invalid escape sequences with [`Errno::Einval`] and short `out` with
/// [`Errno::Enomem`].
pub fn unescape_field(raw: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let mut i = 0usize;
    let mut pos = 0usize;

    while let Some(&b) = raw.get(i) {
        let decoded = if b == b'\\' {
            let i1 = i.checked_add(1).ok_or(Errno::Einval)?;
            let i2 = i.checked_add(2).ok_or(Errno::Einval)?;
            let i3 = i.checked_add(3).ok_or(Errno::Einval)?;
            let d1 = raw.get(i1).copied().ok_or(Errno::Einval)?;
            let d2 = raw.get(i2).copied().ok_or(Errno::Einval)?;
            let d3 = raw.get(i3).copied().ok_or(Errno::Einval)?;
            if !matches!(d1, b'0'..=b'3')
                || !matches!(d2, b'0'..=b'7')
                || !matches!(d3, b'0'..=b'7')
            {
                return Err(Errno::Einval);
            }
            let v1 = d1.checked_sub(b'0').ok_or(Errno::Einval)?;
            let v2 = d2.checked_sub(b'0').ok_or(Errno::Einval)?;
            let v3 = d3.checked_sub(b'0').ok_or(Errno::Einval)?;
            i = i.checked_add(4).ok_or(Errno::Einval)?;
            v1.checked_mul(64)
                .and_then(|v| v2.checked_mul(8).and_then(|v2s| v.checked_add(v2s)))
                .and_then(|v| v.checked_add(v3))
                .ok_or(Errno::Einval)?
        } else {
            i = i.checked_add(1).ok_or(Errno::Einval)?;
            b
        };

        *out.get_mut(pos).ok_or(Errno::Enomem)? = decoded;
        pos = pos.checked_add(1).ok_or(Errno::Enomem)?;
    }

    Ok(pos)
}
