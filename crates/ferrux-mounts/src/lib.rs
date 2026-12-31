//! Deterministic, zero-allocation Linux `/proc/mounts` and `/etc/mtab` parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single parsed 6-field `/proc/mounts` or `/etc/mtab` entry borrowing slices from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountEntry<'a> {
    /// Mounted device or filesystem source.
    pub source: &'a [u8],
    /// Mount point path (may contain octal escapes such as `\040`).
    pub target: &'a [u8],
    /// Filesystem type (e.g. `ext4`, `tmpfs`, `proc`).
    pub fstype: &'a [u8],
    /// Raw comma-separated mount options slice.
    pub options: &'a [u8],
    /// Dump frequency field.
    pub dump: u32,
    /// `fsck` pass number field.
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

fn parse_u32(s: &[u8]) -> Result<u32, Errno> {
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

/// Scans the next 6-field mount entry from `buf`.
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comment lines, returns `Ok(None)` at EOF,
/// and rejects missing fields, extra trailing tokens, or invalid/overflowing `dump`/`passno`
/// values with [`Errno::Einval`].
pub fn next_mount(buf: &[u8]) -> Result<Option<(MountEntry<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (raw_line, next) = split_line(rest);
        rest = next;

        let line = trim_ws(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }

        let (source, r1) = split_token(line).ok_or(Errno::Einval)?;
        let (target, r2) = split_token(r1).ok_or(Errno::Einval)?;
        let (fstype, r3) = split_token(r2).ok_or(Errno::Einval)?;
        let (options, r4) = split_token(r3).ok_or(Errno::Einval)?;
        let (dump_t, r5) = split_token(r4).ok_or(Errno::Einval)?;
        let (pass_t, trailing) = split_token(r5).ok_or(Errno::Einval)?;

        if !trailing.is_empty() {
            return Err(Errno::Einval);
        }

        let dump = parse_u32(dump_t)?;
        let passno = parse_u32(pass_t)?;

        return Ok(Some((
            MountEntry {
                source,
                target,
                fstype,
                options,
                dump,
                passno,
            },
            rest,
        )));
    }
    Ok(None)
}

/// Yields the next non-empty option from a comma-separated mount options slice.
pub fn next_option(mut options: &[u8]) -> Option<(&[u8], &[u8])> {
    while !options.is_empty() {
        let (opt, rest) = match options.iter().position(|&b| b == b',') {
            Some(idx) => {
                let head = options.get(..idx)?;
                let next_idx = idx.checked_add(1)?;
                let tail = options.get(next_idx..).unwrap_or(&[]);
                (head, tail)
            }
            None => (options, &[][..]),
        };
        if !opt.is_empty() {
            return Some((opt, rest));
        }
        options = rest;
    }
    None
}

fn oct_digit(b: u8) -> Result<u16, Errno> {
    if (b'0'..=b'7').contains(&b) {
        Ok(u16::from(b.checked_sub(b'0').ok_or(Errno::Einval)?))
    } else {
        Err(Errno::Einval)
    }
}

/// Decodes Linux `/proc/mounts` octal escape sequences (`\040`, `\011`, `\012`, `\134`, etc.)
/// from `input` into `out`, returning the number of bytes written.
///
/// Returns [`Errno::Einval`] on truncated/invalid escape sequences, values above `0o377`, or
/// insufficient space in `out`.
pub fn unescape_octal(input: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let mut i = 0usize;
    let mut o = 0usize;

    while let Some(&b) = input.get(i) {
        let decoded = if b == b'\\' {
            let i1 = i.checked_add(1).ok_or(Errno::Einval)?;
            let i2 = i.checked_add(2).ok_or(Errno::Einval)?;
            let i3 = i.checked_add(3).ok_or(Errno::Einval)?;
            let d1 = oct_digit(*input.get(i1).ok_or(Errno::Einval)?)?;
            let d2 = oct_digit(*input.get(i2).ok_or(Errno::Einval)?)?;
            let d3 = oct_digit(*input.get(i3).ok_or(Errno::Einval)?)?;
            let val = d1
                .checked_mul(64)
                .and_then(|v| v.checked_add(d2.checked_mul(8)?))
                .and_then(|v| v.checked_add(d3))
                .ok_or(Errno::Einval)?;
            let byte = u8::try_from(val).map_err(|_| Errno::Einval)?;
            i = i.checked_add(4).ok_or(Errno::Einval)?;
            byte
        } else {
            i = i.checked_add(1).ok_or(Errno::Einval)?;
            b
        };

        let slot = out.get_mut(o).ok_or(Errno::Einval)?;
        *slot = decoded;
        o = o.checked_add(1).ok_or(Errno::Einval)?;
    }

    Ok(o)
}

/// Looks up the first mount entry matching `target` (raw slice comparison).
pub fn lookup_by_target<'a>(buf: &'a [u8], target: &[u8]) -> Result<Option<MountEntry<'a>>, Errno> {
    let mut rest = buf;
    while let Some((entry, next)) = next_mount(rest)? {
        rest = next;
        if entry.target == target {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Looks up the first mount entry matching `fstype`.
pub fn lookup_by_fstype<'a>(buf: &'a [u8], fstype: &[u8]) -> Result<Option<MountEntry<'a>>, Errno> {
    let mut rest = buf;
    while let Some((entry, next)) = next_mount(rest)? {
        rest = next;
        if entry.fstype == fstype {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
