//! Deterministic, zero-allocation POSIX `/etc/passwd` and `/etc/group` record parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single parsed `/etc/passwd` record borrowing slices directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswdEntry<'a> {
    /// Login name.
    pub name: &'a [u8],
    /// Password placeholder field.
    pub passwd: &'a [u8],
    /// Numeric user ID.
    pub uid: u32,
    /// Numeric primary group ID.
    pub gid: u32,
    /// User information / GECOS field.
    pub gecos: &'a [u8],
    /// Home directory path.
    pub home: &'a [u8],
    /// Login shell path.
    pub shell: &'a [u8],
}

/// A single parsed `/etc/group` record borrowing slices directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupEntry<'a> {
    /// Group name.
    pub name: &'a [u8],
    /// Group password placeholder field.
    pub passwd: &'a [u8],
    /// Numeric group ID.
    pub gid: u32,
    /// Raw comma-separated member list slice (empty if none).
    pub members: &'a [u8],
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

fn is_blank_or_comment(line: &[u8]) -> bool {
    let mut s = line;
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s.is_empty() || s.starts_with(b"#")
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

/// Scans the next `/etc/passwd` record from `buf`.
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comments, requires exact 7
/// colon-separated fields, parses `uid`/`gid` as `u32`, and returns `Ok(None)` at EOF.
/// Rejects wrong field counts or invalid/overflowing numeric IDs with [`Errno::Einval`].
pub fn next_passwd(buf: &[u8]) -> Result<Option<(PasswdEntry<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (line, next) = split_line(rest);
        rest = next;

        if is_blank_or_comment(line) {
            continue;
        }

        let mut fields = line.split(|&b| b == b':');
        let name = fields.next().ok_or(Errno::Einval)?;
        let passwd = fields.next().ok_or(Errno::Einval)?;
        let uid_raw = fields.next().ok_or(Errno::Einval)?;
        let gid_raw = fields.next().ok_or(Errno::Einval)?;
        let gecos = fields.next().ok_or(Errno::Einval)?;
        let home = fields.next().ok_or(Errno::Einval)?;
        let shell = fields.next().ok_or(Errno::Einval)?;
        if fields.next().is_some() {
            return Err(Errno::Einval);
        }

        let uid = parse_u32_digits(uid_raw)?;
        let gid = parse_u32_digits(gid_raw)?;

        return Ok(Some((
            PasswdEntry {
                name,
                passwd,
                uid,
                gid,
                gecos,
                home,
                shell,
            },
            rest,
        )));
    }
    Ok(None)
}

/// Scans the next `/etc/group` record from `buf`.
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comments, requires exact 4
/// colon-separated fields, parses `gid` as `u32`, and returns `Ok(None)` at EOF.
/// Rejects wrong field counts or invalid/overflowing `gid` values with [`Errno::Einval`].
pub fn next_group(buf: &[u8]) -> Result<Option<(GroupEntry<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (line, next) = split_line(rest);
        rest = next;

        if is_blank_or_comment(line) {
            continue;
        }

        let mut fields = line.split(|&b| b == b':');
        let name = fields.next().ok_or(Errno::Einval)?;
        let passwd = fields.next().ok_or(Errno::Einval)?;
        let gid_raw = fields.next().ok_or(Errno::Einval)?;
        let members = fields.next().ok_or(Errno::Einval)?;
        if fields.next().is_some() {
            return Err(Errno::Einval);
        }

        let gid = parse_u32_digits(gid_raw)?;

        return Ok(Some((
            GroupEntry {
                name,
                passwd,
                gid,
                members,
            },
            rest,
        )));
    }
    Ok(None)
}

/// Iterates the next non-empty comma-separated member name from `members`.
#[must_use]
pub fn next_member(members: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut s = members;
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
