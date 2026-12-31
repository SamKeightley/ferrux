//! Deterministic, zero-allocation IRC (RFC 2812 / IRCv3 message-tags)
//! line message codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Default plaintext IRC TCP port.
pub const IRC_PORT: u16 = 6667;
/// Default TLS IRC TCP port.
pub const IRCS_PORT: u16 = 6697;
/// Standard RFC 2812 maximum message line length including CRLF.
pub const IRC_MAX_LINE_LEN: usize = 512;

fn has_forbidden_byte(slice: &[u8]) -> bool {
    slice.iter().any(|&b| matches!(b, b'\r' | b'\n' | b'\0'))
}

fn is_valid_command(cmd: &[u8]) -> bool {
    if cmd.is_empty() {
        return false;
    }
    if cmd.len() == 3 && cmd.iter().all(u8::is_ascii_digit) {
        return true;
    }
    cmd.iter().all(u8::is_ascii_alphabetic)
}

fn skip_leading_spaces(mut s: &[u8]) -> &[u8] {
    while let Some((&b' ', rest)) = s.split_first() {
        s = rest;
    }
    s
}

fn trim_trailing_spaces(mut s: &[u8]) -> &[u8] {
    while let Some((&b' ', rest)) = s.split_last() {
        s = rest;
    }
    s
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Borrowed IRC message (RFC 2812 with optional IRCv3 `@tags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrcMessage<'a> {
    /// Optional IRCv3 message tags slice (excluding leading `@`).
    pub tags: Option<&'a [u8]>,
    /// Optional source prefix slice (excluding leading `:`).
    pub prefix: Option<&'a [u8]>,
    /// Required ASCII-alpha or 3-digit numeric command.
    pub command: &'a [u8],
    /// Middle parameters slice (empty when none are present).
    pub params: &'a [u8],
    /// Optional trailing parameter slice (excluding leading `:` / ` :`).
    pub trailing: Option<&'a [u8]>,
}

impl<'a> IrcMessage<'a> {
    /// Parse an IRC message line, stripping an optional trailing `\r\n`.
    ///
    /// Rejects empty input, missing/invalid commands, and embedded `\r`, `\n`,
    /// or `\0` bytes with [`Errno::Einval`].
    pub fn parse_message(line: &'a [u8]) -> Result<Self, Errno> {
        let mut rest = line.strip_suffix(b"\r\n").unwrap_or(line);
        if rest.is_empty() || has_forbidden_byte(rest) {
            return Err(Errno::Einval);
        }

        // Optional IRCv3 @tags
        let tags = if let Some(after_at) = rest.strip_prefix(b"@") {
            let sp = after_at.iter().position(|&b| b == b' ').ok_or(Errno::Einval)?;
            let t = after_at.get(..sp).ok_or(Errno::Einval)?;
            if t.is_empty() {
                return Err(Errno::Einval);
            }
            let next = sp.checked_add(1).ok_or(Errno::Einval)?;
            rest = skip_leading_spaces(after_at.get(next..).ok_or(Errno::Einval)?);
            Some(t)
        } else {
            None
        };

        // Optional :prefix
        let prefix = if let Some(after_colon) = rest.strip_prefix(b":") {
            let sp = after_colon
                .iter()
                .position(|&b| b == b' ')
                .ok_or(Errno::Einval)?;
            let p = after_colon.get(..sp).ok_or(Errno::Einval)?;
            if p.is_empty() {
                return Err(Errno::Einval);
            }
            let next = sp.checked_add(1).ok_or(Errno::Einval)?;
            rest = skip_leading_spaces(after_colon.get(next..).ok_or(Errno::Einval)?);
            Some(p)
        } else {
            None
        };

        // Required command
        let (command, after_cmd) = if let Some(sp) = rest.iter().position(|&b| b == b' ') {
            let cmd = rest.get(..sp).ok_or(Errno::Einval)?;
            let next = sp.checked_add(1).ok_or(Errno::Einval)?;
            let tail = skip_leading_spaces(rest.get(next..).ok_or(Errno::Einval)?);
            (cmd, tail)
        } else {
            (rest, &[][..])
        };

        if !is_valid_command(command) {
            return Err(Errno::Einval);
        }

        // Middle params + optional :trailing
        let (params, trailing) = if let Some(tr) = after_cmd.strip_prefix(b":") {
            (&[][..], Some(tr))
        } else if let Some(idx) = find_subslice(after_cmd, b" :") {
            let p = trim_trailing_spaces(after_cmd.get(..idx).ok_or(Errno::Einval)?);
            let tr_start = idx.checked_add(2).ok_or(Errno::Einval)?;
            let tr = after_cmd.get(tr_start..).ok_or(Errno::Einval)?;
            (p, Some(tr))
        } else {
            (trim_trailing_spaces(after_cmd), None)
        };

        Ok(Self {
            tags,
            prefix,
            command,
            params,
            trailing,
        })
    }
}

fn push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) -> Result<(), Errno> {
    let end = pos.checked_add(src.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(*pos..end).ok_or(Errno::Enomem)?;
    dst.copy_from_slice(src);
    *pos = end;
    Ok(())
}

/// Encode `msg` into `out` terminated by `\r\n`, returning the number of bytes written.
///
/// Validates that `command` is valid and that no field contains `\r`, `\n`, or `\0`.
/// Returns [`Errno::Enomem`] if `out` is too short.
pub fn encode_message(msg: &IrcMessage<'_>, out: &mut [u8]) -> Result<usize, Errno> {
    if !is_valid_command(msg.command) || has_forbidden_byte(msg.command) {
        return Err(Errno::Einval);
    }
    if let Some(t) = msg.tags
        && (t.is_empty() || has_forbidden_byte(t))
    {
        return Err(Errno::Einval);
    }
    if let Some(p) = msg.prefix
        && (p.is_empty() || has_forbidden_byte(p))
    {
        return Err(Errno::Einval);
    }
    if has_forbidden_byte(msg.params) {
        return Err(Errno::Einval);
    }
    if let Some(tr) = msg.trailing
        && has_forbidden_byte(tr)
    {
        return Err(Errno::Einval);
    }

    let mut pos = 0usize;
    if let Some(t) = msg.tags {
        push_bytes(out, &mut pos, b"@")?;
        push_bytes(out, &mut pos, t)?;
        push_bytes(out, &mut pos, b" ")?;
    }
    if let Some(p) = msg.prefix {
        push_bytes(out, &mut pos, b":")?;
        push_bytes(out, &mut pos, p)?;
        push_bytes(out, &mut pos, b" ")?;
    }
    push_bytes(out, &mut pos, msg.command)?;
    if !msg.params.is_empty() {
        push_bytes(out, &mut pos, b" ")?;
        push_bytes(out, &mut pos, msg.params)?;
    }
    if let Some(tr) = msg.trailing {
        push_bytes(out, &mut pos, b" :")?;
        push_bytes(out, &mut pos, tr)?;
    }
    push_bytes(out, &mut pos, b"\r\n")?;
    Ok(pos)
}
