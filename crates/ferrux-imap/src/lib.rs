//! Deterministic, zero-allocation IMAP4rev2 (RFC 9051 / RFC 3501) command tag,
//! response line, and literal length framing codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard IMAP TCP port (`143`).
pub const IMAP_PORT: u16 = 143;
/// Standard implicit-TLS IMAPS TCP port (`993`).
pub const IMAPS_PORT: u16 = 993;

/// Parsed IMAP command line (`<tag> <command>[ <args>]\r\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImapCommand<'a> {
    /// Borrowed non-empty command tag slice.
    pub tag: &'a [u8],
    /// Borrowed ASCII-alphabetic command name slice.
    pub command: &'a [u8],
    /// Borrowed remaining argument slice (empty if no arguments).
    pub args: &'a [u8],
}

/// Parses an IMAP command line, stripping an optional trailing `\r\n`.
///
/// Validates a non-empty tag and an ASCII-alphabetic command name.
pub fn parse_command(line: &[u8]) -> Result<ImapCommand<'_>, Errno> {
    let trimmed = line.strip_suffix(b"\r\n").unwrap_or(line);
    let sp1 = trimmed.iter().position(|&b| b == b' ').ok_or(Errno::Einval)?;
    let tag = trimmed.get(..sp1).ok_or(Errno::Einval)?;
    if tag.is_empty() {
        return Err(Errno::Einval);
    }
    let after_tag = trimmed.get(sp1.saturating_add(1)..).ok_or(Errno::Einval)?;
    let (command, args) = match after_tag.iter().position(|&b| b == b' ') {
        Some(sp2) => {
            let cmd = after_tag.get(..sp2).ok_or(Errno::Einval)?;
            let a = after_tag.get(sp2.saturating_add(1)..).ok_or(Errno::Einval)?;
            (cmd, a)
        }
        None => (after_tag, [].as_slice()),
    };
    if command.is_empty() || !command.iter().all(u8::is_ascii_alphabetic) {
        return Err(Errno::Einval);
    }
    Ok(ImapCommand { tag, command, args })
}

/// IMAP response condition status token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImapStatus {
    /// `OK`.
    Ok,
    /// `NO`.
    No,
    /// `BAD`.
    Bad,
    /// `PREAUTH`.
    Preauth,
    /// `BYE`.
    Bye,
}

impl ImapStatus {
    /// Parses an IMAP status token using case-insensitive ASCII matching.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.eq_ignore_ascii_case(b"OK") {
            Some(Self::Ok)
        } else if b.eq_ignore_ascii_case(b"NO") {
            Some(Self::No)
        } else if b.eq_ignore_ascii_case(b"BAD") {
            Some(Self::Bad)
        } else if b.eq_ignore_ascii_case(b"PREAUTH") {
            Some(Self::Preauth)
        } else if b.eq_ignore_ascii_case(b"BYE") {
            Some(Self::Bye)
        } else {
            None
        }
    }
}

/// Parsed IMAP server response line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImapResponse<'a> {
    /// Tagged completion response (`<tag> <status>[ <text>]`).
    Tagged {
        /// Response tag matching a client command tag.
        tag: &'a [u8],
        /// Completion status (`OK`, `NO`, `BAD`, `PREAUTH`, or `BYE`).
        status: ImapStatus,
        /// Optional response text after status.
        text: &'a [u8],
    },
    /// Untagged server response (`* <rest>`).
    Untagged {
        /// Borrowed bytes following `"* "`.
        rest: &'a [u8],
    },
    /// Command continuation request (`+ <text>`).
    Continuation {
        /// Borrowed bytes following `"+ "`.
        text: &'a [u8],
    },
}

/// Parses an IMAP response line, stripping an optional trailing `\r\n`.
pub fn parse_response(line: &[u8]) -> Result<ImapResponse<'_>, Errno> {
    let trimmed = line.strip_suffix(b"\r\n").unwrap_or(line);
    if let Some(rest) = trimmed.strip_prefix(b"* ") {
        return Ok(ImapResponse::Untagged { rest });
    }
    if let Some(text) = trimmed.strip_prefix(b"+ ") {
        return Ok(ImapResponse::Continuation { text });
    }
    let sp1 = trimmed.iter().position(|&b| b == b' ').ok_or(Errno::Einval)?;
    let tag = trimmed.get(..sp1).ok_or(Errno::Einval)?;
    if tag.is_empty() || tag == b"*" || tag == b"+" {
        return Err(Errno::Einval);
    }
    let after_tag = trimmed.get(sp1.saturating_add(1)..).ok_or(Errno::Einval)?;
    let (status_bytes, text) = match after_tag.iter().position(|&b| b == b' ') {
        Some(sp2) => {
            let st = after_tag.get(..sp2).ok_or(Errno::Einval)?;
            let tx = after_tag.get(sp2.saturating_add(1)..).ok_or(Errno::Einval)?;
            (st, tx)
        }
        None => (after_tag, [].as_slice()),
    };
    let status = ImapStatus::from_bytes(status_bytes).ok_or(Errno::Einval)?;
    Ok(ImapResponse::Tagged { tag, status, text })
}

/// Parses a trailing IMAP literal length suffix `{<digits>}` or `{<digits>+}`
/// per RFC 9051 §4.3 (stripping an optional trailing `\r\n`).
pub fn parse_literal_len(line: &[u8]) -> Option<usize> {
    let trimmed = line.strip_suffix(b"\r\n").unwrap_or(line);
    let inner = trimmed.strip_suffix(b"}")?;
    let open = inner.iter().rposition(|&b| b == b'{')?;
    let raw = inner.get(open.saturating_add(1)..)?;
    let digits = raw.strip_suffix(b"+").unwrap_or(raw);
    if digits.is_empty() {
        return None;
    }
    let mut acc = 0usize;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc
            .checked_mul(10)?
            .checked_add(usize::from(b.saturating_sub(b'0')))?;
    }
    Some(acc)
}
