//! Zero-allocation Linux `/proc/net/unix` socket table parser crate.
//!
//! Skips the header line and parses `Num` (hex), `RefCount` (hex), `Protocol`
//! (hex), `Flags` (hex), `Type` (hex -> `SocketType`), `St` (hex), `Inode`
//! (decimal), and optional `Path` (including `@` abstract socket helper),
//! with CRLF/whitespace trimming and malformed row rejection.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Errors returned when parsing a `/proc/net/unix` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Required column is missing.
    MissingField,
    /// `Num` field is missing its trailing `:` or is not a valid hex `u64`.
    InvalidNum,
    /// A hexadecimal field is invalid or overflows.
    InvalidHex,
    /// `Inode` field is not a valid decimal `u64`.
    InvalidDecimal,
}

/// Unix domain socket type values exposed in `/proc/net/unix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketType {
    /// `0x0001` `SOCK_STREAM`
    Stream,
    /// `0x0002` `SOCK_DGRAM`
    Dgram,
    /// `0x0005` `SOCK_SEQPACKET`
    Seqpacket,
    /// Any other socket type value.
    Unknown(u16),
}

impl SocketType {
    /// Converts a raw `/proc/net/unix` `Type` value into a `SocketType`.
    #[must_use]
    pub const fn from_code(code: u16) -> Self {
        match code {
            1 => Self::Stream,
            2 => Self::Dgram,
            5 => Self::Seqpacket,
            other => Self::Unknown(other),
        }
    }
}

/// A parsed row from `/proc/net/unix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnixSocketEntry<'a> {
    /// Kernel socket table slot/pointer (`Num`, hex).
    pub num: u64,
    /// Reference count (`RefCount`, hex).
    pub ref_count: u64,
    /// Protocol number (`Protocol`, hex).
    pub protocol: u32,
    /// Socket flags (`Flags`, hex).
    pub flags: u32,
    /// Socket type (`Type`, hex).
    pub sock_type: SocketType,
    /// Socket state (`St`, hex).
    pub state: u8,
    /// Socket inode number (`Inode`, decimal).
    pub inode: u64,
    /// Optional bound socket path (or `@...` for abstract namespace sockets).
    pub path: Option<&'a [u8]>,
}

impl<'a> UnixSocketEntry<'a> {
    /// Returns `true` if `path` is present and starts with `@` (Linux abstract namespace).
    #[must_use]
    pub fn is_abstract(&self) -> bool {
        matches!(self.path, Some(p) if p.starts_with(b"@"))
    }
}

#[inline]
const fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn trim_ws(mut input: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = input.split_first() {
        if is_ws(first) {
            input = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = input.split_last() {
        if is_ws(last) {
            input = rest;
        } else {
            break;
        }
    }
    input
}

type TokenStep<'a> = (&'a [u8], &'a [u8]);

fn next_token(input: &[u8]) -> Option<TokenStep<'_>> {
    let trimmed = trim_ws(input);
    if trimmed.is_empty() {
        return None;
    }
    let mut pos = 0usize;
    while let Some(&b) = trimmed.get(pos) {
        if is_ws(b) {
            break;
        }
        pos = pos.saturating_add(1);
    }
    let tok = trimmed.get(..pos)?;
    let rest = trimmed.get(pos..).map_or(b"".as_slice(), trim_ws);
    Some((tok, rest))
}

fn parse_hex_u64(bytes: &[u8]) -> Result<u64, ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::InvalidHex);
    }
    let mut val = 0u64;
    for &b in bytes {
        let nibble = match b {
            b'0'..=b'9' => u64::from(b.saturating_sub(b'0')),
            b'a'..=b'f' => u64::from(b.saturating_sub(b'a')).saturating_add(10),
            b'A'..=b'F' => u64::from(b.saturating_sub(b'A')).saturating_add(10),
            _ => return Err(ParseError::InvalidHex),
        };
        val = val
            .checked_mul(16)
            .and_then(|v| v.checked_add(nibble))
            .ok_or(ParseError::InvalidHex)?;
    }
    Ok(val)
}

fn parse_hex_u32(bytes: &[u8]) -> Result<u32, ParseError> {
    let v = parse_hex_u64(bytes)?;
    u32::try_from(v).map_err(|_| ParseError::InvalidHex)
}

fn parse_dec_u64(bytes: &[u8]) -> Result<u64, ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::InvalidDecimal);
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(ParseError::InvalidDecimal);
        }
        let digit = u64::from(b.saturating_sub(b'0'));
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(ParseError::InvalidDecimal)?;
    }
    Ok(val)
}

/// Parses a single `/proc/net/unix` data row (after the header line).
pub fn parse_row(raw: &[u8]) -> Result<UnixSocketEntry<'_>, ParseError> {
    let without_cr = raw.strip_suffix(b"\r").unwrap_or(raw);
    let mut rest = trim_ws(without_cr);

    let (num_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let num_hex = num_tok.strip_suffix(b":").ok_or(ParseError::InvalidNum)?;
    let num = parse_hex_u64(num_hex).map_err(|_| ParseError::InvalidNum)?;

    let (ref_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let ref_count = parse_hex_u64(ref_tok)?;

    let (proto_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let protocol = parse_hex_u32(proto_tok)?;

    let (flags_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let flags = parse_hex_u32(flags_tok)?;

    let (type_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let type_u64 = parse_hex_u64(type_tok)?;
    let type_u16 = u16::try_from(type_u64).map_err(|_| ParseError::InvalidHex)?;
    let sock_type = SocketType::from_code(type_u16);

    let (st_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let st_u64 = parse_hex_u64(st_tok)?;
    let state = u8::try_from(st_u64).map_err(|_| ParseError::InvalidHex)?;

    let (inode_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    let inode = parse_dec_u64(inode_tok)?;

    let path_trimmed = trim_ws(r);
    let path = if path_trimmed.is_empty() {
        None
    } else {
        Some(path_trimmed)
    };

    Ok(UnixSocketEntry {
        num,
        ref_count,
        protocol,
        flags,
        sock_type,
        state,
        inode,
        path,
    })
}

/// Zero-allocation iterator over `/proc/net/unix` rows.
///
/// Automatically skips the header line and any blank lines.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetUnixIter<'a> {
    remaining: &'a [u8],
    header_skipped: bool,
}

impl<'a> ProcNetUnixIter<'a> {
    /// Creates a new iterator over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            remaining: input,
            header_skipped: false,
        }
    }
}

impl<'a> Iterator for ProcNetUnixIter<'a> {
    type Item = Result<UnixSocketEntry<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.remaining.is_empty() {
                return None;
            }
            let (raw_line, rest) = match self.remaining.iter().position(|&b| b == b'\n') {
                Some(idx) => {
                    let l = self.remaining.get(..idx).unwrap_or(b"");
                    let r = self
                        .remaining
                        .get(idx.saturating_add(1)..)
                        .unwrap_or(b"");
                    (l, r)
                }
                None => (self.remaining, b"".as_slice()),
            };
            self.remaining = rest;

            if !self.header_skipped {
                self.header_skipped = true;
                continue;
            }

            let without_cr = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if trim_ws(without_cr).is_empty() {
                continue;
            }

            return Some(parse_row(without_cr));
        }
    }
}

/// Zero-allocation view over a `/proc/net/unix` buffer.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetUnix<'a> {
    input: &'a [u8],
}

impl<'a> ProcNetUnix<'a> {
    /// Creates a new view over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// Returns an iterator over parsed Unix domain socket entries.
    #[must_use]
    pub const fn iter(&self) -> ProcNetUnixIter<'a> {
        ProcNetUnixIter::new(self.input)
    }
}
