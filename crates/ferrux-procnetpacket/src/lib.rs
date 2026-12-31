//! Zero-allocation Linux `/proc/net/packet` socket table parser crate.
//!
//! Skips the header line and parses the 9 fields (`sk` hex pointer, `RefCnt`
//! decimal, `Type` decimal, `Proto` hex ethertype, `Iface` decimal, `R`
//! decimal, `Rmem` decimal, `User` decimal, `Inode` decimal) with
//! CRLF/whitespace trimming and malformed row rejection.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Errors returned when parsing a `/proc/net/packet` data row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Fewer than 9 whitespace-separated fields were present.
    MissingField,
    /// More than 9 whitespace-separated fields were present.
    ExtraFields,
    /// A hexadecimal field (`sk`, `Proto`) is invalid or overflows.
    InvalidHex,
    /// A decimal field is invalid or overflows.
    InvalidDecimal,
}

/// A parsed row from `/proc/net/packet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketSocketEntry {
    /// Kernel socket pointer (`sk`, hex).
    pub sk: u64,
    /// Reference count (`RefCnt`, decimal).
    pub ref_cnt: u32,
    /// Socket type (`Type`, decimal).
    pub sock_type: u32,
    /// Ethertype protocol (`Proto`, hex).
    pub proto: u16,
    /// Interface index (`Iface`, decimal; `0` means all interfaces).
    pub iface: u32,
    /// Running flag (`R`, decimal).
    pub running: u32,
    /// Receive memory allocation (`Rmem`, decimal).
    pub rmem: u64,
    /// Owning user ID (`User`, decimal).
    pub user: u32,
    /// Socket inode number (`Inode`, decimal).
    pub inode: u64,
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

fn parse_dec_u32(bytes: &[u8]) -> Result<u32, ParseError> {
    let v = parse_dec_u64(bytes)?;
    u32::try_from(v).map_err(|_| ParseError::InvalidDecimal)
}

/// Parses a single `/proc/net/packet` data row (after the header line).
pub fn parse_row(raw: &[u8]) -> Result<PacketSocketEntry, ParseError> {
    let without_cr = raw.strip_suffix(b"\r").unwrap_or(raw);
    let mut rest = trim_ws(without_cr);

    let (sk_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (ref_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (type_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (proto_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (iface_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (r_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (rmem_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (user_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (inode_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    if !trim_ws(r).is_empty() {
        return Err(ParseError::ExtraFields);
    }

    let proto_u64 = parse_hex_u64(proto_tok)?;
    let proto = u16::try_from(proto_u64).map_err(|_| ParseError::InvalidHex)?;

    Ok(PacketSocketEntry {
        sk: parse_hex_u64(sk_tok)?,
        ref_cnt: parse_dec_u32(ref_tok)?,
        sock_type: parse_dec_u32(type_tok)?,
        proto,
        iface: parse_dec_u32(iface_tok)?,
        running: parse_dec_u32(r_tok)?,
        rmem: parse_dec_u64(rmem_tok)?,
        user: parse_dec_u32(user_tok)?,
        inode: parse_dec_u64(inode_tok)?,
    })
}

/// Zero-allocation iterator over `/proc/net/packet` rows.
///
/// Automatically skips the header line and any blank lines.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetPacketIter<'a> {
    remaining: &'a [u8],
    header_skipped: bool,
}

impl<'a> ProcNetPacketIter<'a> {
    /// Creates a new iterator over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            remaining: input,
            header_skipped: false,
        }
    }
}

impl<'a> Iterator for ProcNetPacketIter<'a> {
    type Item = Result<PacketSocketEntry, ParseError>;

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

/// Zero-allocation view over a `/proc/net/packet` buffer.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetPacket<'a> {
    input: &'a [u8],
}

impl<'a> ProcNetPacket<'a> {
    /// Creates a new view over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// Returns an iterator over parsed packet socket entries.
    #[must_use]
    pub const fn iter(&self) -> ProcNetPacketIter<'a> {
        ProcNetPacketIter::new(self.input)
    }
}
