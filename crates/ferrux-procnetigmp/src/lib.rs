//! Zero-allocation Linux `/proc/net/igmp` multicast membership parser crate.
//!
//! Skips the header line and parses device header lines
//! (`Idx Device : Count Querier`) and indented multicast group rows
//! (`<hex_group> <Users> <Timer> <Reporter>`), converting little-endian hex
//! IPv4 multicast groups to `[u8; 4]`, with CRLF/whitespace trimming and
//! malformed row rejection.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Errors returned when parsing a `/proc/net/igmp` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Required column is missing.
    MissingField,
    /// Unexpected trailing fields were present.
    ExtraFields,
    /// Device header line is missing the `:` separator.
    MissingColon,
    /// Group address appeared before any device header line.
    GroupWithoutDevice,
    /// Multicast group address is not a valid 8-digit hex `u32`.
    InvalidGroupHex,
    /// A decimal field is invalid or overflows.
    InvalidDecimal,
    /// Timer field is malformed (missing `:`).
    InvalidTimer,
}

/// Device header entry from `/proc/net/igmp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IgmpDevice<'a> {
    /// Interface index (`Idx`).
    pub index: u32,
    /// Network device name (`Device`).
    pub device: &'a [u8],
    /// Reported multicast group count (`Count`).
    pub count: u32,
    /// IGMP querier version string (e.g., `V1`, `V2`, `V3`).
    pub querier: &'a [u8],
}

/// Multicast group membership row from `/proc/net/igmp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IgmpGroup<'a> {
    /// Owning interface name from the preceding device header.
    pub device: &'a [u8],
    /// Multicast group address in raw little-endian `u32` encoding.
    pub group_le: u32,
    /// Reference/user count (`Users`).
    pub users: u32,
    /// Raw timer field (`Timer`, e.g., `0:00000000`).
    pub timer: &'a [u8],
    /// Reporter flag (`Reporter`, typically `0` or `1`).
    pub reporter: u32,
}

impl<'a> IgmpGroup<'a> {
    /// Returns the multicast IPv4 group octets in network byte order.
    #[must_use]
    pub const fn group_octets(&self) -> [u8; 4] {
        self.group_le.to_le_bytes()
    }
}

/// A parsed record from `/proc/net/igmp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgmpRecord<'a> {
    /// Device header line.
    Device(IgmpDevice<'a>),
    /// Indented multicast group membership line.
    Group(IgmpGroup<'a>),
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

fn parse_dec_u32(bytes: &[u8]) -> Result<u32, ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::InvalidDecimal);
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(ParseError::InvalidDecimal);
        }
        let digit = u32::from(b.saturating_sub(b'0'));
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(ParseError::InvalidDecimal)?;
    }
    Ok(val)
}

fn parse_group_hex(bytes: &[u8]) -> Result<u32, ParseError> {
    if bytes.len() != 8 {
        return Err(ParseError::InvalidGroupHex);
    }
    let mut val = 0u32;
    for &b in bytes {
        let nibble = match b {
            b'0'..=b'9' => u32::from(b.saturating_sub(b'0')),
            b'a'..=b'f' => u32::from(b.saturating_sub(b'a')).saturating_add(10),
            b'A'..=b'F' => u32::from(b.saturating_sub(b'A')).saturating_add(10),
            _ => return Err(ParseError::InvalidGroupHex),
        };
        val = val
            .checked_mul(16)
            .and_then(|v| v.checked_add(nibble))
            .ok_or(ParseError::InvalidGroupHex)?;
    }
    Ok(val)
}

/// Parses a single device header line (`Idx Device : Count Querier`).
pub fn parse_device_line(raw: &[u8]) -> Result<IgmpDevice<'_>, ParseError> {
    let without_cr = raw.strip_suffix(b"\r").unwrap_or(raw);
    let mut rest = trim_ws(without_cr);

    let (idx_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (device, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;

    let Some(after_colon) = rest.strip_prefix(b":") else {
        return Err(ParseError::MissingColon);
    };
    let (count_tok, r) = next_token(after_colon).ok_or(ParseError::MissingField)?;
    let (querier, r) = next_token(r).ok_or(ParseError::MissingField)?;
    if !trim_ws(r).is_empty() {
        return Err(ParseError::ExtraFields);
    }

    Ok(IgmpDevice {
        index: parse_dec_u32(idx_tok)?,
        device,
        count: parse_dec_u32(count_tok)?,
        querier,
    })
}

/// Parses a single indented multicast group row (`<hex_group> <Users> <Timer> <Reporter>`).
pub fn parse_group_line<'a>(
    raw: &'a [u8],
    device: &'a [u8],
) -> Result<IgmpGroup<'a>, ParseError> {
    let without_cr = raw.strip_suffix(b"\r").unwrap_or(raw);
    let mut rest = trim_ws(without_cr);

    let (group_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (users_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (timer, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (reporter_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    if !trim_ws(r).is_empty() {
        return Err(ParseError::ExtraFields);
    }

    if !timer.contains(&b':') {
        return Err(ParseError::InvalidTimer);
    }

    Ok(IgmpGroup {
        device,
        group_le: parse_group_hex(group_tok)?,
        users: parse_dec_u32(users_tok)?,
        timer,
        reporter: parse_dec_u32(reporter_tok)?,
    })
}

/// Zero-allocation iterator over `/proc/net/igmp` device and group records.
///
/// Automatically skips the header line and blank lines.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetIgmpIter<'a> {
    remaining: &'a [u8],
    header_skipped: bool,
    current_device: Option<&'a [u8]>,
}

impl<'a> ProcNetIgmpIter<'a> {
    /// Creates a new iterator over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            remaining: input,
            header_skipped: false,
            current_device: None,
        }
    }
}

impl<'a> Iterator for ProcNetIgmpIter<'a> {
    type Item = Result<IgmpRecord<'a>, ParseError>;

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

            let is_indented = matches!(without_cr.first(), Some(b' ' | b'\t'));
            if is_indented {
                let Some(device) = self.current_device else {
                    return Some(Err(ParseError::GroupWithoutDevice));
                };
                return Some(parse_group_line(without_cr, device).map(IgmpRecord::Group));
            }

            return match parse_device_line(without_cr) {
                Ok(dev) => {
                    self.current_device = Some(dev.device);
                    Some(Ok(IgmpRecord::Device(dev)))
                }
                Err(err) => Some(Err(err)),
            };
        }
    }
}

/// Zero-allocation view over a `/proc/net/igmp` buffer.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetIgmp<'a> {
    input: &'a [u8],
}

impl<'a> ProcNetIgmp<'a> {
    /// Creates a new view over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// Returns an iterator over parsed IGMP device and group records.
    #[must_use]
    pub const fn iter(&self) -> ProcNetIgmpIter<'a> {
        ProcNetIgmpIter::new(self.input)
    }
}
