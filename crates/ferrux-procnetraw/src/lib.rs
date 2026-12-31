//! Zero-allocation Linux `/proc/net/raw` (IPv4) socket table parser crate.
//!
//! Skips the header line and parses `slot`, `local_address` and `rem_address`
//! (`IP:proto` in little-endian hex), `st` state byte, `tx_queue:rx_queue`,
//! `uid`, `inode`, and optional `drops` with CRLF/whitespace trimming and
//! malformed row rejection.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Errors returned when parsing a `/proc/net/raw` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Required column is missing.
    MissingField,
    /// Slot field is missing its trailing `:` or is not a valid decimal `u32`.
    InvalidSlot,
    /// Address field is not in `XXXXXXXX:YYYY` hexadecimal format.
    InvalidAddress,
    /// `tx_queue:rx_queue` field is malformed.
    InvalidQueues,
    /// A hexadecimal field is invalid or overflows.
    InvalidHex,
    /// A decimal field (`uid`, `inode`, `drops`) is invalid or overflows.
    InvalidDecimal,
}

/// IPv4 raw socket endpoint decoded from `/proc/net/raw` hex format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    /// Raw little-endian IPv4 address from `/proc/net/raw`.
    pub addr_le: u32,
    /// IP protocol number (e.g., `1` for ICMP, `2` for IGMP).
    pub proto: u16,
}

impl Endpoint {
    /// Returns the IPv4 octets in network byte order (from LE host encoding).
    #[must_use]
    pub const fn octets(&self) -> [u8; 4] {
        self.addr_le.to_le_bytes()
    }
}

/// A parsed row from `/proc/net/raw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawSocketEntry {
    /// Kernel hash slot number (`sl`).
    pub slot: u32,
    /// Local IPv4 address and protocol number.
    pub local: Endpoint,
    /// Remote IPv4 address and protocol number.
    pub remote: Endpoint,
    /// Socket state byte (`st`).
    pub state: u8,
    /// Outgoing transmit queue size in bytes.
    pub tx_queue: u32,
    /// Incoming receive queue size in bytes.
    pub rx_queue: u32,
    /// Owning user ID.
    pub uid: u32,
    /// Socket inode number.
    pub inode: u64,
    /// Packet drop counter (`drops`), if present on the row.
    pub drops: Option<u64>,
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

fn parse_hex_u32(bytes: &[u8]) -> Result<u32, ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::InvalidHex);
    }
    let mut val = 0u32;
    for &b in bytes {
        let nibble = match b {
            b'0'..=b'9' => u32::from(b.saturating_sub(b'0')),
            b'a'..=b'f' => u32::from(b.saturating_sub(b'a')).saturating_add(10),
            b'A'..=b'F' => u32::from(b.saturating_sub(b'A')).saturating_add(10),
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

fn split_colon(bytes: &[u8]) -> Option<TokenStep<'_>> {
    let idx = bytes.iter().position(|&b| b == b':')?;
    let left = bytes.get(..idx)?;
    let right = bytes.get(idx.saturating_add(1)..)?;
    Some((left, right))
}

fn parse_endpoint(tok: &[u8]) -> Result<Endpoint, ParseError> {
    let (ip_hex, proto_hex) = split_colon(tok).ok_or(ParseError::InvalidAddress)?;
    if ip_hex.len() != 8 || proto_hex.is_empty() || proto_hex.len() > 4 {
        return Err(ParseError::InvalidAddress);
    }
    let addr_le = parse_hex_u32(ip_hex).map_err(|_| ParseError::InvalidAddress)?;
    let proto_u32 = parse_hex_u32(proto_hex).map_err(|_| ParseError::InvalidAddress)?;
    let proto = u16::try_from(proto_u32).map_err(|_| ParseError::InvalidAddress)?;
    Ok(Endpoint { addr_le, proto })
}

/// Parses a single `/proc/net/raw` data row (after the header line).
pub fn parse_row(raw: &[u8]) -> Result<RawSocketEntry, ParseError> {
    let without_cr = raw.strip_suffix(b"\r").unwrap_or(raw);
    let mut rest = trim_ws(without_cr);

    let (sl_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let sl_digits = sl_tok.strip_suffix(b":").ok_or(ParseError::InvalidSlot)?;
    let slot = parse_dec_u32(sl_digits).map_err(|_| ParseError::InvalidSlot)?;

    let (local_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let local = parse_endpoint(local_tok)?;

    let (rem_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let remote = parse_endpoint(rem_tok)?;

    let (st_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let st_val = parse_hex_u32(st_tok)?;
    let state = u8::try_from(st_val).map_err(|_| ParseError::InvalidHex)?;

    let (queues_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (tx_hex, rx_hex) = split_colon(queues_tok).ok_or(ParseError::InvalidQueues)?;
    let tx_queue = parse_hex_u32(tx_hex).map_err(|_| ParseError::InvalidQueues)?;
    let rx_queue = parse_hex_u32(rx_hex).map_err(|_| ParseError::InvalidQueues)?;

    // Skip `tr:tm->when` and `retrnsmt`.
    let (_tr_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (_retrnsmt_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;

    let (uid_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let uid = parse_dec_u32(uid_tok)?;

    // Skip `timeout`.
    let (_timeout_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;

    let (inode_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    let inode = parse_dec_u64(inode_tok)?;

    // Optional `ref`, `pointer`, `drops`.
    let drops = if let Some((_ref_tok, r2)) = next_token(r) {
        if let Some((_ptr_tok, r3)) = next_token(r2) {
            if let Some((drops_tok, _tail)) = next_token(r3) {
                Some(parse_dec_u64(drops_tok)?)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    Ok(RawSocketEntry {
        slot,
        local,
        remote,
        state,
        tx_queue,
        rx_queue,
        uid,
        inode,
        drops,
    })
}

/// Zero-allocation iterator over `/proc/net/raw` rows.
///
/// Automatically skips the header line and any blank lines.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetRawIter<'a> {
    remaining: &'a [u8],
    header_skipped: bool,
}

impl<'a> ProcNetRawIter<'a> {
    /// Creates a new iterator over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            remaining: input,
            header_skipped: false,
        }
    }
}

impl<'a> Iterator for ProcNetRawIter<'a> {
    type Item = Result<RawSocketEntry, ParseError>;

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

/// Zero-allocation view over a `/proc/net/raw` buffer.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetRaw<'a> {
    input: &'a [u8],
}

impl<'a> ProcNetRaw<'a> {
    /// Creates a new view over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// Returns an iterator over parsed raw socket entries.
    #[must_use]
    pub const fn iter(&self) -> ProcNetRawIter<'a> {
        ProcNetRawIter::new(self.input)
    }
}
