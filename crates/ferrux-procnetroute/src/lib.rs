//! Zero-allocation Linux `/proc/net/route` parser and lookup crate.
//!
//! Skips the header line and parses the 11 fields (`Iface`, hex `Destination`,
//! `Gateway`, `Flags`, decimal `RefCnt`, `Use`, `Metric`, hex `Mask`, decimal
//! `MTU`, `Window`, `IRTT`) with LE-to-IPv4 helpers, `is_up()`/`is_gateway()`
//! flag helpers, default-route and interface lookup, CRLF/whitespace trimming,
//! and strict malformed row rejection.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Route flag indicating the route is up (`RTF_UP`).
pub const RTF_UP: u32 = 0x0001;
/// Route flag indicating the destination is a gateway (`RTF_GATEWAY`).
pub const RTF_GATEWAY: u32 = 0x0002;

/// Errors returned when parsing a `/proc/net/route` data row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Fewer than 11 whitespace-separated fields were present.
    MissingField,
    /// More than 11 whitespace-separated fields were present.
    ExtraFields,
    /// A hexadecimal field (`Destination`, `Gateway`, `Flags`, `Mask`) was invalid.
    InvalidHex,
    /// A decimal field (`RefCnt`, `Use`, `Metric`, `MTU`, `Window`, `IRTT`) was invalid.
    InvalidDecimal,
}

/// A parsed routing table entry from `/proc/net/route`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteEntry<'a> {
    /// Interface name (e.g., `eth0`, `wlan0`).
    pub iface: &'a [u8],
    /// Destination network address as raw little-endian `u32` from `/proc/net/route`.
    pub destination: u32,
    /// Gateway address as raw little-endian `u32`.
    pub gateway: u32,
    /// Route flags bitmask (`RTF_*`).
    pub flags: u32,
    /// Reference count for this route.
    pub refcnt: u32,
    /// Route lookup/use count.
    pub use_count: u32,
    /// Route metric / priority.
    pub metric: u32,
    /// Network mask as raw little-endian `u32`.
    pub mask: u32,
    /// Default MTU for this route.
    pub mtu: u32,
    /// Default TCP window size.
    pub window: u32,
    /// Initial round-trip time estimate.
    pub irtt: u32,
}

impl<'a> RouteEntry<'a> {
    /// Returns `true` if `RTF_UP` is set.
    #[must_use]
    pub const fn is_up(&self) -> bool {
        (self.flags & RTF_UP) != 0
    }

    /// Returns `true` if `RTF_GATEWAY` is set.
    #[must_use]
    pub const fn is_gateway(&self) -> bool {
        (self.flags & RTF_GATEWAY) != 0
    }

    /// Returns `true` if this entry is a default route (`0.0.0.0/0`).
    #[must_use]
    pub const fn is_default(&self) -> bool {
        self.destination == 0 && self.mask == 0
    }

    /// Returns the destination IPv4 octets in network byte order (from LE host encoding).
    #[must_use]
    pub const fn destination_octets(&self) -> [u8; 4] {
        self.destination.to_le_bytes()
    }

    /// Returns the gateway IPv4 octets in network byte order (from LE host encoding).
    #[must_use]
    pub const fn gateway_octets(&self) -> [u8; 4] {
        self.gateway.to_le_bytes()
    }

    /// Returns the netmask IPv4 octets in network byte order (from LE host encoding).
    #[must_use]
    pub const fn mask_octets(&self) -> [u8; 4] {
        self.mask.to_le_bytes()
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

/// Parses a single `/proc/net/route` data row (after the header line).
pub fn parse_row(raw: &[u8]) -> Result<RouteEntry<'_>, ParseError> {
    let without_cr = raw.strip_suffix(b"\r").unwrap_or(raw);
    let mut rest = trim_ws(without_cr);

    let (iface, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (dst_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (gw_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (flags_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (refcnt_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (use_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (metric_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (mask_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (mtu_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (window_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    rest = r;
    let (irtt_tok, r) = next_token(rest).ok_or(ParseError::MissingField)?;
    if !trim_ws(r).is_empty() {
        return Err(ParseError::ExtraFields);
    }

    Ok(RouteEntry {
        iface,
        destination: parse_hex_u32(dst_tok)?,
        gateway: parse_hex_u32(gw_tok)?,
        flags: parse_hex_u32(flags_tok)?,
        refcnt: parse_dec_u32(refcnt_tok)?,
        use_count: parse_dec_u32(use_tok)?,
        metric: parse_dec_u32(metric_tok)?,
        mask: parse_hex_u32(mask_tok)?,
        mtu: parse_dec_u32(mtu_tok)?,
        window: parse_dec_u32(window_tok)?,
        irtt: parse_dec_u32(irtt_tok)?,
    })
}

/// Zero-allocation iterator over `/proc/net/route` data rows.
///
/// Automatically skips the header line and any blank lines.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetRouteIter<'a> {
    remaining: &'a [u8],
    header_skipped: bool,
}

impl<'a> ProcNetRouteIter<'a> {
    /// Creates a new iterator over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            remaining: input,
            header_skipped: false,
        }
    }
}

impl<'a> Iterator for ProcNetRouteIter<'a> {
    type Item = Result<RouteEntry<'a>, ParseError>;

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

/// Zero-allocation view over a `/proc/net/route` buffer.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetRoute<'a> {
    input: &'a [u8],
}

impl<'a> ProcNetRoute<'a> {
    /// Creates a new view over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// Returns an iterator over parsed route entries.
    #[must_use]
    pub const fn iter(&self) -> ProcNetRouteIter<'a> {
        ProcNetRouteIter::new(self.input)
    }

    /// Returns the first default route (`0.0.0.0/0`) that is up.
    #[must_use]
    pub fn default_route(&self) -> Option<RouteEntry<'a>> {
        for item in self.iter() {
            if let Ok(entry) = item
                && entry.is_default()
                && entry.is_up()
            {
                return Some(entry);
            }
        }
        None
    }

    /// Returns the first route matching `iface`.
    #[must_use]
    pub fn find_by_iface(&self, iface: &[u8]) -> Option<RouteEntry<'a>> {
        for item in self.iter() {
            if let Ok(entry) = item
                && entry.iface == iface
            {
                return Some(entry);
            }
        }
        None
    }
}
