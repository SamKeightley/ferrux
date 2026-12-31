//! Zero-allocation Linux `/proc/net/dev` parser and lookup crate.
//!
//! Skips the 2 standard header lines and parses `iface: <8 RX u64> <8 TX u64>`
//! rows with CRLF/whitespace trimming, interface lookup, and strict malformed
//! row rejection.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Errors returned when parsing a `/proc/net/dev` data row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Row is missing the `:` separator after the interface name.
    MissingColon,
    /// Interface name before `:` is empty.
    EmptyInterface,
    /// Fewer than 16 numeric counters were present.
    MissingCounter,
    /// More than 16 numeric counters were present.
    ExtraCounters,
    /// A counter field was not a valid unsigned 64-bit decimal integer.
    InvalidCounter,
}

/// Receive counters from `/proc/net/dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxStats {
    /// Received bytes.
    pub bytes: u64,
    /// Received packets.
    pub packets: u64,
    /// Receive errors.
    pub errs: u64,
    /// Dropped receive packets.
    pub drop: u64,
    /// FIFO buffer errors.
    pub fifo: u64,
    /// Packet framing errors.
    pub frame: u64,
    /// Compressed packets received.
    pub compressed: u64,
    /// Multicast frames received.
    pub multicast: u64,
}

/// Transmit counters from `/proc/net/dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxStats {
    /// Transmitted bytes.
    pub bytes: u64,
    /// Transmitted packets.
    pub packets: u64,
    /// Transmit errors.
    pub errs: u64,
    /// Dropped transmit packets.
    pub drop: u64,
    /// FIFO buffer errors.
    pub fifo: u64,
    /// Collisions detected.
    pub colls: u64,
    /// Carrier losses detected.
    pub carrier: u64,
    /// Compressed packets transmitted.
    pub compressed: u64,
}

/// A parsed interface entry from `/proc/net/dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetDevEntry<'a> {
    /// Interface name (e.g., `lo`, `eth0`, `wlan0`).
    pub iface: &'a [u8],
    /// 8 receive counters.
    pub rx: RxStats,
    /// 8 transmit counters.
    pub tx: TxStats,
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

fn parse_u64(bytes: &[u8]) -> Result<u64, ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::InvalidCounter);
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(ParseError::InvalidCounter);
        }
        let digit = u64::from(b.saturating_sub(b'0'));
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(ParseError::InvalidCounter)?;
    }
    Ok(val)
}

/// Parses a single `/proc/net/dev` data row (after the 2 header lines).
pub fn parse_row(raw: &[u8]) -> Result<NetDevEntry<'_>, ParseError> {
    let without_cr = raw.strip_suffix(b"\r").unwrap_or(raw);
    let line = trim_ws(without_cr);

    let Some(colon_idx) = line.iter().position(|&b| b == b':') else {
        return Err(ParseError::MissingColon);
    };
    let iface = trim_ws(line.get(..colon_idx).unwrap_or(b""));
    if iface.is_empty() {
        return Err(ParseError::EmptyInterface);
    }

    let mut rest = line.get(colon_idx.saturating_add(1)..).unwrap_or(b"");
    let mut counters = [0u64; 16];
    for slot in &mut counters {
        let Some((tok, next)) = next_token(rest) else {
            return Err(ParseError::MissingCounter);
        };
        *slot = parse_u64(tok)?;
        rest = next;
    }
    if !trim_ws(rest).is_empty() {
        return Err(ParseError::ExtraCounters);
    }

    let [
        rx_bytes,
        rx_packets,
        rx_errs,
        rx_drop,
        rx_fifo,
        rx_frame,
        rx_compressed,
        rx_multicast,
        tx_bytes,
        tx_packets,
        tx_errs,
        tx_drop,
        tx_fifo,
        tx_colls,
        tx_carrier,
        tx_compressed,
    ] = counters;

    Ok(NetDevEntry {
        iface,
        rx: RxStats {
            bytes: rx_bytes,
            packets: rx_packets,
            errs: rx_errs,
            drop: rx_drop,
            fifo: rx_fifo,
            frame: rx_frame,
            compressed: rx_compressed,
            multicast: rx_multicast,
        },
        tx: TxStats {
            bytes: tx_bytes,
            packets: tx_packets,
            errs: tx_errs,
            drop: tx_drop,
            fifo: tx_fifo,
            colls: tx_colls,
            carrier: tx_carrier,
            compressed: tx_compressed,
        },
    })
}

/// Zero-allocation iterator over `/proc/net/dev` interface rows.
///
/// Automatically skips the first 2 header lines and any trailing blank lines.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetDevIter<'a> {
    remaining: &'a [u8],
    headers_skipped: u8,
}

impl<'a> ProcNetDevIter<'a> {
    /// Creates a new iterator over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            remaining: input,
            headers_skipped: 0,
        }
    }
}

impl<'a> Iterator for ProcNetDevIter<'a> {
    type Item = Result<NetDevEntry<'a>, ParseError>;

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

            if self.headers_skipped < 2 {
                self.headers_skipped = self.headers_skipped.saturating_add(1);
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

/// Zero-allocation view over a `/proc/net/dev` buffer.
#[derive(Debug, Clone, Copy)]
pub struct ProcNetDev<'a> {
    input: &'a [u8],
}

impl<'a> ProcNetDev<'a> {
    /// Creates a new view over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// Returns an iterator over parsed interface entries.
    #[must_use]
    pub const fn iter(&self) -> ProcNetDevIter<'a> {
        ProcNetDevIter::new(self.input)
    }

    /// Finds the first entry matching `iface`.
    #[must_use]
    pub fn find(&self, iface: &[u8]) -> Option<NetDevEntry<'a>> {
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
