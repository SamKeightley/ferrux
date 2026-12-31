#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser and lookup crate for Linux `/proc/net/ip_mr_vif`.

const EXPECTED_HEADER: &[&str] = &[
    "Interface",
    "BytesIn",
    "PktsIn",
    "BytesOut",
    "PktsOut",
    "Flags",
    "Local",
    "Remote",
];

/// Error returned when parsing `/proc/net/ip_mr_vif` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Input contains no non-empty header line.
    EmptyInput,
    /// Header line does not match `Interface BytesIn PktsIn BytesOut PktsOut Flags Local Remote`.
    MalformedHeader,
    /// A data row does not contain exactly 9 whitespace-separated fields.
    MalformedRow {
        /// 1-based non-empty data row index (excluding header and blank lines).
        row: usize,
        /// Number of fields found in the row.
        fields: usize,
    },
    /// A decimal integer field (`vif_index`, bytes, or packets) is invalid.
    InvalidInteger {
        /// 1-based data row index.
        row: usize,
        /// 0-based column index.
        column: usize,
    },
    /// A hexadecimal field (`flags`, `local_addr`, or `remote_addr`) is invalid.
    InvalidHex {
        /// 1-based data row index.
        row: usize,
        /// 0-based column index.
        column: usize,
    },
}

/// A single parsed multicast routing virtual interface entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpMrVif<'a> {
    /// Virtual interface index.
    pub vif_index: u32,
    /// Interface name (for example, `eth0`).
    pub name: &'a str,
    /// Inbound byte counter.
    pub bytes_in: u64,
    /// Inbound packet counter.
    pub pkts_in: u64,
    /// Outbound byte counter.
    pub bytes_out: u64,
    /// Outbound packet counter.
    pub pkts_out: u64,
    /// Hexadecimal VIF flags.
    pub flags: u32,
    /// Hexadecimal local IPv4 address.
    pub local_addr: u32,
    /// Hexadecimal remote IPv4 address.
    pub remote_addr: u32,
}

impl IpMrVif<'_> {
    /// Returns `local_addr` in big-endian byte order.
    #[inline]
    pub const fn local_addr_be_octets(&self) -> [u8; 4] {
        self.local_addr.to_be_bytes()
    }

    /// Returns `local_addr` in little-endian byte order (useful for `/proc` LE-encoded IPv4 words).
    #[inline]
    pub const fn local_addr_le_octets(&self) -> [u8; 4] {
        self.local_addr.to_le_bytes()
    }

    /// Returns `remote_addr` in big-endian byte order.
    #[inline]
    pub const fn remote_addr_be_octets(&self) -> [u8; 4] {
        self.remote_addr.to_be_bytes()
    }

    /// Returns `remote_addr` in little-endian byte order.
    #[inline]
    pub const fn remote_addr_le_octets(&self) -> [u8; 4] {
        self.remote_addr.to_le_bytes()
    }
}

/// Parsed `/proc/net/ip_mr_vif` table borrowing directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpMrVifTable<'a> {
    body: &'a str,
}

impl<'a> IpMrVifTable<'a> {
    /// Parses and validates a Linux `/proc/net/ip_mr_vif` table.
    ///
    /// Handles CRLF (`\r\n`) line endings and skips blank lines.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        let mut rest = input;
        let header = loop {
            if rest.is_empty() {
                return Err(ParseError::EmptyInput);
            }
            let (raw_line, next_rest) = split_line(rest);
            rest = next_rest;
            let trimmed = strip_cr(raw_line).trim();
            if !trimmed.is_empty() {
                break trimmed;
            }
        };

        if !matches_exact_tokens(header, EXPECTED_HEADER) {
            return Err(ParseError::MalformedHeader);
        }

        // Validate every non-empty data row upfront so iteration is infallible.
        let mut row_num: usize = 0;
        let mut scan = rest;
        while !scan.is_empty() {
            let (raw_line, next_scan) = split_line(scan);
            scan = next_scan;
            let trimmed = strip_cr(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            row_num = row_num.saturating_add(1);
            let _ = parse_row(trimmed, row_num)?;
        }

        Ok(Self { body: rest })
    }

    /// Iterates over all parsed VIF entries in input order.
    #[inline]
    pub fn iter(&self) -> IpMrVifIter<'a> {
        IpMrVifIter {
            rest: self.body,
            row_num: 0,
        }
    }

    /// Returns the number of VIF entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no VIF entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Looks up a VIF entry by interface name.
    pub fn find_by_name(&self, name: &str) -> Option<IpMrVif<'a>> {
        self.iter().find(|vif| vif.name == name)
    }

    /// Looks up a VIF entry by VIF index.
    pub fn find_by_index(&self, vif_index: u32) -> Option<IpMrVif<'a>> {
        self.iter().find(|vif| vif.vif_index == vif_index)
    }

    /// Returns the saturating sum of `bytes_in` across all interfaces.
    pub fn total_bytes_in(&self) -> u64 {
        let mut total: u64 = 0;
        for vif in self.iter() {
            total = total.saturating_add(vif.bytes_in);
        }
        total
    }

    /// Returns the saturating sum of `pkts_in` across all interfaces.
    pub fn total_pkts_in(&self) -> u64 {
        let mut total: u64 = 0;
        for vif in self.iter() {
            total = total.saturating_add(vif.pkts_in);
        }
        total
    }

    /// Returns the saturating sum of `bytes_out` across all interfaces.
    pub fn total_bytes_out(&self) -> u64 {
        let mut total: u64 = 0;
        for vif in self.iter() {
            total = total.saturating_add(vif.bytes_out);
        }
        total
    }

    /// Returns the saturating sum of `pkts_out` across all interfaces.
    pub fn total_pkts_out(&self) -> u64 {
        let mut total: u64 = 0;
        for vif in self.iter() {
            total = total.saturating_add(vif.pkts_out);
        }
        total
    }
}

/// Iterator over validated [`IpMrVif`] entries in an [`IpMrVifTable`].
#[derive(Debug, Clone, Copy)]
pub struct IpMrVifIter<'a> {
    rest: &'a str,
    row_num: usize,
}

impl<'a> Iterator for IpMrVifIter<'a> {
    type Item = IpMrVif<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let trimmed = strip_cr(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            self.row_num = self.row_num.saturating_add(1);
            if let Ok(vif) = parse_row(trimmed, self.row_num) {
                return Some(vif);
            }
        }
        None
    }
}

fn parse_row(line: &str, row: usize) -> Result<IpMrVif<'_>, ParseError> {
    let fields = line.split_ascii_whitespace().count();
    if fields != 9 {
        return Err(ParseError::MalformedRow { row, fields });
    }

    let mut tokens = line.split_ascii_whitespace();
    let idx_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields })?;
    let name = tokens.next().ok_or(ParseError::MalformedRow { row, fields })?;
    let bytes_in_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields })?;
    let pkts_in_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields })?;
    let bytes_out_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields })?;
    let pkts_out_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields })?;
    let flags_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields })?;
    let local_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields })?;
    let remote_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields })?;

    let vif_index = idx_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 0 })?;
    let bytes_in = bytes_in_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 2 })?;
    let pkts_in = pkts_in_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 3 })?;
    let bytes_out = bytes_out_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 4 })?;
    let pkts_out = pkts_out_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 5 })?;
    let flags = parse_hex_u32(flags_tok).ok_or(ParseError::InvalidHex { row, column: 6 })?;
    let local_addr = parse_hex_u32_8(local_tok).ok_or(ParseError::InvalidHex { row, column: 7 })?;
    let remote_addr =
        parse_hex_u32_8(remote_tok).ok_or(ParseError::InvalidHex { row, column: 8 })?;

    Ok(IpMrVif {
        vif_index,
        name,
        bytes_in,
        pkts_in,
        bytes_out,
        pkts_out,
        flags,
        local_addr,
        remote_addr,
    })
}

#[inline]
fn split_line(s: &str) -> (&str, &str) {
    match s.split_once('\n') {
        Some((line, rest)) => (line, rest),
        None => (s, ""),
    }
}

#[inline]
fn strip_cr(s: &str) -> &str {
    s.strip_suffix('\r').unwrap_or(s)
}

#[inline]
fn matches_exact_tokens(line: &str, expected: &[&str]) -> bool {
    let mut tokens = line.split_ascii_whitespace();
    for exp in expected {
        if tokens.next() != Some(*exp) {
            return false;
        }
    }
    tokens.next().is_none()
}

#[inline]
fn parse_hex_u32(token: &str) -> Option<u32> {
    if token.is_empty() || token.len() > 8 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(token, 16).ok()
}

#[inline]
fn parse_hex_u32_8(token: &str) -> Option<u32> {
    if token.len() != 8 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(token, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
Interface      BytesIn  PktsIn  BytesOut PktsOut Flags Local    Remote
 0 eth0           1024      10      2048      20 00000 0101A8C0 00000000
 1 eth1           2048      20       512       5 00001 0200000A 0100000A
";

    #[test]
    fn parses_sample_and_lookups() {
        let parsed = IpMrVifTable::parse(SAMPLE);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 2);
            assert!(!table.is_empty());
            assert_eq!(table.total_bytes_in(), 3072);
            assert_eq!(table.total_pkts_in(), 30);
            assert_eq!(table.total_bytes_out(), 2560);
            assert_eq!(table.total_pkts_out(), 25);

            let eth0 = table.find_by_name("eth0");
            assert!(eth0.is_some());
            if let Some(v) = eth0 {
                assert_eq!(v.vif_index, 0);
                assert_eq!(v.local_addr_le_octets(), [192, 168, 1, 1]);
                assert_eq!(v.local_addr_be_octets(), [1, 1, 168, 192]);
                assert_eq!(v.remote_addr, 0);
            }

            let vif1 = table.find_by_index(1);
            assert_eq!(vif1.map(|v| v.name), Some("eth1"));
            assert_eq!(vif1.map(|v| v.flags), Some(1));
            assert_eq!(vif1.map(|v| v.remote_addr_le_octets()), Some([10, 0, 0, 1]));
        }
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(IpMrVifTable::parse(""), Err(ParseError::EmptyInput));
        assert_eq!(
            IpMrVifTable::parse("Bad Header\n"),
            Err(ParseError::MalformedHeader)
        );
        let hdr = "Interface BytesIn PktsIn BytesOut PktsOut Flags Local Remote\n";
        assert_eq!(
            IpMrVifTable::parse(&[hdr, "0 eth0 1 2 3\n"].concat()),
            Err(ParseError::MalformedRow { row: 1, fields: 5 })
        );
        assert_eq!(
            IpMrVifTable::parse(&[hdr, "x eth0 1 2 3 4 00000 0101A8C0 00000000\n"].concat()),
            Err(ParseError::InvalidInteger { row: 1, column: 0 })
        );
        assert_eq!(
            IpMrVifTable::parse(&[hdr, "0 eth0 1 2 3 4 00000 0101A8C 00000000\n"].concat()),
            Err(ParseError::InvalidHex { row: 1, column: 7 })
        );
    }
}
