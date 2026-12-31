#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser and lookup crate for Linux `/proc/net/ip_vs_conn`.

const EXPECTED_HEADER: &[&str] = &[
    "Pro", "FromIP", "FPrt", "ToIP", "TPrt", "DestIP", "DPrt", "State", "Expires", "PEName",
    "PEData",
];

/// Error returned when parsing `/proc/net/ip_vs_conn` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Input contains no non-empty header line.
    EmptyInput,
    /// Header line does not match `Pro FromIP FPrt ToIP TPrt DestIP DPrt State Expires PEName PEData`.
    MalformedHeader,
    /// A data row has too few (<9) or too many (>11) fields.
    MalformedRow {
        /// 1-based data row index (excluding header and blank lines).
        row: usize,
        /// Number of fields found in the row.
        fields: usize,
    },
    /// An IP (8-hex-digit) or port (4-hex-digit) field is invalid hexadecimal.
    InvalidHex {
        /// 1-based data row index.
        row: usize,
        /// 0-based column index.
        column: usize,
    },
    /// The `Expires` field is not a valid base-10 `u64`.
    InvalidInteger {
        /// 1-based data row index.
        row: usize,
    },
}

/// A single parsed connection entry from `/proc/net/ip_vs_conn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpVsConn<'a> {
    /// Protocol name (for example, `TCP` or `UDP`).
    pub protocol: &'a str,
    /// Source IPv4 address decoded from 8-hex-digit big-endian text.
    pub from_ip: u32,
    /// Source port decoded from 4-hex-digit hexadecimal text.
    pub from_port: u16,
    /// Virtual service IPv4 address decoded from 8-hex-digit big-endian text.
    pub to_ip: u32,
    /// Virtual service port decoded from 4-hex-digit hexadecimal text.
    pub to_port: u16,
    /// Destination (real server) IPv4 address decoded from 8-hex-digit big-endian text.
    pub dest_ip: u32,
    /// Destination (real server) port decoded from 4-hex-digit hexadecimal text.
    pub dest_port: u16,
    /// Connection state string (for example, `ESTABLISHED`).
    pub state: &'a str,
    /// Remaining expiration time in seconds.
    pub expires: u64,
    /// Optional persistence engine name (`PEName`).
    pub pe_name: Option<&'a str>,
    /// Optional persistence engine data (`PEData`).
    pub pe_data: Option<&'a str>,
}

impl IpVsConn<'_> {
    /// Returns `from_ip` as big-endian IPv4 octets `[a, b, c, d]`.
    #[inline]
    pub const fn from_ip_octets(&self) -> [u8; 4] {
        self.from_ip.to_be_bytes()
    }

    /// Returns `to_ip` as big-endian IPv4 octets `[a, b, c, d]`.
    #[inline]
    pub const fn to_ip_octets(&self) -> [u8; 4] {
        self.to_ip.to_be_bytes()
    }

    /// Returns `dest_ip` as big-endian IPv4 octets `[a, b, c, d]`.
    #[inline]
    pub const fn dest_ip_octets(&self) -> [u8; 4] {
        self.dest_ip.to_be_bytes()
    }
}

/// Parsed `/proc/net/ip_vs_conn` table borrowing directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpVsConnTable<'a> {
    body: &'a str,
}

impl<'a> IpVsConnTable<'a> {
    /// Parses and validates a Linux `/proc/net/ip_vs_conn` table.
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

    /// Iterates over all parsed connection entries in input order.
    #[inline]
    pub fn iter(&self) -> IpVsConnIter<'a> {
        IpVsConnIter {
            rest: self.body,
            row_num: 0,
        }
    }

    /// Returns the total number of connection entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no connection entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Iterates over entries matching the given protocol string.
    pub fn find_by_protocol<'b>(&'b self, protocol: &'b str) -> impl Iterator<Item = IpVsConn<'a>> + 'b {
        self.iter().filter(move |conn| conn.protocol == protocol)
    }

    /// Iterates over entries matching the given state string.
    pub fn find_by_state<'b>(&'b self, state: &'b str) -> impl Iterator<Item = IpVsConn<'a>> + 'b {
        self.iter().filter(move |conn| conn.state == state)
    }

    /// Iterates over entries matching the given destination port.
    pub fn find_by_dest_port(&self, dest_port: u16) -> impl Iterator<Item = IpVsConn<'a>> + '_ {
        self.iter().filter(move |conn| conn.dest_port == dest_port)
    }
}

/// Iterator over validated [`IpVsConn`] entries in an [`IpVsConnTable`].
#[derive(Debug, Clone, Copy)]
pub struct IpVsConnIter<'a> {
    rest: &'a str,
    row_num: usize,
}

impl<'a> Iterator for IpVsConnIter<'a> {
    type Item = IpVsConn<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let trimmed = strip_cr(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            self.row_num = self.row_num.saturating_add(1);
            if let Ok(conn) = parse_row(trimmed, self.row_num) {
                return Some(conn);
            }
        }
        None
    }
}

fn parse_row<'a>(line: &'a str, row: usize) -> Result<IpVsConn<'a>, ParseError> {
    let mut tokens = line.split_ascii_whitespace();
    let count = line.split_ascii_whitespace().count();
    if !(9..=11).contains(&count) {
        return Err(ParseError::MalformedRow { row, fields: count });
    }

    let protocol = tokens.next().ok_or(ParseError::MalformedRow { row, fields: count })?;
    let from_ip_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields: count })?;
    let from_port_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields: count })?;
    let to_ip_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields: count })?;
    let to_port_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields: count })?;
    let dest_ip_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields: count })?;
    let dest_port_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields: count })?;
    let state = tokens.next().ok_or(ParseError::MalformedRow { row, fields: count })?;
    let expires_tok = tokens.next().ok_or(ParseError::MalformedRow { row, fields: count })?;
    let pe_name = tokens.next();
    let pe_data = tokens.next();

    let from_ip = parse_hex_u32_8(from_ip_tok).ok_or(ParseError::InvalidHex { row, column: 1 })?;
    let from_port =
        parse_hex_u16_4(from_port_tok).ok_or(ParseError::InvalidHex { row, column: 2 })?;
    let to_ip = parse_hex_u32_8(to_ip_tok).ok_or(ParseError::InvalidHex { row, column: 3 })?;
    let to_port = parse_hex_u16_4(to_port_tok).ok_or(ParseError::InvalidHex { row, column: 4 })?;
    let dest_ip = parse_hex_u32_8(dest_ip_tok).ok_or(ParseError::InvalidHex { row, column: 5 })?;
    let dest_port =
        parse_hex_u16_4(dest_port_tok).ok_or(ParseError::InvalidHex { row, column: 6 })?;
    let expires = expires_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row })?;

    Ok(IpVsConn {
        protocol,
        from_ip,
        from_port,
        to_ip,
        to_port,
        dest_ip,
        dest_port,
        state,
        expires,
        pe_name,
        pe_data,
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
fn parse_hex_u32_8(token: &str) -> Option<u32> {
    if token.len() != 8 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(token, 16).ok()
}

#[inline]
fn parse_hex_u16_4(token: &str) -> Option<u16> {
    if token.len() != 4 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(token, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
Pro FromIP   FPrt ToIP     TPrt DestIP   DPrt State       Expires PEName PEData
TCP C0A8010A 1F90 C0A80101 0050 C0A80102 0050 ESTABLISHED     900
UDP 0A000001 C001 0A000002 0035 0A000003 0035 UDP              60 sip    call-1
";

    #[test]
    fn parses_sample_and_lookups() {
        let parsed = IpVsConnTable::parse(SAMPLE);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 2);
            assert!(!table.is_empty());

            let tcp = table.find_by_protocol("TCP").next();
            assert!(tcp.is_some());
            if let Some(c) = tcp {
                assert_eq!(c.from_ip_octets(), [192, 168, 1, 10]);
                assert_eq!(c.to_ip_octets(), [192, 168, 1, 1]);
                assert_eq!(c.dest_ip_octets(), [192, 168, 1, 2]);
                assert_eq!(c.from_port, 0x1f90);
                assert_eq!(c.dest_port, 80);
                assert_eq!(c.expires, 900);
                assert_eq!(c.pe_name, None);
                assert_eq!(c.pe_data, None);
            }

            assert_eq!(table.find_by_state("UDP").count(), 1);
            let dns = table.find_by_dest_port(53).next();
            assert_eq!(dns.and_then(|c| c.pe_name), Some("sip"));
            assert_eq!(dns.and_then(|c| c.pe_data), Some("call-1"));
        }
    }

    #[test]
    fn rejects_malformed_inputs() {
        assert_eq!(IpVsConnTable::parse(""), Err(ParseError::EmptyInput));
        assert_eq!(
            IpVsConnTable::parse("Bad Header\n"),
            Err(ParseError::MalformedHeader)
        );
        let hdr = "Pro FromIP FPrt ToIP TPrt DestIP DPrt State Expires PEName PEData\n";
        assert_eq!(
            IpVsConnTable::parse(&format!("{hdr}TCP C0A8010A 1F90\n")),
            Err(ParseError::MalformedRow { row: 1, fields: 3 })
        );
        assert_eq!(
            IpVsConnTable::parse(&format!(
                "{hdr}TCP Z0A8010A 1F90 C0A80101 0050 C0A80102 0050 ESTABLISHED 900\n"
            )),
            Err(ParseError::InvalidHex { row: 1, column: 1 })
        );
        assert_eq!(
            IpVsConnTable::parse(&format!(
                "{hdr}TCP C0A8010A 1F90 C0A80101 0050 C0A80102 0050 ESTABLISHED nope\n"
            )),
            Err(ParseError::InvalidInteger { row: 1 })
        );
    }
}
