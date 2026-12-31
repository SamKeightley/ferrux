#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser and lookup crate for Linux `/proc/net/sctp/eps`.

const EXPECTED_HEADER: &[&str] = &[
    "ENDPT", "SOCK", "STY", "SST", "HBKT", "LPORT", "UID", "INODE", "LADDRS",
];

/// Error returned when parsing `/proc/net/sctp/eps` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Input contains no non-empty header line.
    EmptyInput,
    /// Header line does not match `ENDPT SOCK STY SST HBKT LPORT UID INODE LADDRS`.
    MalformedHeader,
    /// A data row is missing required numeric columns.
    MalformedRow {
        /// 1-based non-empty data row index (excluding header and blank lines).
        row: usize,
    },
    /// A data row is missing the trailing `LADDRS` address list.
    MissingAddresses {
        /// 1-based non-empty data row index.
        row: usize,
    },
    /// The `endpt` or `sock` pointer field is not valid hexadecimal.
    InvalidHex {
        /// 1-based non-empty data row index.
        row: usize,
        /// 0-based column index (0 for `endpt`, 1 for `sock`).
        column: usize,
    },
    /// A numeric field is not a valid base-10 integer.
    InvalidInteger {
        /// 1-based non-empty data row index.
        row: usize,
        /// 0-based column index.
        column: usize,
    },
}

/// A single parsed SCTP endpoint row borrowing directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SctpEndpoint<'a> {
    /// Kernel endpoint pointer (`ENDPT`).
    pub endpt: u64,
    /// Kernel socket pointer (`SOCK`).
    pub sock: u64,
    /// Socket style (`STY`).
    pub sty: u32,
    /// Socket state (`SST`).
    pub sst: u32,
    /// Hash bucket (`HBKT`).
    pub hbkt: u32,
    /// Local port (`LPORT`).
    pub lport: u16,
    /// Owning user ID (`UID`).
    pub uid: u32,
    /// Socket inode (`INODE`).
    pub inode: u64,
    /// Raw trailing `LADDRS` slice.
    pub laddrs_raw: &'a str,
}

impl<'a> SctpEndpoint<'a> {
    /// Iterates over the whitespace-separated local addresses in `LADDRS`.
    #[inline]
    pub fn laddrs(&self) -> impl Iterator<Item = &'a str> {
        self.laddrs_raw.split_ascii_whitespace()
    }
}

/// Parsed `/proc/net/sctp/eps` table borrowing directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SctpEpsTable<'a> {
    body: &'a str,
}

impl<'a> SctpEpsTable<'a> {
    /// Parses and validates a Linux `/proc/net/sctp/eps` table.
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

    /// Iterates over all parsed SCTP endpoints in input order.
    #[inline]
    pub fn iter(&self) -> SctpEndpointIter<'a> {
        SctpEndpointIter {
            rest: self.body,
            row_num: 0,
        }
    }

    /// Returns the number of endpoint entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no endpoint entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Iterates over endpoints matching `lport`.
    pub fn find_by_lport(&self, lport: u16) -> impl Iterator<Item = SctpEndpoint<'a>> + '_ {
        self.iter().filter(move |ep| ep.lport == lport)
    }

    /// Iterates over endpoints owned by `uid`.
    pub fn find_by_uid(&self, uid: u32) -> impl Iterator<Item = SctpEndpoint<'a>> + '_ {
        self.iter().filter(move |ep| ep.uid == uid)
    }

    /// Looks up the first endpoint matching `inode`.
    pub fn find_by_inode(&self, inode: u64) -> Option<SctpEndpoint<'a>> {
        self.iter().find(|ep| ep.inode == inode)
    }
}

/// Iterator over validated [`SctpEndpoint`] entries in an [`SctpEpsTable`].
#[derive(Debug, Clone, Copy)]
pub struct SctpEndpointIter<'a> {
    rest: &'a str,
    row_num: usize,
}

impl<'a> Iterator for SctpEndpointIter<'a> {
    type Item = SctpEndpoint<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let trimmed = strip_cr(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            self.row_num = self.row_num.saturating_add(1);
            if let Ok(ep) = parse_row(trimmed, self.row_num) {
                return Some(ep);
            }
        }
        None
    }
}

fn parse_row(line: &str, row: usize) -> Result<SctpEndpoint<'_>, ParseError> {
    let (endpt_tok, r) = split_ws_once(line).ok_or(ParseError::MalformedRow { row })?;
    let (sock_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (sty_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (sst_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (hbkt_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (lport_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (uid_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (inode_tok, laddrs_raw) =
        split_ws_once(r).ok_or(ParseError::MissingAddresses { row })?;
    let laddrs_raw = laddrs_raw.trim();
    if laddrs_raw.is_empty() {
        return Err(ParseError::MissingAddresses { row });
    }

    let endpt = parse_hex_u64(endpt_tok).ok_or(ParseError::InvalidHex { row, column: 0 })?;
    let sock = parse_hex_u64(sock_tok).ok_or(ParseError::InvalidHex { row, column: 1 })?;
    let sty = sty_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 2 })?;
    let sst = sst_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 3 })?;
    let hbkt = hbkt_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 4 })?;
    let lport = lport_tok
        .parse::<u16>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 5 })?;
    let uid = uid_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 6 })?;
    let inode = inode_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 7 })?;

    Ok(SctpEndpoint {
        endpt,
        sock,
        sty,
        sst,
        hbkt,
        lport,
        uid,
        inode,
        laddrs_raw,
    })
}

#[inline]
fn split_ws_once(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    let (first, rest) = trimmed.split_once(char::is_whitespace)?;
    let rest_trimmed = rest.trim_start();
    if rest_trimmed.is_empty() {
        None
    } else {
        Some((first, rest_trimmed))
    }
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
fn parse_hex_u64(token: &str) -> Option<u64> {
    let hex = token.strip_prefix("0x").unwrap_or(token);
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
 ENDPT     SOCK   STY SST HBKT LPORT   UID INODE LADDRS
0000000000001001 0000000000002002 2 10 0 3868 1000 12345 10.0.0.1 10.0.0.2
0000000000001003 0000000000002004 0 10 1 2905 0    54321 0.0.0.0
";

    #[test]
    fn parses_sample_and_lookups() {
        let parsed = SctpEpsTable::parse(SAMPLE);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 2);
            assert!(!table.is_empty());

            let ep = table.find_by_inode(12345);
            assert!(ep.is_some());
            if let Some(e) = ep {
                assert_eq!(e.endpt, 0x1001);
                assert_eq!(e.sock, 0x2002);
                assert_eq!(e.lport, 3868);
                assert_eq!(e.uid, 1000);
                let mut addrs = e.laddrs();
                assert_eq!(addrs.next(), Some("10.0.0.1"));
                assert_eq!(addrs.next(), Some("10.0.0.2"));
                assert_eq!(addrs.next(), None);
            }

            assert_eq!(table.find_by_lport(2905).count(), 1);
            assert_eq!(table.find_by_uid(0).count(), 1);
        }
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(SctpEpsTable::parse(""), Err(ParseError::EmptyInput));
        assert_eq!(
            SctpEpsTable::parse("Bad Header\n"),
            Err(ParseError::MalformedHeader)
        );
        let hdr = "ENDPT SOCK STY SST HBKT LPORT UID INODE LADDRS\n";
        assert_eq!(
            SctpEpsTable::parse(&[hdr, "1001 2002 2 10\n"].concat()),
            Err(ParseError::MalformedRow { row: 1 })
        );
        assert_eq!(
            SctpEpsTable::parse(&[hdr, "1001 2002 2 10 0 3868 1000 12345\n"].concat()),
            Err(ParseError::MissingAddresses { row: 1 })
        );
        assert_eq!(
            SctpEpsTable::parse(&[hdr, "zzzz 2002 2 10 0 3868 1000 12345 127.0.0.1\n"].concat()),
            Err(ParseError::InvalidHex { row: 1, column: 0 })
        );
        assert_eq!(
            SctpEpsTable::parse(&[hdr, "1001 2002 2 10 0 nope 1000 12345 127.0.0.1\n"].concat()),
            Err(ParseError::InvalidInteger { row: 1, column: 5 })
        );
    }
}
