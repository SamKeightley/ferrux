#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser and lookup crate for Linux `/proc/net/sctp/assocs`.

const HEADER_PREFIX: &[&str] = &[
    "ASSOC", "SOCK", "STY", "SST", "ST", "HBKT", "ASSOC-ID", "TX_QUEUE", "RX_QUEUE", "UID",
    "INODE", "LPORT", "RPORT", "LADDRS", "<->", "RADDRS",
];

/// Error returned when parsing `/proc/net/sctp/assocs` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Input contains no non-empty header line.
    EmptyInput,
    /// Header line does not start with the expected `/proc/net/sctp/assocs` columns.
    MalformedHeader,
    /// A data row is missing required columns before `<->`.
    MalformedRow {
        /// 1-based non-empty data row index (excluding header and blank lines).
        row: usize,
    },
    /// A data row is missing the `<->` address delimiter.
    MissingDelimiter {
        /// 1-based non-empty data row index.
        row: usize,
    },
    /// The `assoc` or `sock` pointer field is not valid hexadecimal.
    InvalidHex {
        /// 1-based non-empty data row index.
        row: usize,
        /// 0-based column index (0 for `assoc`, 1 for `sock`).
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

/// A single parsed SCTP association row borrowing directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SctpAssoc<'a> {
    /// Kernel association pointer (`ASSOC`).
    pub assoc: u64,
    /// Kernel socket pointer (`SOCK`).
    pub sock: u64,
    /// Socket style (`STY`).
    pub sty: u32,
    /// Socket state (`SST`).
    pub sst: u32,
    /// Association state (`ST`).
    pub st: u32,
    /// Hash bucket (`HBKT`).
    pub hbkt: u32,
    /// Association ID (`ASSOC-ID`).
    pub assoc_id: u64,
    /// Transmit queue bytes (`TX_QUEUE`).
    pub tx_queue: u64,
    /// Receive queue bytes (`RX_QUEUE`).
    pub rx_queue: u64,
    /// Owning user ID (`UID`).
    pub uid: u32,
    /// Socket inode (`INODE`).
    pub inode: u64,
    /// Local port (`LPORT`).
    pub lport: u16,
    /// Remote port (`RPORT`).
    pub rport: u16,
    /// Local addresses slice before `<->`.
    pub laddrs: &'a str,
    /// Remote addresses (and any trailing stats fields) slice after `<->`.
    pub raddrs: &'a str,
}

/// Parsed `/proc/net/sctp/assocs` table borrowing directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SctpAssocsTable<'a> {
    body: &'a str,
}

impl<'a> SctpAssocsTable<'a> {
    /// Parses and validates a Linux `/proc/net/sctp/assocs` table.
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

        if !matches_prefix_tokens(header, HEADER_PREFIX) {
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

    /// Iterates over all parsed SCTP associations in input order.
    #[inline]
    pub fn iter(&self) -> SctpAssocIter<'a> {
        SctpAssocIter {
            rest: self.body,
            row_num: 0,
        }
    }

    /// Returns the number of association entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no association entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Looks up the first association matching `assoc_id`.
    pub fn find_by_assoc_id(&self, assoc_id: u64) -> Option<SctpAssoc<'a>> {
        self.iter().find(|a| a.assoc_id == assoc_id)
    }

    /// Iterates over associations matching `lport`.
    pub fn find_by_lport(&self, lport: u16) -> impl Iterator<Item = SctpAssoc<'a>> + '_ {
        self.iter().filter(move |a| a.lport == lport)
    }

    /// Iterates over associations matching `rport`.
    pub fn find_by_rport(&self, rport: u16) -> impl Iterator<Item = SctpAssoc<'a>> + '_ {
        self.iter().filter(move |a| a.rport == rport)
    }

    /// Iterates over associations owned by `uid`.
    pub fn find_by_uid(&self, uid: u32) -> impl Iterator<Item = SctpAssoc<'a>> + '_ {
        self.iter().filter(move |a| a.uid == uid)
    }

    /// Returns the saturating sum of `tx_queue` across all associations.
    pub fn total_tx_queue(&self) -> u64 {
        let mut total: u64 = 0;
        for a in self.iter() {
            total = total.saturating_add(a.tx_queue);
        }
        total
    }

    /// Returns the saturating sum of `rx_queue` across all associations.
    pub fn total_rx_queue(&self) -> u64 {
        let mut total: u64 = 0;
        for a in self.iter() {
            total = total.saturating_add(a.rx_queue);
        }
        total
    }
}

/// Iterator over validated [`SctpAssoc`] entries in an [`SctpAssocsTable`].
#[derive(Debug, Clone, Copy)]
pub struct SctpAssocIter<'a> {
    rest: &'a str,
    row_num: usize,
}

impl<'a> Iterator for SctpAssocIter<'a> {
    type Item = SctpAssoc<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let trimmed = strip_cr(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            self.row_num = self.row_num.saturating_add(1);
            if let Ok(assoc) = parse_row(trimmed, self.row_num) {
                return Some(assoc);
            }
        }
        None
    }
}

fn parse_row(line: &str, row: usize) -> Result<SctpAssoc<'_>, ParseError> {
    let (left, right) = line
        .split_once("<->")
        .ok_or(ParseError::MissingDelimiter { row })?;
    let raddrs = right.trim();

    let (assoc_tok, r) = split_ws_once(left).ok_or(ParseError::MalformedRow { row })?;
    let (sock_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (sty_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (sst_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (st_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (hbkt_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (assoc_id_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (tx_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (rx_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (uid_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (inode_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (lport_tok, r) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let (rport_tok, laddrs_raw) = split_ws_once(r).ok_or(ParseError::MalformedRow { row })?;
    let laddrs = laddrs_raw.trim();

    let assoc = parse_hex_u64(assoc_tok).ok_or(ParseError::InvalidHex { row, column: 0 })?;
    let sock = parse_hex_u64(sock_tok).ok_or(ParseError::InvalidHex { row, column: 1 })?;
    let sty = sty_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 2 })?;
    let sst = sst_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 3 })?;
    let st = st_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 4 })?;
    let hbkt = hbkt_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 5 })?;
    let assoc_id = assoc_id_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 6 })?;
    let tx_queue = tx_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 7 })?;
    let rx_queue = rx_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 8 })?;
    let uid = uid_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 9 })?;
    let inode = inode_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 10 })?;
    let lport = lport_tok
        .parse::<u16>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 11 })?;
    let rport = rport_tok
        .parse::<u16>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 12 })?;

    Ok(SctpAssoc {
        assoc,
        sock,
        sty,
        sst,
        st,
        hbkt,
        assoc_id,
        tx_queue,
        rx_queue,
        uid,
        inode,
        lport,
        rport,
        laddrs,
        raddrs,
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
fn matches_prefix_tokens(line: &str, expected: &[&str]) -> bool {
    let mut tokens = line.split_ascii_whitespace();
    for exp in expected {
        if tokens.next() != Some(*exp) {
            return false;
        }
    }
    true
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
 ASSOC     SOCK   STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS
ffff88001 ffff88002 2   1   3  0    42       128      256      1000 12345 3868  3868  10.0.0.1 10.0.0.2 <-> *10.0.0.3
ffff88003 ffff88004 0   1   3  1    43       64       32       0    54321 2905  2906  *127.0.0.1 <-> *127.0.0.2
";

    #[test]
    fn parses_sample_lookups_and_totals() {
        let parsed = SctpAssocsTable::parse(SAMPLE);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 2);
            assert!(!table.is_empty());
            assert_eq!(table.total_tx_queue(), 192);
            assert_eq!(table.total_rx_queue(), 288);

            let a42 = table.find_by_assoc_id(42);
            assert!(a42.is_some());
            if let Some(a) = a42 {
                assert_eq!(a.assoc, 0x000f_fff8_8001);
                assert_eq!(a.sock, 0x000f_fff8_8002);
                assert_eq!(a.lport, 3868);
                assert_eq!(a.rport, 3868);
                assert_eq!(a.uid, 1000);
                assert_eq!(a.laddrs, "10.0.0.1 10.0.0.2");
                assert_eq!(a.raddrs, "*10.0.0.3");
            }

            assert_eq!(table.find_by_lport(2905).count(), 1);
            assert_eq!(table.find_by_rport(2906).count(), 1);
            assert_eq!(table.find_by_uid(0).count(), 1);
        }
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(SctpAssocsTable::parse(""), Err(ParseError::EmptyInput));
        assert_eq!(
            SctpAssocsTable::parse("Bad Header\n"),
            Err(ParseError::MalformedHeader)
        );
        let hdr = "ASSOC SOCK STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS\n";
        assert_eq!(
            SctpAssocsTable::parse(&[hdr, "ffff1 ffff2 2 1 3 0 1 0 0 0 1 80 80 127.0.0.1\n"].concat()),
            Err(ParseError::MissingDelimiter { row: 1 })
        );
        assert_eq!(
            SctpAssocsTable::parse(&[hdr, "zzzz ffff2 2 1 3 0 1 0 0 0 1 80 80 127.0.0.1 <-> 127.0.0.2\n"].concat()),
            Err(ParseError::InvalidHex { row: 1, column: 0 })
        );
        assert_eq!(
            SctpAssocsTable::parse(&[hdr, "ffff1 ffff2 2 1 3 0 1 0 0 nope 1 80 80 127.0.0.1 <-> 127.0.0.2\n"].concat()),
            Err(ParseError::InvalidInteger { row: 1, column: 9 })
        );
    }
}
