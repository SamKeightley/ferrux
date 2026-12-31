#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser and lookup crate for Linux `/proc/net/ip_mr_cache`.

const EXPECTED_HEADER: &[&str] = &["Group", "Origin", "Iif", "Pkts", "Bytes", "Wrong", "Oifs"];

/// Error returned when parsing `/proc/net/ip_mr_cache` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Input contains no non-empty header line.
    EmptyInput,
    /// Header line does not match `Group Origin Iif Pkts Bytes Wrong Oifs`.
    MalformedHeader,
    /// A data row has fewer than 6 required fields or a malformed `oif` `<vif>:<ttl>` entry.
    MalformedRow {
        /// 1-based non-empty data row index (excluding header and blank lines).
        row: usize,
    },
    /// The `Group` or `Origin` field is not exactly 8 ASCII hexadecimal digits.
    InvalidHex {
        /// 1-based data row index.
        row: usize,
        /// 0-based column index (0 for group, 1 for origin).
        column: usize,
    },
    /// An integer field (`iif`, `pkts`, `bytes`, `wrong`, or `oif` `vif`/`ttl`) is invalid.
    InvalidInteger {
        /// 1-based data row index.
        row: usize,
        /// 0-based column index.
        column: usize,
    },
}

/// A parsed output interface (`<vif>:<ttl>`) entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Oif {
    /// Output VIF index.
    pub vif: u32,
    /// Minimum TTL threshold.
    pub ttl: u8,
}

/// A single parsed multicast routing cache entry borrowing from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpMrCacheEntry<'a> {
    /// 8-hex-digit multicast group IPv4 address.
    pub group: u32,
    /// 8-hex-digit source/origin IPv4 address.
    pub origin: u32,
    /// Incoming virtual interface index (`-1` for unresolved).
    pub iif: i32,
    /// Packet count.
    pub pkts: u64,
    /// Byte count.
    pub bytes: u64,
    /// Wrong-interface packet count.
    pub wrong: u64,
    /// Raw trailing `oifs` substring (empty if none).
    pub oifs_raw: &'a str,
}

impl<'a> IpMrCacheEntry<'a> {
    /// Returns `group` in big-endian byte order.
    #[inline]
    pub const fn group_be_octets(&self) -> [u8; 4] {
        self.group.to_be_bytes()
    }

    /// Returns `group` in little-endian byte order (useful for `/proc` LE-encoded IPv4 words).
    #[inline]
    pub const fn group_le_octets(&self) -> [u8; 4] {
        self.group.to_le_bytes()
    }

    /// Returns `origin` in big-endian byte order.
    #[inline]
    pub const fn origin_be_octets(&self) -> [u8; 4] {
        self.origin.to_be_bytes()
    }

    /// Returns `origin` in little-endian byte order.
    #[inline]
    pub const fn origin_le_octets(&self) -> [u8; 4] {
        self.origin.to_le_bytes()
    }

    /// Iterates over parsed `<vif>:<ttl>` output interfaces.
    #[inline]
    pub fn oifs(&self) -> OifIter<'a> {
        OifIter {
            tokens: self.oifs_raw.split_ascii_whitespace(),
        }
    }
}

/// Iterator over parsed [`Oif`] entries for a cache row.
#[derive(Debug, Clone)]
pub struct OifIter<'a> {
    tokens: core::str::SplitAsciiWhitespace<'a>,
}

impl Iterator for OifIter<'_> {
    type Item = Oif;

    fn next(&mut self) -> Option<Self::Item> {
        let tok = self.tokens.next()?;
        parse_oif(tok, 0, 0).ok()
    }
}

/// Parsed `/proc/net/ip_mr_cache` table borrowing directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpMrCacheTable<'a> {
    body: &'a str,
}

impl<'a> IpMrCacheTable<'a> {
    /// Parses and validates a Linux `/proc/net/ip_mr_cache` table.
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

    /// Iterates over all parsed cache entries in input order.
    #[inline]
    pub fn iter(&self) -> IpMrCacheIter<'a> {
        IpMrCacheIter {
            rest: self.body,
            row_num: 0,
        }
    }

    /// Returns the number of cache entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no cache entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Iterates over cache entries matching the given group address.
    pub fn find_by_group(&self, group: u32) -> impl Iterator<Item = IpMrCacheEntry<'a>> + '_ {
        self.iter().filter(move |entry| entry.group == group)
    }

    /// Iterates over cache entries matching the given origin address.
    pub fn find_by_origin(&self, origin: u32) -> impl Iterator<Item = IpMrCacheEntry<'a>> + '_ {
        self.iter().filter(move |entry| entry.origin == origin)
    }

    /// Returns the saturating sum of `pkts` across all cache entries.
    pub fn total_pkts(&self) -> u64 {
        let mut total: u64 = 0;
        for entry in self.iter() {
            total = total.saturating_add(entry.pkts);
        }
        total
    }

    /// Returns the saturating sum of `bytes` across all cache entries.
    pub fn total_bytes(&self) -> u64 {
        let mut total: u64 = 0;
        for entry in self.iter() {
            total = total.saturating_add(entry.bytes);
        }
        total
    }

    /// Returns the saturating sum of `wrong` across all cache entries.
    pub fn total_wrong(&self) -> u64 {
        let mut total: u64 = 0;
        for entry in self.iter() {
            total = total.saturating_add(entry.wrong);
        }
        total
    }
}

/// Iterator over validated [`IpMrCacheEntry`] rows in an [`IpMrCacheTable`].
#[derive(Debug, Clone, Copy)]
pub struct IpMrCacheIter<'a> {
    rest: &'a str,
    row_num: usize,
}

impl<'a> Iterator for IpMrCacheIter<'a> {
    type Item = IpMrCacheEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let trimmed = strip_cr(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            self.row_num = self.row_num.saturating_add(1);
            if let Ok(entry) = parse_row(trimmed, self.row_num) {
                return Some(entry);
            }
        }
        None
    }
}

fn parse_row(line: &str, row: usize) -> Result<IpMrCacheEntry<'_>, ParseError> {
    let (group_tok, r1) = split_ws_once(line).ok_or(ParseError::MalformedRow { row })?;
    let (origin_tok, r2) = split_ws_once(r1).ok_or(ParseError::MalformedRow { row })?;
    let (iif_tok, r3) = split_ws_once(r2).ok_or(ParseError::MalformedRow { row })?;
    let (pkts_tok, r4) = split_ws_once(r3).ok_or(ParseError::MalformedRow { row })?;
    let (bytes_tok, r5) = split_ws_once(r4).ok_or(ParseError::MalformedRow { row })?;

    let (wrong_tok, oifs_raw) = match split_ws_once(r5) {
        Some((w, rest)) => (w, rest.trim()),
        None => (r5.trim(), ""),
    };

    let group = parse_hex_u32_8(group_tok).ok_or(ParseError::InvalidHex { row, column: 0 })?;
    let origin = parse_hex_u32_8(origin_tok).ok_or(ParseError::InvalidHex { row, column: 1 })?;
    let iif = iif_tok
        .parse::<i32>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 2 })?;
    let pkts = pkts_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 3 })?;
    let bytes = bytes_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 4 })?;
    let wrong = wrong_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row, column: 5 })?;

    let mut oif_col: usize = 6;
    for tok in oifs_raw.split_ascii_whitespace() {
        let _ = parse_oif(tok, row, oif_col)?;
        oif_col = oif_col.saturating_add(1);
    }

    Ok(IpMrCacheEntry {
        group,
        origin,
        iif,
        pkts,
        bytes,
        wrong,
        oifs_raw,
    })
}

fn parse_oif(tok: &str, row: usize, column: usize) -> Result<Oif, ParseError> {
    let (vif_str, ttl_str) = tok
        .split_once(':')
        .ok_or(ParseError::MalformedRow { row })?;
    let vif = vif_str
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row, column })?;
    let ttl = ttl_str
        .parse::<u8>()
        .map_err(|_| ParseError::InvalidInteger { row, column })?;
    Ok(Oif { vif, ttl })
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
Group    Origin   Iif     Pkts    Bytes    Wrong Oifs
010000EF 0101A8C0 0         10     1024        1 1:1 2:16
020000EF 0201A8C0 -1        20     2048        2
";

    #[test]
    fn parses_sample_lookups_and_totals() {
        let parsed = IpMrCacheTable::parse(SAMPLE);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 2);
            assert!(!table.is_empty());
            assert_eq!(table.total_pkts(), 30);
            assert_eq!(table.total_bytes(), 3072);
            assert_eq!(table.total_wrong(), 3);

            let e0 = table.find_by_group(0x0100_00ef).next();
            assert!(e0.is_some());
            if let Some(entry) = e0 {
                assert_eq!(entry.group_le_octets(), [239, 0, 0, 1]);
                assert_eq!(entry.origin_le_octets(), [192, 168, 1, 1]);
                assert_eq!(entry.iif, 0);
                let mut oifs = entry.oifs();
                assert_eq!(oifs.next(), Some(Oif { vif: 1, ttl: 1 }));
                assert_eq!(oifs.next(), Some(Oif { vif: 2, ttl: 16 }));
                assert_eq!(oifs.next(), None);
            }

            let e1 = table.find_by_origin(0x0201_a8c0).next();
            assert_eq!(e1.map(|e| e.iif), Some(-1));
            assert_eq!(e1.map(|e| e.oifs().count()), Some(0));
        }
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(IpMrCacheTable::parse(""), Err(ParseError::EmptyInput));
        assert_eq!(
            IpMrCacheTable::parse("Bad Header\n"),
            Err(ParseError::MalformedHeader)
        );
        let hdr = "Group Origin Iif Pkts Bytes Wrong Oifs\n";
        assert_eq!(
            IpMrCacheTable::parse(&[hdr, "010000EF 0101A8C0 0 10\n"].concat()),
            Err(ParseError::MalformedRow { row: 1 })
        );
        assert_eq!(
            IpMrCacheTable::parse(&[hdr, "010000E 0101A8C0 0 10 100 0\n"].concat()),
            Err(ParseError::InvalidHex { row: 1, column: 0 })
        );
        assert_eq!(
            IpMrCacheTable::parse(&[hdr, "010000EF 0101A8C0 x 10 100 0\n"].concat()),
            Err(ParseError::InvalidInteger { row: 1, column: 2 })
        );
        assert_eq!(
            IpMrCacheTable::parse(&[hdr, "010000EF 0101A8C0 0 10 100 0 bad\n"].concat()),
            Err(ParseError::MalformedRow { row: 1 })
        );
    }
}
