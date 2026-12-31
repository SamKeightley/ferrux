#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser for Linux `/proc/net/ip_vs_stats`.

/// Error returned when parsing `/proc/net/ip_vs_stats` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Input contains fewer non-empty lines than required.
    UnexpectedEof,
    /// One of the header lines does not match the expected `/proc/net/ip_vs_stats` format.
    MalformedHeader {
        /// 1-based logical header line number (1, 2, or 3 for the rate header).
        line: usize,
    },
    /// A counter row does not contain exactly 5 fields.
    ColumnCountMismatch {
        /// Row kind: `true` for rates, `false` for totals.
        is_rates: bool,
        /// Number of fields found in the row.
        actual: usize,
    },
    /// A counter field is not a valid hexadecimal `u64` value.
    InvalidHex {
        /// Row kind: `true` for rates, `false` for totals.
        is_rates: bool,
        /// 0-based column index (0..5).
        column: usize,
    },
    /// Unexpected non-empty data appeared after the rates row.
    UnexpectedTrailingData,
}

/// Five IPVS counter values (`conns`, `inpkts`, `outpkts`, `inbytes`, `outbytes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpVsCounters {
    /// Connections count (or connections per second in rates).
    pub conns: u64,
    /// Incoming packets (or packets per second in rates).
    pub inpkts: u64,
    /// Outgoing packets (or packets per second in rates).
    pub outpkts: u64,
    /// Incoming bytes (or bytes per second in rates).
    pub inbytes: u64,
    /// Outgoing bytes (or bytes per second in rates).
    pub outbytes: u64,
}

/// Parsed `/proc/net/ip_vs_stats` snapshot containing totals and per-second rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpVsStats {
    /// Cumulative totals row.
    pub totals: IpVsCounters,
    /// Instantaneous per-second rates row.
    pub rates: IpVsCounters,
}

impl IpVsStats {
    /// Parses a Linux `/proc/net/ip_vs_stats` snapshot.
    ///
    /// Handles CRLF (`\r\n`) line endings and skips blank lines.
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let mut lines = NonEmptyLines { rest: input };

        let h1 = lines.next().ok_or(ParseError::UnexpectedEof)?;
        if !matches_prefix_tokens(h1, &["Total", "Incoming", "Outgoing"]) {
            return Err(ParseError::MalformedHeader { line: 1 });
        }

        let h2 = lines.next().ok_or(ParseError::UnexpectedEof)?;
        if !matches_prefix_tokens(h2, &["Conns", "Packets", "Packets"]) {
            return Err(ParseError::MalformedHeader { line: 2 });
        }

        let totals_line = lines.next().ok_or(ParseError::UnexpectedEof)?;
        let totals = parse_counters(totals_line, false)?;

        let h3 = lines.next().ok_or(ParseError::UnexpectedEof)?;
        if !matches_exact_tokens(h3, &["Conns/s", "Pkts/s", "Pkts/s", "Bytes/s", "Bytes/s"]) {
            return Err(ParseError::MalformedHeader { line: 3 });
        }

        let rates_line = lines.next().ok_or(ParseError::UnexpectedEof)?;
        let rates = parse_counters(rates_line, true)?;

        if lines.next().is_some() {
            return Err(ParseError::UnexpectedTrailingData);
        }

        Ok(Self { totals, rates })
    }
}

struct NonEmptyLines<'a> {
    rest: &'a str,
}

impl<'a> Iterator for NonEmptyLines<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            let (raw_line, next_rest) = match self.rest.split_once('\n') {
                Some((line, rem)) => (line, rem),
                None => (self.rest, ""),
            };
            self.rest = next_rest;
            let trimmed = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        None
    }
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
fn matches_exact_tokens(line: &str, expected: &[&str]) -> bool {
    let mut tokens = line.split_ascii_whitespace();
    for exp in expected {
        if tokens.next() != Some(*exp) {
            return false;
        }
    }
    tokens.next().is_none()
}

fn parse_counters(line: &str, is_rates: bool) -> Result<IpVsCounters, ParseError> {
    let mut tokens = line.split_ascii_whitespace();

    let mut parse_next = |col: usize| -> Result<Option<u64>, ParseError> {
        let Some(tok) = tokens.next() else {
            return Ok(None);
        };
        if tok.is_empty() || tok.len() > 16 || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ParseError::InvalidHex {
                is_rates,
                column: col,
            });
        }
        u64::from_str_radix(tok, 16)
            .map(Some)
            .map_err(|_| ParseError::InvalidHex {
                is_rates,
                column: col,
            })
    };

    let c0 = parse_next(0)?;
    let c1 = parse_next(1)?;
    let c2 = parse_next(2)?;
    let c3 = parse_next(3)?;
    let c4 = parse_next(4)?;

    let (Some(conns), Some(inpkts), Some(outpkts), Some(inbytes), Some(outbytes)) =
        (c0, c1, c2, c3, c4)
    else {
        let actual = usize::from(c0.is_some())
            .saturating_add(usize::from(c1.is_some()))
            .saturating_add(usize::from(c2.is_some()))
            .saturating_add(usize::from(c3.is_some()))
            .saturating_add(usize::from(c4.is_some()));
        return Err(ParseError::ColumnCountMismatch { is_rates, actual });
    };

    let extra = tokens.count();
    if extra != 0 {
        return Err(ParseError::ColumnCountMismatch {
            is_rates,
            actual: 5_usize.saturating_add(extra),
        });
    }

    Ok(IpVsCounters {
        conns,
        inpkts,
        outpkts,
        inbytes,
        outbytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
   Total Incoming Outgoing         Incoming         Outgoing
   Conns  Packets  Packets            Bytes            Bytes
       A      100       F0            10000             F000

 Conns/s   Pkts/s   Pkts/s          Bytes/s          Bytes/s
       1       10        F             1000              F00
";

    #[test]
    fn parses_sample() {
        let parsed = IpVsStats::parse(SAMPLE);
        assert_eq!(
            parsed,
            Ok(IpVsStats {
                totals: IpVsCounters {
                    conns: 0xa,
                    inpkts: 0x100,
                    outpkts: 0xf0,
                    inbytes: 0x10000,
                    outbytes: 0xf000,
                },
                rates: IpVsCounters {
                    conns: 0x1,
                    inpkts: 0x10,
                    outpkts: 0xf,
                    inbytes: 0x1000,
                    outbytes: 0xf00,
                },
            })
        );
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(IpVsStats::parse(""), Err(ParseError::UnexpectedEof));
        assert_eq!(
            IpVsStats::parse("Bad Header Here\nConns Packets Packets Bytes Bytes\n0 0 0 0 0\nConns/s Pkts/s Pkts/s Bytes/s Bytes/s\n0 0 0 0 0\n"),
            Err(ParseError::MalformedHeader { line: 1 })
        );
        assert_eq!(
            IpVsStats::parse("Total Incoming Outgoing Incoming Outgoing\nConns Packets Packets Bytes Bytes\n0 0 0 0\nConns/s Pkts/s Pkts/s Bytes/s Bytes/s\n0 0 0 0 0\n"),
            Err(ParseError::ColumnCountMismatch {
                is_rates: false,
                actual: 4,
            })
        );
        assert_eq!(
            IpVsStats::parse("Total Incoming Outgoing Incoming Outgoing\nConns Packets Packets Bytes Bytes\n0 0 0 0 0\nConns/s Pkts/s Pkts/s Bytes/s Bytes/s\n0 0 ZZ 0 0\n"),
            Err(ParseError::InvalidHex {
                is_rates: true,
                column: 2,
            })
        );
    }
}
