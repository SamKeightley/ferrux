#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser and lookup crate for Linux `/proc/net/rpc/nfsd`.

/// Error returned when parsing `/proc/net/rpc/nfsd` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Input contains no non-empty rows.
    EmptyInput,
    /// A row is missing numeric values or has an unexpected field count for a known tag.
    MalformedRow {
        /// 1-based non-empty row index.
        row: usize,
    },
    /// A numeric token could not be parsed as a base-10 `u64`.
    InvalidNumber {
        /// 1-based non-empty row index.
        row: usize,
        /// 0-based index of the value token after the tag.
        value_index: usize,
    },
}

/// Reply cache counters from the `rc` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RcStats {
    /// Cache hits.
    pub hits: u64,
    /// Cache misses.
    pub misses: u64,
    /// Non-cached requests.
    pub nocache: u64,
}

/// I/O byte counters from the `io` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoStats {
    /// Bytes read.
    pub read_bytes: u64,
    /// Bytes written.
    pub write_bytes: u64,
}

/// Network transport counters from the `net` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetStats {
    /// Total network requests.
    pub cnt: u64,
    /// UDP requests.
    pub udpcnt: u64,
    /// TCP requests.
    pub tcpcnt: u64,
    /// TCP connections.
    pub tcpconn: u64,
}

/// RPC layer counters from the `rpc` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RpcStats {
    /// Total RPC calls.
    pub cnt: u64,
    /// Total bad RPC calls.
    pub badcnt: u64,
    /// Bad format count.
    pub badfmt: u64,
    /// Bad auth count.
    pub badauth: u64,
    /// Bad client count (`badcInt`).
    pub badcint: u64,
}

/// Parsed `/proc/net/rpc/nfsd` document borrowing directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NfsdStats<'a> {
    input: &'a str,
}

impl<'a> NfsdStats<'a> {
    /// Parses and validates a Linux `/proc/net/rpc/nfsd` document.
    ///
    /// Handles CRLF (`\r\n`) line endings and skips blank lines.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        let mut row_num: usize = 0;
        let mut rest = input;

        while !rest.is_empty() {
            let (raw_line, next_rest) = split_line(rest);
            rest = next_rest;
            let trimmed = strip_cr(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            row_num = row_num.saturating_add(1);
            validate_row(trimmed, row_num)?;
        }

        if row_num == 0 {
            return Err(ParseError::EmptyInput);
        }

        Ok(Self { input })
    }

    /// Returns typed reply cache counters from the `rc` row, if present.
    pub fn rc(&self) -> Option<RcStats> {
        let mut vals = self.get_values("rc")?;
        Some(RcStats {
            hits: vals.next()?,
            misses: vals.next()?,
            nocache: vals.next()?,
        })
    }

    /// Returns typed I/O byte counters from the `io` row, if present.
    pub fn io(&self) -> Option<IoStats> {
        let mut vals = self.get_values("io")?;
        Some(IoStats {
            read_bytes: vals.next()?,
            write_bytes: vals.next()?,
        })
    }

    /// Returns typed network counters from the `net` row, if present.
    pub fn net(&self) -> Option<NetStats> {
        let mut vals = self.get_values("net")?;
        Some(NetStats {
            cnt: vals.next()?,
            udpcnt: vals.next()?,
            tcpcnt: vals.next()?,
            tcpconn: vals.next()?,
        })
    }

    /// Returns typed RPC counters from the `rpc` row, if present.
    pub fn rpc(&self) -> Option<RpcStats> {
        let mut vals = self.get_values("rpc")?;
        Some(RpcStats {
            cnt: vals.next()?,
            badcnt: vals.next()?,
            badfmt: vals.next()?,
            badauth: vals.next()?,
            badcint: vals.next()?,
        })
    }

    /// Looks up a row by tag and returns an iterator over its `u64` values.
    pub fn get_values(&self, tag: &str) -> Option<impl Iterator<Item = u64> + 'a> {
        let mut rest = self.input;
        while !rest.is_empty() {
            let (raw_line, next_rest) = split_line(rest);
            rest = next_rest;
            let trimmed = strip_cr(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut tokens = trimmed.split_ascii_whitespace();
            if tokens.next() == Some(tag) {
                return Some(tokens.filter_map(|t| t.parse::<u64>().ok()));
            }
        }
        None
    }

    /// Iterates over `(tag, values_line)` pairs for every non-empty row.
    pub fn rows(&self) -> RowIter<'a> {
        RowIter { rest: self.input }
    }
}

/// Iterator over validated `(tag, raw_values_str)` rows in [`NfsdStats`].
#[derive(Debug, Clone, Copy)]
pub struct RowIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for RowIter<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let trimmed = strip_cr(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            let (tag, values) = match trimmed.split_once(char::is_whitespace) {
                Some((t, v)) => (t, v.trim()),
                None => (trimmed, ""),
            };
            return Some((tag, values));
        }
        None
    }
}

fn validate_row(line: &str, row: usize) -> Result<(), ParseError> {
    let mut tokens = line.split_ascii_whitespace();
    let tag = tokens.next().ok_or(ParseError::MalformedRow { row })?;

    let mut value_count: usize = 0;
    let mut first_val: Option<u64> = None;

    for tok in tokens {
        let parsed = tok.parse::<u64>().map_err(|_| ParseError::InvalidNumber {
            row,
            value_index: value_count,
        })?;
        if value_count == 0 {
            first_val = Some(parsed);
        }
        value_count = value_count.saturating_add(1);
    }

    if value_count == 0 {
        return Err(ParseError::MalformedRow { row });
    }

    match tag {
        "rc" if value_count != 3 => Err(ParseError::MalformedRow { row }),
        "io" if value_count != 2 => Err(ParseError::MalformedRow { row }),
        "net" if value_count != 4 => Err(ParseError::MalformedRow { row }),
        "rpc" if value_count != 5 => Err(ParseError::MalformedRow { row }),
        "proc2" | "proc3" | "proc4" => {
            let Some(declared) = first_val else {
                return Err(ParseError::MalformedRow { row });
            };
            let rest_count = value_count.saturating_sub(1);
            if u64::try_from(rest_count).ok() != Some(declared) {
                return Err(ParseError::MalformedRow { row });
            }
            Ok(())
        }
        _ => Ok(()),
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

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
rc 10 2 500
fh 0 0 0 0 0
io 1024 2048
th 8 0
net 100 40 60 12
rpc 100 1 0 1 0
proc3 4 10 20 30 40
";

    #[test]
    fn parses_sample_and_typed_getters() {
        let parsed = NfsdStats::parse(SAMPLE);
        assert!(parsed.is_ok());
        if let Ok(stats) = parsed {
            assert_eq!(
                stats.rc(),
                Some(RcStats {
                    hits: 10,
                    misses: 2,
                    nocache: 500,
                })
            );
            assert_eq!(
                stats.io(),
                Some(IoStats {
                    read_bytes: 1024,
                    write_bytes: 2048,
                })
            );
            assert_eq!(
                stats.net(),
                Some(NetStats {
                    cnt: 100,
                    udpcnt: 40,
                    tcpcnt: 60,
                    tcpconn: 12,
                })
            );
            assert_eq!(
                stats.rpc(),
                Some(RpcStats {
                    cnt: 100,
                    badcnt: 1,
                    badfmt: 0,
                    badauth: 1,
                    badcint: 0,
                })
            );
            assert_eq!(stats.rows().count(), 7);
            assert!(stats.get_values("missing").is_none());
        }
    }

    #[test]
    fn rejects_malformed_rows_and_numbers() {
        assert_eq!(NfsdStats::parse(""), Err(ParseError::EmptyInput));
        assert_eq!(
            NfsdStats::parse("rc 1 2\n"),
            Err(ParseError::MalformedRow { row: 1 })
        );
        assert_eq!(
            NfsdStats::parse("io 100 nope\n"),
            Err(ParseError::InvalidNumber {
                row: 1,
                value_index: 1,
            })
        );
        assert_eq!(
            NfsdStats::parse("proc4 3 1 2\n"),
            Err(ParseError::MalformedRow { row: 1 })
        );
    }
}
