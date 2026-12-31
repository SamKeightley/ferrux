#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser and lookup crate for Linux `/proc/net/xfrm_stat`.

/// Error returned when parsing `/proc/net/xfrm_stat` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Input contains no non-empty counter lines.
    EmptyInput,
    /// A counter line has a name without a value.
    MissingValue {
        /// 1-based non-empty row index.
        row: usize,
    },
    /// A counter line has more than 2 whitespace-separated tokens.
    ExtraToken {
        /// 1-based non-empty row index.
        row: usize,
    },
    /// A counter value is not a valid base-10 `u64`.
    InvalidInteger {
        /// 1-based non-empty row index.
        row: usize,
    },
}

/// Parsed `/proc/net/xfrm_stat` counter table borrowing directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XfrmStat<'a> {
    input: &'a str,
}

impl<'a> XfrmStat<'a> {
    /// Parses and validates a Linux `/proc/net/xfrm_stat` document.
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
            let _ = parse_row(trimmed, row_num)?;
        }

        if row_num == 0 {
            return Err(ParseError::EmptyInput);
        }

        Ok(Self { input })
    }

    /// Iterates over all `(counter_name, value)` pairs in input order.
    #[inline]
    pub fn iter(&self) -> XfrmStatIter<'a> {
        XfrmStatIter { rest: self.input }
    }

    /// Returns the number of counter entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no counter entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Looks up a counter value by exact counter name.
    pub fn get(&self, name: &str) -> Option<u64> {
        self.iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }

    /// Returns the saturating sum of all counter values in the table.
    pub fn total(&self) -> u64 {
        let mut sum: u64 = 0;
        for (_, v) in self.iter() {
            sum = sum.saturating_add(v);
        }
        sum
    }

    /// Returns the saturating sum of inbound (`XfrmIn*`) counter values.
    pub fn inbound_total(&self) -> u64 {
        let mut sum: u64 = 0;
        for (k, v) in self.iter() {
            if k.starts_with("XfrmIn") {
                sum = sum.saturating_add(v);
            }
        }
        sum
    }

    /// Returns the saturating sum of outbound (`XfrmOut*`) counter values.
    pub fn outbound_total(&self) -> u64 {
        let mut sum: u64 = 0;
        for (k, v) in self.iter() {
            if k.starts_with("XfrmOut") {
                sum = sum.saturating_add(v);
            }
        }
        sum
    }
}

/// Iterator over validated `(counter_name, value)` pairs in [`XfrmStat`].
#[derive(Debug, Clone, Copy)]
pub struct XfrmStatIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for XfrmStatIter<'a> {
    type Item = (&'a str, u64);

    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let trimmed = strip_cr(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(pair) = parse_row(trimmed, 0) {
                return Some(pair);
            }
        }
        None
    }
}

fn parse_row(line: &str, row: usize) -> Result<(&str, u64), ParseError> {
    let mut tokens = line.split_ascii_whitespace();
    let name = tokens.next().ok_or(ParseError::MissingValue { row })?;
    let val_tok = tokens.next().ok_or(ParseError::MissingValue { row })?;
    if tokens.next().is_some() {
        return Err(ParseError::ExtraToken { row });
    }
    let value = val_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row })?;
    Ok((name, value))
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
XfrmInError                     1
XfrmInBufferError               2
XfrmInHdrError                  3
XfrmInNoStates                  4
XfrmInStateProtoError           5
XfrmOutError                    10
XfrmOutNoStates                 20
";

    #[test]
    fn parses_sample_and_totals() {
        let parsed = XfrmStat::parse(SAMPLE);
        assert!(parsed.is_ok());
        if let Ok(stat) = parsed {
            assert_eq!(stat.len(), 7);
            assert!(!stat.is_empty());
            assert_eq!(stat.get("XfrmInError"), Some(1));
            assert_eq!(stat.get("XfrmOutNoStates"), Some(20));
            assert_eq!(stat.get("Missing"), None);
            assert_eq!(stat.inbound_total(), 15);
            assert_eq!(stat.outbound_total(), 30);
            assert_eq!(stat.total(), 45);
        }
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(XfrmStat::parse(""), Err(ParseError::EmptyInput));
        assert_eq!(
            XfrmStat::parse("XfrmInError\n"),
            Err(ParseError::MissingValue { row: 1 })
        );
        assert_eq!(
            XfrmStat::parse("XfrmInError 1 2\n"),
            Err(ParseError::ExtraToken { row: 1 })
        );
        assert_eq!(
            XfrmStat::parse("XfrmInError nope\n"),
            Err(ParseError::InvalidInteger { row: 1 })
        );
    }
}
