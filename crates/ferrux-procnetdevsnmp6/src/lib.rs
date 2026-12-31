//! Zero-allocation parser and lookup for Linux `/proc/net/dev_snmp6/<iface>`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

/// Errors returned while parsing `/proc/net/dev_snmp6/<iface>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// A non-blank line contained only a counter name without a value.
    MissingValue { line: usize },
    /// A non-blank line contained more than two whitespace-separated tokens.
    ExtraToken { line: usize },
    /// A counter value could not be parsed as an unsigned 64-bit integer.
    InvalidValue { line: usize },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingValue { line } => write!(f, "missing counter value on line {line}"),
            Self::ExtraToken { line } => write!(f, "unexpected extra token on line {line}"),
            Self::InvalidValue { line } => write!(f, "invalid u64 counter value on line {line}"),
        }
    }
}

impl core::error::Error for ParseError {}

/// A single counter entry from `/proc/net/dev_snmp6/<iface>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevSnmp6Entry<'a> {
    /// Counter name (for example `ifIndex` or `Ip6InReceives`).
    pub name: &'a str,
    /// Counter value.
    pub value: u64,
}

/// Validated zero-allocation view over `/proc/net/dev_snmp6/<iface>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevSnmp6Table<'a> {
    input: &'a str,
}

impl<'a> DevSnmp6Table<'a> {
    /// Parses and validates `/proc/net/dev_snmp6/<iface>` content without allocating.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                continue;
            }
            let _ = parse_line(trimmed, line_no)?;
        }
        Ok(Self { input })
    }

    /// Returns an iterator over all parsed counter entries.
    pub fn iter(&self) -> DevSnmp6Iter<'a> {
        DevSnmp6Iter {
            lines: self.input.lines(),
        }
    }

    /// Returns the number of counter rows.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if the table has no counter rows.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Looks up a counter value by exact counter name.
    pub fn get(&self, name: &str) -> Option<u64> {
        self.iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.value)
    }

    /// Returns the `ifIndex` counter value if present.
    pub fn if_index(&self) -> Option<u64> {
        self.get("ifIndex")
    }

    /// Returns the saturating sum of all counters whose names start with `prefix`.
    pub fn prefix_total(&self, prefix: &str) -> u64 {
        self.iter()
            .filter(|entry| entry.name.starts_with(prefix))
            .fold(0u64, |acc, entry| acc.saturating_add(entry.value))
    }

    /// Returns the saturating sum of all counter values in the table.
    pub fn total(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.value))
    }
}

/// Iterator over validated [`DevSnmp6Entry`] rows.
#[derive(Debug, Clone)]
pub struct DevSnmp6Iter<'a> {
    lines: Lines<'a>,
}

impl<'a> Iterator for DevSnmp6Iter<'a> {
    type Item = DevSnmp6Entry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        for raw_line in self.lines.by_ref() {
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(entry) = parse_line(trimmed, 0) {
                return Some(entry);
            }
        }
        None
    }
}

fn parse_line(trimmed: &str, line: usize) -> Result<DevSnmp6Entry<'_>, ParseError> {
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(name) = parts.next() else {
        return Err(ParseError::MissingValue { line });
    };
    let Some(raw_value) = parts.next() else {
        return Err(ParseError::MissingValue { line });
    };
    if parts.next().is_some() {
        return Err(ParseError::ExtraToken { line });
    }
    if !raw_value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidValue { line });
    }
    let value = raw_value
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidValue { line })?;
    Ok(DevSnmp6Entry { name, value })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_and_blank_lines() {
        let input = "\r\nifIndex\t\t2\r\n\r\nIp6InReceives 100\r\nIp6InOctets 2048\r\nIcmp6InMsgs 5\r\n";
        let parsed = DevSnmp6Table::parse(input);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 4);
            assert!(!table.is_empty());
            assert_eq!(table.if_index(), Some(2));
            assert_eq!(table.get("Ip6InReceives"), Some(100));
            assert_eq!(table.prefix_total("Ip6"), 2148);
            assert_eq!(table.prefix_total("Icmp6"), 5);
            assert_eq!(table.total(), 2155);
        }
    }

    #[test]
    fn rejects_malformed_lines() {
        assert_eq!(
            DevSnmp6Table::parse("ifIndex\n"),
            Err(ParseError::MissingValue { line: 1 })
        );
        assert_eq!(
            DevSnmp6Table::parse("ifIndex 1 2\n"),
            Err(ParseError::ExtraToken { line: 1 })
        );
        assert_eq!(
            DevSnmp6Table::parse("ifIndex -1\n"),
            Err(ParseError::InvalidValue { line: 1 })
        );
        assert_eq!(
            DevSnmp6Table::parse("ifIndex +1\n"),
            Err(ParseError::InvalidValue { line: 1 })
        );
        assert_eq!(
            DevSnmp6Table::parse("ifIndex abc\n"),
            Err(ParseError::InvalidValue { line: 1 })
        );
    }
}
