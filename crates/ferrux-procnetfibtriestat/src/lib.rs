//! Zero-allocation parser and lookup for Linux `/proc/net/fib_triestat`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/fib_triestat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// A section header had an empty name.
    InvalidSection { line: usize },
    /// A metric line appeared before any section header.
    MetricWithoutSection { line: usize },
    /// A line could not be classified as a header, section, metric, or histogram entry.
    MalformedLine { line: usize },
    /// A numeric metric, size, or histogram value could not be parsed as `u64`.
    InvalidInteger { line: usize },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSection { line } => write!(f, "invalid section header on line {line}"),
            Self::MetricWithoutSection { line } => {
                write!(f, "metric appeared before any section on line {line}")
            }
            Self::MalformedLine { line } => write!(f, "malformed line {line}"),
            Self::InvalidInteger { line } => write!(f, "invalid integer on line {line}"),
        }
    }
}

impl core::error::Error for ParseError {}

/// A parsed metric entry within a trie section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricEntry<'a> {
    /// Metric name without trailing colon (for example `Leaves` or `Total size`).
    pub name: &'a str,
    /// Raw trimmed metric value string (for example `8`, `2.00`, or `1  kB`).
    pub value: &'a str,
}

/// Validated zero-allocation view over `/proc/net/fib_triestat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FibTrieStat<'a> {
    input: &'a str,
    basic_info: Option<&'a str>,
}

impl<'a> FibTrieStat<'a> {
    /// Parses and validates `/proc/net/fib_triestat` content without allocating.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        let mut basic_info = None;
        let mut current_section: Option<&'a str> = None;

        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("Basic info:") {
                basic_info = Some(rest.trim());
                continue;
            }

            let is_indented = line.starts_with(' ') || line.starts_with('\t');
            if !is_indented {
                if let Some(section_name) = trimmed.strip_suffix(':') {
                    let name = section_name.trim();
                    if name.is_empty() {
                        return Err(ParseError::InvalidSection { line: line_no });
                    }
                    current_section = Some(name);
                    continue;
                }
                return Err(ParseError::MalformedLine { line: line_no });
            }

            if current_section.is_none() {
                return Err(ParseError::MetricWithoutSection { line: line_no });
            }

            if is_histogram_line(trimmed) {
                validate_histogram(trimmed, line_no)?;
                continue;
            }

            let Some((raw_name, raw_value)) = trimmed.split_once(':') else {
                return Err(ParseError::MalformedLine { line: line_no });
            };
            let name = raw_name.trim();
            let value = raw_value.trim();
            if name.is_empty() || value.is_empty() {
                return Err(ParseError::MalformedLine { line: line_no });
            }
            if name == "Total size" {
                let _ = parse_kb_value(value, line_no)?;
            } else if is_integer_metric(name) {
                let _ = parse_u64_digits(value, line_no)?;
            }
        }

        Ok(Self { input, basic_info })
    }

    /// Returns the optional `Basic info:` header value.
    pub fn basic_info(&self) -> Option<&'a str> {
        self.basic_info
    }

    /// Returns an iterator over section names in document order.
    pub fn sections(&self) -> SectionIter<'a> {
        SectionIter {
            lines: self.input.lines(),
        }
    }

    /// Returns an iterator over metric entries for the specified section name.
    pub fn metrics(&self, section: &str) -> MetricIter<'a> {
        MetricIter {
            lines: self.input.lines(),
            target_active: false,
            target_done: false,
            target: find_section_str(self.input, section),
        }
    }

    /// Looks up the raw trimmed value of a metric in a section.
    pub fn get(&self, section: &str, metric: &str) -> Option<&'a str> {
        let mut active = false;
        for raw_line in self.input.lines() {
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("Basic info:") {
                continue;
            }
            let is_indented = line.starts_with(' ') || line.starts_with('\t');
            if !is_indented {
                if let Some(name) = trimmed.strip_suffix(':').map(str::trim) {
                    active = name == section;
                }
                continue;
            }
            if !active || is_histogram_line(trimmed) {
                continue;
            }
            if let Some((raw_name, raw_value)) = trimmed.split_once(':')
                && raw_name.trim() == metric
            {
                return Some(raw_value.trim());
            }
        }
        None
    }

    /// Looks up an integer metric value in a section.
    pub fn get_u64(&self, section: &str, metric: &str) -> Option<u64> {
        let raw = self.get(section, metric)?;
        parse_u64_digits(raw, 0).ok()
    }

    /// Returns the `Total size` value in KiB (`kB`) for the given section.
    pub fn total_size_kb(&self, section: &str) -> Option<u64> {
        let raw = self.get(section, "Total size")?;
        parse_kb_value(raw, 0).ok()
    }

    /// Returns the `Total size` value in bytes (`kB * 1024`, saturating) for the given section.
    pub fn total_size_bytes(&self, section: &str) -> Option<u64> {
        self.total_size_kb(section)
            .map(|kb| kb.saturating_mul(1024))
    }

    /// Returns the saturating sum of `Total size` in bytes across all sections.
    pub fn sum_total_size_bytes(&self) -> u64 {
        let mut total = 0u64;
        for section in self.sections() {
            if let Some(bytes) = self.total_size_bytes(section) {
                total = total.saturating_add(bytes);
            }
        }
        total
    }
}

/// Iterator over section names in [`FibTrieStat`].
#[derive(Debug, Clone)]
pub struct SectionIter<'a> {
    lines: core::str::Lines<'a>,
}

impl<'a> Iterator for SectionIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        for raw_line in self.lines.by_ref() {
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("Basic info:") {
                continue;
            }
            let is_indented = line.starts_with(' ') || line.starts_with('\t');
            if !is_indented && let Some(name) = trimmed.strip_suffix(':').map(str::trim) {
                return Some(name);
            }
        }
        None
    }
}

/// Iterator over [`MetricEntry`] values for a single section.
#[derive(Debug, Clone)]
pub struct MetricIter<'a> {
    lines: core::str::Lines<'a>,
    target_active: bool,
    target_done: bool,
    target: Option<&'a str>,
}

impl<'a> Iterator for MetricIter<'a> {
    type Item = MetricEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let target = self.target?;
        if self.target_done {
            return None;
        }
        for raw_line in self.lines.by_ref() {
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("Basic info:") {
                continue;
            }
            let is_indented = line.starts_with(' ') || line.starts_with('\t');
            if !is_indented {
                if let Some(name) = trimmed.strip_suffix(':').map(str::trim) {
                    if self.target_active {
                        self.target_done = true;
                        return None;
                    }
                    self.target_active = name == target;
                }
                continue;
            }
            if !self.target_active || is_histogram_line(trimmed) {
                continue;
            }
            if let Some((raw_name, raw_value)) = trimmed.split_once(':') {
                return Some(MetricEntry {
                    name: raw_name.trim(),
                    value: raw_value.trim(),
                });
            }
        }
        None
    }
}

fn find_section_str<'a>(input: &'a str, target: &str) -> Option<&'a str> {
    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        let is_indented = line.starts_with(' ') || line.starts_with('\t');
        if !is_indented
            && !trimmed.starts_with("Basic info:")
            && let Some(name) = trimmed.strip_suffix(':').map(str::trim)
            && name == target
        {
            return Some(name);
        }
    }
    None
}

fn is_integer_metric(name: &str) -> bool {
    matches!(
        name,
        "Max depth" | "Leaves" | "Prefixes" | "Internal nodes" | "Pointers" | "Null ptrs"
    )
}

fn is_histogram_line(trimmed: &str) -> bool {
    trimmed
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_digit())
}

fn validate_histogram(trimmed: &str, line: usize) -> Result<(), ParseError> {
    let mut parts = trimmed.split_ascii_whitespace();
    let mut saw_pair = false;
    while let Some(key_tok) = parts.next() {
        let Some(bucket) = key_tok.strip_suffix(':') else {
            return Err(ParseError::MalformedLine { line });
        };
        let _ = parse_u64_digits(bucket, line)?;
        let Some(val_tok) = parts.next() else {
            return Err(ParseError::MalformedLine { line });
        };
        let _ = parse_u64_digits(val_tok, line)?;
        saw_pair = true;
    }
    if !saw_pair {
        return Err(ParseError::MalformedLine { line });
    }
    Ok(())
}

fn parse_u64_digits(raw: &str, line: usize) -> Result<u64, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line });
    }
    raw.parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { line })
}

fn parse_kb_value(raw: &str, line: usize) -> Result<u64, ParseError> {
    let mut parts = raw.split_ascii_whitespace();
    let Some(num) = parts.next() else {
        return Err(ParseError::InvalidInteger { line });
    };
    let Some(unit) = parts.next() else {
        return Err(ParseError::InvalidInteger { line });
    };
    if unit != "kB" || parts.next().is_some() {
        return Err(ParseError::InvalidInteger { line });
    }
    parse_u64_digits(num, line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_and_basic_info() {
        let input = "Basic info: size of leaf: 40 bytes, size of tnode: 40 bytes.\r\n\r\nLocal:\r\n  Aver depth: 2.00\r\n  Leaves: 8\r\n  Total size: 3  kB\r\n";
        let parsed = FibTrieStat::parse(input);
        assert!(parsed.is_ok());
        if let Ok(stat) = parsed {
            assert_eq!(
                stat.basic_info(),
                Some("size of leaf: 40 bytes, size of tnode: 40 bytes.")
            );
            assert_eq!(stat.get("Local", "Aver depth"), Some("2.00"));
            assert_eq!(stat.get_u64("Local", "Leaves"), Some(8));
            assert_eq!(stat.total_size_kb("Local"), Some(3));
            assert_eq!(stat.total_size_bytes("Local"), Some(3072));
        }
    }

    #[test]
    fn rejects_malformed_lines() {
        assert_eq!(
            FibTrieStat::parse("  Leaves: 8\n"),
            Err(ParseError::MetricWithoutSection { line: 1 })
        );
        assert_eq!(
            FibTrieStat::parse(":\n"),
            Err(ParseError::InvalidSection { line: 1 })
        );
        assert_eq!(
            FibTrieStat::parse("Local\n"),
            Err(ParseError::MalformedLine { line: 1 })
        );
        assert_eq!(
            FibTrieStat::parse("Local:\n  Leaves: abc\n"),
            Err(ParseError::InvalidInteger { line: 2 })
        );
        assert_eq!(
            FibTrieStat::parse("Local:\n  Total size: 4 MB\n"),
            Err(ParseError::InvalidInteger { line: 2 })
        );
    }
}
