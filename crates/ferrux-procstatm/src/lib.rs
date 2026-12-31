//! Zero-allocation parser for Linux `/proc/<pid>/statm`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/<pid>/statm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcStatmError {
    /// Input was empty or whitespace-only.
    Empty,
    /// Input did not contain exactly 7 whitespace-separated fields.
    FieldCount,
    /// A field was not a valid base-10 `u64`.
    InvalidValue,
}

impl fmt::Display for ProcStatmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty /proc/<pid>/statm input"),
            Self::FieldCount => f.write_str("expected exactly 7 fields in /proc/<pid>/statm"),
            Self::InvalidValue => f.write_str("invalid /proc/<pid>/statm page counter"),
        }
    }
}

/// Parsed page counters from Linux `/proc/<pid>/statm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcStatm {
    /// Total program size in pages.
    pub size: u64,
    /// Resident set size in pages.
    pub resident: u64,
    /// Number of resident shared pages.
    pub shared: u64,
    /// Text (code) size in pages.
    pub text: u64,
    /// Library size in pages (unused since Linux 2.6; always 0).
    pub lib: u64,
    /// Data + stack size in pages.
    pub data: u64,
    /// Dirty pages (unused since Linux 2.6; always 0).
    pub dt: u64,
}

impl ProcStatm {
    /// Parses a single `/proc/<pid>/statm` line, trimming CRLF and surrounding whitespace.
    pub fn parse(input: &str) -> Result<Self, ProcStatmError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ProcStatmError::Empty);
        }

        let mut parts = trimmed.split_ascii_whitespace();
        let size = parse_next(&mut parts)?;
        let resident = parse_next(&mut parts)?;
        let shared = parse_next(&mut parts)?;
        let text = parse_next(&mut parts)?;
        let lib = parse_next(&mut parts)?;
        let data = parse_next(&mut parts)?;
        let dt = parse_next(&mut parts)?;

        if parts.next().is_some() {
            return Err(ProcStatmError::FieldCount);
        }

        Ok(Self {
            size,
            resident,
            shared,
            text,
            lib,
            data,
            dt,
        })
    }

    /// Converts `size` to bytes using checked multiplication.
    pub fn size_bytes(&self, page_size: u64) -> Option<u64> {
        self.size.checked_mul(page_size)
    }

    /// Converts `resident` to bytes using checked multiplication.
    pub fn resident_bytes(&self, page_size: u64) -> Option<u64> {
        self.resident.checked_mul(page_size)
    }

    /// Converts `shared` to bytes using checked multiplication.
    pub fn shared_bytes(&self, page_size: u64) -> Option<u64> {
        self.shared.checked_mul(page_size)
    }

    /// Converts `text` to bytes using checked multiplication.
    pub fn text_bytes(&self, page_size: u64) -> Option<u64> {
        self.text.checked_mul(page_size)
    }

    /// Converts `lib` to bytes using checked multiplication.
    pub fn lib_bytes(&self, page_size: u64) -> Option<u64> {
        self.lib.checked_mul(page_size)
    }

    /// Converts `data` to bytes using checked multiplication.
    pub fn data_bytes(&self, page_size: u64) -> Option<u64> {
        self.data.checked_mul(page_size)
    }

    /// Converts `dt` to bytes using checked multiplication.
    pub fn dt_bytes(&self, page_size: u64) -> Option<u64> {
        self.dt.checked_mul(page_size)
    }
}

fn parse_next(parts: &mut core::str::SplitAsciiWhitespace<'_>) -> Result<u64, ProcStatmError> {
    parts
        .next()
        .ok_or(ProcStatmError::FieldCount)?
        .parse::<u64>()
        .map_err(|_| ProcStatmError::InvalidValue)
}
