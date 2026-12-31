//! Zero-allocation parser and lookup for Linux `/proc/net/ptype`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/ptype`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtypeError {
    /// The input was missing a valid `Type Device Function` header line.
    InvalidHeader,
    /// A row did not contain 2 (`<type> <function>`) or 3 (`<type> <device> <function>`) tokens.
    InvalidRow,
    /// The EtherType field was not 4 valid hexadecimal digits.
    InvalidHex,
}

impl fmt::Display for PtypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader => f.write_str("invalid /proc/net/ptype header"),
            Self::InvalidRow => f.write_str("invalid /proc/net/ptype row"),
            Self::InvalidHex => f.write_str("invalid 4-hex-digit EtherType"),
        }
    }
}

/// A parsed `/proc/net/ptype` entry borrowing string slices from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtypeEntry<'a> {
    /// EtherType protocol value (`Type`).
    pub ethertype: u16,
    /// Optional interface name (`None` means blank / all interfaces).
    pub device: Option<&'a str>,
    /// Packet handler function name (`Function`).
    pub function: &'a str,
}

/// A parsed `/proc/net/ptype` table borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ptype<'a> {
    body: &'a str,
}

impl<'a> Ptype<'a> {
    /// Validates the `Type Device Function` header and returns a lazy parser.
    pub fn parse(input: &'a str) -> Result<Self, PtypeError> {
        let mut rest = input;
        let header = next_nonempty_line(&mut rest).ok_or(PtypeError::InvalidHeader)?;
        if !is_valid_header(header) {
            return Err(PtypeError::InvalidHeader);
        }
        Ok(Self { body: rest })
    }

    /// Returns a zero-allocation iterator over all non-empty entries.
    pub fn iter(&self) -> PtypeIter<'a> {
        PtypeIter { rest: self.body }
    }

    /// Returns a filtered iterator yielding entries matching `ethertype`.
    pub fn by_ethertype(&self, ethertype: u16) -> EtherTypeIter<'a> {
        EtherTypeIter {
            iter: self.iter(),
            ethertype,
        }
    }

    /// Returns a filtered iterator yielding entries matching `device` (`None` matches wildcard rows).
    pub fn by_device<'d>(&self, device: Option<&'d str>) -> DeviceIter<'a, 'd> {
        DeviceIter {
            iter: self.iter(),
            device,
        }
    }

    /// Returns a filtered iterator yielding entries matching handler `function`.
    pub fn by_function<'f>(&self, function: &'f str) -> FunctionIter<'a, 'f> {
        FunctionIter {
            iter: self.iter(),
            function,
        }
    }
}

/// Lazy iterator over [`PtypeEntry`] rows.
#[derive(Debug, Clone)]
pub struct PtypeIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for PtypeIter<'a> {
    type Item = Result<PtypeEntry<'a>, PtypeError>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_nonempty_line(&mut self.rest)?;
        Some(parse_row(line))
    }
}

/// Filtered iterator yielding entries matching an EtherType value.
#[derive(Debug, Clone)]
pub struct EtherTypeIter<'a> {
    iter: PtypeIter<'a>,
    ethertype: u16,
}

impl<'a> Iterator for EtherTypeIter<'a> {
    type Item = Result<PtypeEntry<'a>, PtypeError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) if entry.ethertype == self.ethertype => return Some(Ok(entry)),
                Ok(_) => {}
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

/// Filtered iterator yielding entries matching an optional device name.
#[derive(Debug, Clone)]
pub struct DeviceIter<'a, 'd> {
    iter: PtypeIter<'a>,
    device: Option<&'d str>,
}

impl<'a> Iterator for DeviceIter<'a, '_> {
    type Item = Result<PtypeEntry<'a>, PtypeError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) if entry.device == self.device => return Some(Ok(entry)),
                Ok(_) => {}
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

/// Filtered iterator yielding entries matching a handler function name.
#[derive(Debug, Clone)]
pub struct FunctionIter<'a, 'f> {
    iter: PtypeIter<'a>,
    function: &'f str,
}

impl<'a> Iterator for FunctionIter<'a, '_> {
    type Item = Result<PtypeEntry<'a>, PtypeError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) if entry.function == self.function => return Some(Ok(entry)),
                Ok(_) => {}
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn next_nonempty_line<'a>(rest: &mut &'a str) -> Option<&'a str> {
    loop {
        if rest.is_empty() {
            return None;
        }
        let (raw_line, next_rest) = match rest.split_once('\n') {
            Some((l, r)) => (l, r),
            None => (*rest, ""),
        };
        *rest = next_rest;
        let line = strip_cr(raw_line).trim();
        if !line.is_empty() {
            return Some(line);
        }
    }
}

fn is_valid_header(line: &str) -> bool {
    let mut parts = line.split_ascii_whitespace();
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("Type"), Some("Device"), Some("Function"), None)
    )
}

fn parse_row(line: &str) -> Result<PtypeEntry<'_>, PtypeError> {
    let mut parts = line.split_ascii_whitespace();
    let type_raw = parts.next().ok_or(PtypeError::InvalidRow)?;
    let second = parts.next().ok_or(PtypeError::InvalidRow)?;
    let third = parts.next();
    if parts.next().is_some() {
        return Err(PtypeError::InvalidRow);
    }

    if type_raw.len() != 4 {
        return Err(PtypeError::InvalidHex);
    }
    let ethertype = u16::from_str_radix(type_raw, 16).map_err(|_| PtypeError::InvalidHex)?;

    let (device, function) = match third {
        Some(func) => (Some(second), func),
        None => (None, second),
    };

    Ok(PtypeEntry {
        ethertype,
        device,
        function,
    })
}
