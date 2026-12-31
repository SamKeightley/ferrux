//! Zero-allocation parser and lookup for Linux `/proc/net/dev_mcast`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/dev_mcast`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevMcastError {
    /// A row did not contain exactly 5 whitespace-separated fields.
    InvalidRow,
    /// A numeric field (`ifindex`, `dmi_u`, or `dmi_g`) was malformed.
    InvalidNumber,
    /// The multicast address token was empty, odd-length, or contained non-hex characters.
    InvalidHex,
}

impl fmt::Display for DevMcastError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRow => f.write_str("invalid /proc/net/dev_mcast row"),
            Self::InvalidNumber => f.write_str("invalid numeric field in /proc/net/dev_mcast"),
            Self::InvalidHex => f.write_str("invalid hex address in /proc/net/dev_mcast"),
        }
    }
}

/// A parsed `/proc/net/dev_mcast` entry borrowing string slices from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevMcastEntry<'a> {
    /// Interface index.
    pub ifindex: u32,
    /// Interface name (for example, `"eth0"`).
    pub ifname: &'a str,
    /// User reference count (`dmi_u`).
    pub dmi_u: u32,
    /// Global flag (`dmi_g`).
    pub dmi_g: u32,
    /// Validated lowercase/uppercase hexadecimal multicast address string (even length).
    pub addr_hex: &'a str,
}

impl<'a> DevMcastEntry<'a> {
    /// Returns the decoded byte length of `addr_hex`.
    pub fn addr_len(&self) -> usize {
        self.addr_hex.len() / 2
    }

    /// Parses `addr_hex` as a 6-byte Ethernet MAC address if it is 12 hex digits long.
    pub fn as_mac6(&self) -> Option<[u8; 6]> {
        let (chunks, rem) = self.addr_hex.as_bytes().as_chunks::<2>();
        if !rem.is_empty() || chunks.len() != 6 {
            return None;
        }
        let mut iter = chunks.iter();
        let b0 = parse_hex_byte(iter.next()?)?;
        let b1 = parse_hex_byte(iter.next()?)?;
        let b2 = parse_hex_byte(iter.next()?)?;
        let b3 = parse_hex_byte(iter.next()?)?;
        let b4 = parse_hex_byte(iter.next()?)?;
        let b5 = parse_hex_byte(iter.next()?)?;
        Some([b0, b1, b2, b3, b4, b5])
    }
}

/// A parsed `/proc/net/dev_mcast` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevMcast<'a> {
    input: &'a str,
}

impl<'a> DevMcast<'a> {
    /// Creates a lazy parser over `/proc/net/dev_mcast` text.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a zero-allocation iterator over all non-empty entries.
    pub fn iter(&self) -> DevMcastIter<'a> {
        DevMcastIter { rest: self.input }
    }

    /// Returns a filtered iterator yielding entries matching interface `name`.
    pub fn by_ifname<'n>(&self, name: &'n str) -> IfNameIter<'a, 'n> {
        IfNameIter {
            iter: self.iter(),
            name,
        }
    }

    /// Returns a filtered iterator yielding entries matching interface `index`.
    pub fn by_ifindex(&self, index: u32) -> IfIndexIter<'a> {
        IfIndexIter {
            iter: self.iter(),
            index,
        }
    }
}

/// Lazy iterator over [`DevMcastEntry`] rows in a [`DevMcast`] document.
#[derive(Debug, Clone)]
pub struct DevMcastIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for DevMcastIter<'a> {
    type Item = Result<DevMcastEntry<'a>, DevMcastError>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_nonempty_line(&mut self.rest)?;
        Some(parse_row(line))
    }
}

/// Filtered iterator yielding entries matching an interface name.
#[derive(Debug, Clone)]
pub struct IfNameIter<'a, 'n> {
    iter: DevMcastIter<'a>,
    name: &'n str,
}

impl<'a> Iterator for IfNameIter<'a, '_> {
    type Item = Result<DevMcastEntry<'a>, DevMcastError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) if entry.ifname == self.name => return Some(Ok(entry)),
                Ok(_) => {}
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

/// Filtered iterator yielding entries matching an interface index.
#[derive(Debug, Clone)]
pub struct IfIndexIter<'a> {
    iter: DevMcastIter<'a>,
    index: u32,
}

impl<'a> Iterator for IfIndexIter<'a> {
    type Item = Result<DevMcastEntry<'a>, DevMcastError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) if entry.ifindex == self.index => return Some(Ok(entry)),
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

fn parse_hex_byte(pair: &[u8; 2]) -> Option<u8> {
    let s = core::str::from_utf8(pair).ok()?;
    u8::from_str_radix(s, 16).ok()
}

fn parse_row(line: &str) -> Result<DevMcastEntry<'_>, DevMcastError> {
    let mut parts = line.split_ascii_whitespace();
    let ifindex = parts
        .next()
        .ok_or(DevMcastError::InvalidRow)?
        .parse::<u32>()
        .map_err(|_| DevMcastError::InvalidNumber)?;
    let ifname = parts.next().ok_or(DevMcastError::InvalidRow)?;
    let dmi_u = parts
        .next()
        .ok_or(DevMcastError::InvalidRow)?
        .parse::<u32>()
        .map_err(|_| DevMcastError::InvalidNumber)?;
    let dmi_g = parts
        .next()
        .ok_or(DevMcastError::InvalidRow)?
        .parse::<u32>()
        .map_err(|_| DevMcastError::InvalidNumber)?;
    let addr_hex = parts.next().ok_or(DevMcastError::InvalidRow)?;
    if parts.next().is_some() {
        return Err(DevMcastError::InvalidRow);
    }
    if addr_hex.is_empty()
        || !addr_hex.len().is_multiple_of(2)
        || !addr_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(DevMcastError::InvalidHex);
    }

    Ok(DevMcastEntry {
        ifindex,
        ifname,
        dmi_u,
        dmi_g,
        addr_hex,
    })
}
