//! Zero-allocation parser and lookup for Linux `/proc/net/anycast6`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/anycast6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anycast6Error {
    /// A row did not contain exactly 4 whitespace-separated fields.
    InvalidRow,
    /// The IPv6 anycast address was not 32 valid hexadecimal digits.
    InvalidAddress,
    /// A numeric field (`ifindex` or `users`) was malformed.
    InvalidNumber,
}

impl fmt::Display for Anycast6Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRow => f.write_str("invalid /proc/net/anycast6 row"),
            Self::InvalidAddress => f.write_str("invalid 32-hex-digit IPv6 anycast address"),
            Self::InvalidNumber => f.write_str("invalid numeric field in /proc/net/anycast6 row"),
        }
    }
}

/// A parsed `/proc/net/anycast6` entry borrowing the interface name from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anycast6Entry<'a> {
    /// Interface index.
    pub ifindex: u32,
    /// Interface name (for example, `"eth0"` or `"lo"`).
    pub ifname: &'a str,
    /// 16-byte IPv6 anycast address in network byte order.
    pub addr: [u8; 16],
    /// User reference count.
    pub users: u32,
}

/// A lazy `/proc/net/anycast6` parser borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anycast6<'a> {
    input: &'a str,
}

impl<'a> Anycast6<'a> {
    /// Creates a lazy parser over `/proc/net/anycast6` text.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a zero-allocation iterator over all non-empty entries.
    pub fn iter(&self) -> Anycast6Iter<'a> {
        Anycast6Iter { rest: self.input }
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

    /// Returns a filtered iterator yielding entries matching IPv6 address `addr`.
    pub fn by_addr(&self, addr: [u8; 16]) -> AddrIter<'a> {
        AddrIter {
            iter: self.iter(),
            addr,
        }
    }
}

/// Lazy iterator over [`Anycast6Entry`] rows.
#[derive(Debug, Clone)]
pub struct Anycast6Iter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Anycast6Iter<'a> {
    type Item = Result<Anycast6Entry<'a>, Anycast6Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_nonempty_line(&mut self.rest)?;
        Some(parse_row(line))
    }
}

/// Filtered iterator yielding entries matching an interface name.
#[derive(Debug, Clone)]
pub struct IfNameIter<'a, 'n> {
    iter: Anycast6Iter<'a>,
    name: &'n str,
}

impl<'a> Iterator for IfNameIter<'a, '_> {
    type Item = Result<Anycast6Entry<'a>, Anycast6Error>;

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
    iter: Anycast6Iter<'a>,
    index: u32,
}

impl<'a> Iterator for IfIndexIter<'a> {
    type Item = Result<Anycast6Entry<'a>, Anycast6Error>;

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

/// Filtered iterator yielding entries matching an IPv6 anycast address.
#[derive(Debug, Clone)]
pub struct AddrIter<'a> {
    iter: Anycast6Iter<'a>,
    addr: [u8; 16],
}

impl<'a> Iterator for AddrIter<'a> {
    type Item = Result<Anycast6Entry<'a>, Anycast6Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) if entry.addr == self.addr => return Some(Ok(entry)),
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

fn parse_ipv6_hex(raw: &str) -> Option<[u8; 16]> {
    if raw.len() != 32 {
        return None;
    }
    let (chunks, rem) = raw.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut addr = [0u8; 16];
    for (dst, pair) in addr.iter_mut().zip(chunks.iter()) {
        *dst = parse_hex_byte(pair)?;
    }
    Some(addr)
}

fn parse_row(line: &str) -> Result<Anycast6Entry<'_>, Anycast6Error> {
    let mut parts = line.split_ascii_whitespace();
    let ifindex_raw = parts.next().ok_or(Anycast6Error::InvalidRow)?;
    let ifname = parts.next().ok_or(Anycast6Error::InvalidRow)?;
    let addr_raw = parts.next().ok_or(Anycast6Error::InvalidRow)?;
    let users_raw = parts.next().ok_or(Anycast6Error::InvalidRow)?;
    if parts.next().is_some() {
        return Err(Anycast6Error::InvalidRow);
    }

    let ifindex = ifindex_raw
        .parse::<u32>()
        .map_err(|_| Anycast6Error::InvalidNumber)?;
    let addr = parse_ipv6_hex(addr_raw).ok_or(Anycast6Error::InvalidAddress)?;
    let users = users_raw
        .parse::<u32>()
        .map_err(|_| Anycast6Error::InvalidNumber)?;

    Ok(Anycast6Entry {
        ifindex,
        ifname,
        addr,
        users,
    })
}
