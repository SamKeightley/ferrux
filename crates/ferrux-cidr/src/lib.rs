//! Deterministic, zero-allocation IPv4 and IPv6 CIDR prefix parser, matcher, and subnet utilities.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        let shift = 32u32.saturating_sub(prefix_len as u32);
        match u32::MAX.checked_shl(shift) {
            Some(m) => m,
            None => 0,
        }
    }
}

const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        let shift = 128u32.saturating_sub(prefix_len as u32);
        match u128::MAX.checked_shl(shift) {
            Some(m) => m,
            None => 0,
        }
    }
}

fn parse_u8_strict(s: &str) -> Result<u8, Errno> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
        return Err(Errno::Einval);
    }
    let mut acc: u8 = 0;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = b.saturating_sub(b'0');
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(Errno::Einval)?;
    }
    Ok(acc)
}

fn parse_ipv4_addr(s: &str) -> Result<u32, Errno> {
    let mut parts = s.split('.');
    let a = parse_u8_strict(parts.next().ok_or(Errno::Einval)?)?;
    let b = parse_u8_strict(parts.next().ok_or(Errno::Einval)?)?;
    let c = parse_u8_strict(parts.next().ok_or(Errno::Einval)?)?;
    let d = parse_u8_strict(parts.next().ok_or(Errno::Einval)?)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }
    Ok(u32::from_be_bytes([a, b, c, d]))
}

fn hex_val(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some(u16::from(b.saturating_sub(b'0'))),
        b'a'..=b'f' => Some(u16::from(b.saturating_sub(b'a')).saturating_add(10)),
        b'A'..=b'F' => Some(u16::from(b.saturating_sub(b'A')).saturating_add(10)),
        _ => None,
    }
}

fn parse_hex_group(s: &str) -> Result<u16, Errno> {
    if s.is_empty() || s.len() > 4 {
        return Err(Errno::Einval);
    }
    let mut acc: u16 = 0;
    for b in s.bytes() {
        let v = hex_val(b).ok_or(Errno::Einval)?;
        acc = acc.wrapping_shl(4) | v;
    }
    Ok(acc)
}

fn parse_ipv6_part(s: &str, out: &mut [u16; 8]) -> Result<usize, Errno> {
    if s.is_empty() {
        return Ok(0);
    }
    let mut count: usize = 0;
    for seg in s.split(':') {
        let slot = out.get_mut(count).ok_or(Errno::Einval)?;
        *slot = parse_hex_group(seg)?;
        count = count.saturating_add(1);
    }
    Ok(count)
}

fn parse_ipv6_addr(s: &str) -> Result<u128, Errno> {
    let mut groups = [0u16; 8];
    match s.split_once("::") {
        None => {
            let n = parse_ipv6_part(s, &mut groups)?;
            if n != 8 {
                return Err(Errno::Einval);
            }
        }
        Some((left_s, right_s)) => {
            if right_s.contains("::") {
                return Err(Errno::Einval);
            }
            let mut left = [0u16; 8];
            let mut right = [0u16; 8];
            let left_len = parse_ipv6_part(left_s, &mut left)?;
            let right_len = parse_ipv6_part(right_s, &mut right)?;
            if left_len.saturating_add(right_len) >= 8 {
                return Err(Errno::Einval);
            }
            for i in 0..left_len {
                if let (Some(dst), Some(src)) = (groups.get_mut(i), left.get(i)) {
                    *dst = *src;
                }
            }
            let right_start = 8usize.saturating_sub(right_len);
            for i in 0..right_len {
                if let (Some(dst), Some(src)) =
                    (groups.get_mut(right_start.saturating_add(i)), right.get(i))
                {
                    *dst = *src;
                }
            }
        }
    }

    let mut acc: u128 = 0;
    for g in groups {
        acc = acc.wrapping_shl(16) | u128::from(g);
    }
    Ok(acc)
}

/// IPv4 CIDR prefix storing a masked network address (`u32`, host-order big-endian value) and length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    prefix_len: u8,
}

impl Ipv4Cidr {
    /// Construct a normalized IPv4 CIDR, masking host bits. Rejects `prefix_len > 32`.
    pub fn new(addr: u32, prefix_len: u8) -> Result<Self, Errno> {
        if prefix_len > 32 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            network: addr & ipv4_mask(prefix_len),
            prefix_len,
        })
    }

    /// Strictly parse an IPv4 CIDR string such as `"192.168.1.5/24"`.
    pub fn parse(s: &str) -> Result<Self, Errno> {
        let (addr_s, plen_s) = s.split_once('/').ok_or(Errno::Einval)?;
        let addr = parse_ipv4_addr(addr_s)?;
        let prefix_len = parse_u8_strict(plen_s)?;
        Self::new(addr, prefix_len)
    }

    /// Return the masked network address.
    pub const fn network(&self) -> u32 {
        self.network
    }

    /// Return the broadcast address (all host bits set to `1`).
    pub const fn broadcast(&self) -> u32 {
        self.network | !ipv4_mask(self.prefix_len)
    }

    /// Return the prefix length (`0..=32`).
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Return `true` if `addr` lies within this prefix.
    pub const fn contains(&self, addr: u32) -> bool {
        (addr & ipv4_mask(self.prefix_len)) == self.network
    }

    /// Return `true` if every address in `other` is contained within `self`.
    pub const fn contains_cidr(&self, other: &Self) -> bool {
        self.prefix_len <= other.prefix_len && self.contains(other.network)
    }

    /// Return `true` if `self` and `other` share at least one address.
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }
}

/// IPv6 CIDR prefix storing a masked network address (`u128`) and prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Cidr {
    network: u128,
    prefix_len: u8,
}

impl Ipv6Cidr {
    /// Construct a normalized IPv6 CIDR, masking host bits. Rejects `prefix_len > 128`.
    pub fn new(addr: u128, prefix_len: u8) -> Result<Self, Errno> {
        if prefix_len > 128 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            network: addr & ipv6_mask(prefix_len),
            prefix_len,
        })
    }

    /// Strictly parse an IPv6 CIDR string supporting `::` zero compression.
    pub fn parse(s: &str) -> Result<Self, Errno> {
        let (addr_s, plen_s) = s.split_once('/').ok_or(Errno::Einval)?;
        let addr = parse_ipv6_addr(addr_s)?;
        let prefix_len = parse_u8_strict(plen_s)?;
        Self::new(addr, prefix_len)
    }

    /// Return the masked network address.
    pub const fn network(&self) -> u128 {
        self.network
    }

    /// Return the prefix length (`0..=128`).
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Return `true` if `addr` lies within this prefix.
    pub const fn contains(&self, addr: u128) -> bool {
        (addr & ipv6_mask(self.prefix_len)) == self.network
    }

    /// Return `true` if every address in `other` is contained within `self`.
    pub const fn contains_cidr(&self, other: &Self) -> bool {
        self.prefix_len <= other.prefix_len && self.contains(other.network)
    }

    /// Return `true` if `self` and `other` share at least one address.
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }
}