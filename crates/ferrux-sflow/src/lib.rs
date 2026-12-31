//! Deterministic, zero-allocation sFlow v5 (XDR big-endian) datagram header
//! and sample envelope codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// sFlow protocol version 5.
pub const SFLOW_VERSION_V5: u32 = 5;
/// Default sFlow collector UDP port.
pub const SFLOW_UDP_PORT: u16 = 6343;
/// XDR address type discriminant for IPv4.
pub const SFLOW_ADDR_TYPE_IPV4: u32 = 1;
/// XDR address type discriminant for IPv6.
pub const SFLOW_ADDR_TYPE_IPV6: u32 = 2;
/// Fixed length of an sFlow sample record header (`format` + `length`).
pub const SFLOW_SAMPLE_HDR_LEN: usize = 8;

const IPV4_HEADER_LEN: usize = 28;
const IPV6_HEADER_LEN: usize = 40;

/// sFlow agent IP address (XDR discriminated union).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentAddress {
    /// IPv4 agent address (`addr_type == 1`).
    Ipv4([u8; 4]),
    /// IPv6 agent address (`addr_type == 2`).
    Ipv6([u8; 16]),
}

/// Parsed sFlow v5 datagram header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SflowDatagramHeader {
    /// sFlow version (must be [`SFLOW_VERSION_V5`]).
    pub version: u32,
    /// Agent IPv4 or IPv6 address.
    pub agent_addr: AgentAddress,
    /// Sub-agent identifier.
    pub sub_agent_id: u32,
    /// Datagram sequence number.
    pub seq_number: u32,
    /// Switch uptime in milliseconds.
    pub uptime_ms: u32,
    /// Number of sample records following this header.
    pub num_samples: u32,
}

fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let &[b0, b1, b2, b3] = slice else {
        return Err(Errno::Einval);
    };
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn write_u32_be(out: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    dst.copy_from_slice(&val.to_be_bytes());
    Ok(())
}

impl SflowDatagramHeader {
    /// Parse an sFlow v5 datagram header from `buf`, returning the header and
    /// the borrowed slice containing the encoded sample records.
    pub fn parse_datagram(buf: &[u8]) -> Result<(SflowDatagramHeader, &[u8]), Errno> {
        let version = read_u32_be(buf, 0)?;
        if version != SFLOW_VERSION_V5 {
            return Err(Errno::Einval);
        }

        let addr_type = read_u32_be(buf, 4)?;
        let (agent_addr, tail_off) = match addr_type {
            SFLOW_ADDR_TYPE_IPV4 => {
                let slice = buf.get(8..12).ok_or(Errno::Einval)?;
                let &[a0, a1, a2, a3] = slice else {
                    return Err(Errno::Einval);
                };
                (AgentAddress::Ipv4([a0, a1, a2, a3]), 12usize)
            }
            SFLOW_ADDR_TYPE_IPV6 => {
                let slice = buf.get(8..24).ok_or(Errno::Einval)?;
                let mut addr = [0u8; 16];
                addr.copy_from_slice(slice);
                (AgentAddress::Ipv6(addr), 24usize)
            }
            _ => return Err(Errno::Einval),
        };

        let sub_agent_id = read_u32_be(buf, tail_off)?;
        let seq_number = read_u32_be(buf, tail_off.checked_add(4).ok_or(Errno::Einval)?)?;
        let uptime_ms = read_u32_be(buf, tail_off.checked_add(8).ok_or(Errno::Einval)?)?;
        let num_samples = read_u32_be(buf, tail_off.checked_add(12).ok_or(Errno::Einval)?)?;
        let samples_off = tail_off.checked_add(16).ok_or(Errno::Einval)?;
        let samples_bytes = buf.get(samples_off..).ok_or(Errno::Einval)?;

        Ok((
            SflowDatagramHeader {
                version,
                agent_addr,
                sub_agent_id,
                seq_number,
                uptime_ms,
                num_samples,
            },
            samples_bytes,
        ))
    }

    /// Encode this sFlow v5 datagram header into `out`.
    ///
    /// Writes 28 bytes for IPv4 or 40 bytes for IPv6. Returns [`Errno::Einval`]
    /// if `version != 5` and [`Errno::Enomem`] if `out` is too short.
    pub fn encode_datagram(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if self.version != SFLOW_VERSION_V5 {
            return Err(Errno::Einval);
        }

        let (total_len, addr_type, tail_off) = match self.agent_addr {
            AgentAddress::Ipv4(_) => (IPV4_HEADER_LEN, SFLOW_ADDR_TYPE_IPV4, 12usize),
            AgentAddress::Ipv6(_) => (IPV6_HEADER_LEN, SFLOW_ADDR_TYPE_IPV6, 24usize),
        };

        let dst = out.get_mut(..total_len).ok_or(Errno::Enomem)?;
        write_u32_be(dst, 0, self.version)?;
        write_u32_be(dst, 4, addr_type)?;

        match self.agent_addr {
            AgentAddress::Ipv4(addr) => {
                if let Some(a) = dst.get_mut(8..12) {
                    a.copy_from_slice(&addr);
                }
            }
            AgentAddress::Ipv6(addr) => {
                if let Some(a) = dst.get_mut(8..24) {
                    a.copy_from_slice(&addr);
                }
            }
        }

        write_u32_be(dst, tail_off, self.sub_agent_id)?;
        write_u32_be(
            dst,
            tail_off.checked_add(4).ok_or(Errno::Enomem)?,
            self.seq_number,
        )?;
        write_u32_be(
            dst,
            tail_off.checked_add(8).ok_or(Errno::Enomem)?,
            self.uptime_ms,
        )?;
        write_u32_be(
            dst,
            tail_off.checked_add(12).ok_or(Errno::Enomem)?,
            self.num_samples,
        )?;

        Ok(total_len)
    }
}

/// Borrowed sFlow sample envelope (`format`, XDR-aligned `data`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SflowSample<'a> {
    /// Enterprise + sample format identifier.
    pub format: u32,
    /// Borrowed sample payload bytes (length is always a multiple of 4).
    pub data: &'a [u8],
}

/// Zero-allocation iterator over sFlow sample envelopes inside a datagram body.
#[derive(Debug, Clone)]
pub struct SampleIter<'a> {
    remaining: &'a [u8],
}

impl<'a> SampleIter<'a> {
    /// Create a new iterator over the raw sample bytes following a datagram header.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { remaining: buf }
    }
}

impl<'a> Iterator for SampleIter<'a> {
    type Item = Result<SflowSample<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }

        let buf = self.remaining;
        let Ok(format) = read_u32_be(buf, 0) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };
        let Ok(len_u32) = read_u32_be(buf, 4) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };
        let Ok(len) = usize::try_from(len_u32) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };

        if !len.is_multiple_of(4) {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        }

        let Some(end) = SFLOW_SAMPLE_HDR_LEN.checked_add(len) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };
        let (Some(data), Some(rest)) = (buf.get(SFLOW_SAMPLE_HDR_LEN..end), buf.get(end..)) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };

        self.remaining = rest;
        Some(Ok(SflowSample { format, data }))
    }
}

/// Encode an sFlow sample envelope (`format`, `length`, `data`) into `out`.
///
/// Validates that `data.len()` is a multiple of 4 and fits in `u32`.
/// Returns [`Errno::Enomem`] if `out` is too short.
pub fn encode_sample(format: u32, data: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if !data.len().is_multiple_of(4) {
        return Err(Errno::Einval);
    }
    let len_u32 = u32::try_from(data.len()).map_err(|_| Errno::Einval)?;
    let total = SFLOW_SAMPLE_HDR_LEN
        .checked_add(data.len())
        .ok_or(Errno::Einval)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;
    write_u32_be(dst, 0, format)?;
    write_u32_be(dst, 4, len_u32)?;
    if let Some(payload) = dst.get_mut(SFLOW_SAMPLE_HDR_LEN..total) {
        payload.copy_from_slice(data);
    }
    Ok(total)
}
