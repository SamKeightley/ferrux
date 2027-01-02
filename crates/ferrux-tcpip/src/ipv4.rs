//! IPv4 header parsing, encoding, and protocol constants.

use crate::{Ipv4Addr, TcpIpError, internet_checksum, read_ipv4, read_u16_be, write_bytes};

/// IPv4 version number.
pub const IPV4_VERSION: u8 = 4;
/// Minimum IPv4 header length in bytes (IHL = 5).
pub const IPV4_MIN_HDR_LEN: usize = 20;
/// IPv4 More Fragments (MF) flag bit in `flags_frag`.
pub const IPV4_FLAG_MF: u16 = 0x2000;
/// IPv4 fragment offset bitmask (bits 12..0) in `flags_frag`.
pub const IPV4_FRAG_OFFSET_MASK: u16 = 0x1fff;
/// IP protocol number: ICMP.
pub const IP_PROTO_ICMP: u8 = 1;
/// IP protocol number: TCP.
pub const IP_PROTO_TCP: u8 = 6;
/// IP protocol number: UDP.
pub const IP_PROTO_UDP: u8 = 17;

/// Parsed IPv4 header (minimum 20 bytes; options preserved via payload offset).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    pub version: u8,
    pub ihl: u8,
    pub dscp_ecn: u8,
    pub total_len: u16,
    pub identification: u16,
    pub flags_frag: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

impl Ipv4Header {
    /// Builds a standard 20-byte IPv4 header with a computed checksum.
    pub fn new(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: u8,
        payload_len: usize,
        identification: u16,
        ttl: u8,
    ) -> Result<Self, TcpIpError> {
        let total = IPV4_MIN_HDR_LEN
            .checked_add(payload_len)
            .ok_or(TcpIpError::Overflow)?;
        let total_len = u16::try_from(total).map_err(|_| TcpIpError::InvalidLength)?;
        let mut hdr = Self {
            version: IPV4_VERSION,
            ihl: 5,
            dscp_ecn: 0,
            total_len,
            identification,
            flags_frag: 0,
            ttl,
            protocol,
            checksum: 0,
            src,
            dst,
        };
        let mut raw = [0u8; IPV4_MIN_HDR_LEN];
        hdr.encode_raw(&mut raw, false)?;
        hdr.checksum = internet_checksum(&raw);
        Ok(hdr)
    }

    #[must_use]
    pub const fn header_len(&self) -> usize {
        (self.ihl as usize).saturating_mul(4)
    }

    /// Returns `true` if the IPv4 MF flag or a non-zero fragment offset is set.
    #[must_use]
    pub const fn is_fragmented(&self) -> bool {
        (self.flags_frag & (IPV4_FLAG_MF | IPV4_FRAG_OFFSET_MASK)) != 0
    }

    /// Parses and validates an IPv4 header and returns `(header, payload)`.
    pub fn parse(buf: &[u8]) -> Result<(Self, &[u8]), TcpIpError> {
        if buf.len() < IPV4_MIN_HDR_LEN {
            return Err(TcpIpError::Truncated);
        }
        let ver_ihl = *buf.first().ok_or(TcpIpError::Truncated)?;
        let version = ver_ihl >> 4;
        let ihl = ver_ihl & 0x0f;
        if version != IPV4_VERSION {
            return Err(TcpIpError::InvalidVersion);
        }
        let hdr_len = (ihl as usize).saturating_mul(4);
        if hdr_len < IPV4_MIN_HDR_LEN || buf.len() < hdr_len {
            return Err(TcpIpError::InvalidHeaderLength);
        }
        let dscp_ecn = *buf.get(1).ok_or(TcpIpError::Truncated)?;
        let total_len = read_u16_be(buf, 2)?;
        let total_usize = usize::from(total_len);
        if total_usize < hdr_len || total_usize > buf.len() {
            return Err(TcpIpError::InvalidLength);
        }
        let hdr_bytes = buf.get(..hdr_len).ok_or(TcpIpError::Truncated)?;
        if internet_checksum(hdr_bytes) != 0 {
            return Err(TcpIpError::InvalidChecksum);
        }
        let identification = read_u16_be(buf, 4)?;
        let flags_frag = read_u16_be(buf, 6)?;
        let ttl = *buf.get(8).ok_or(TcpIpError::Truncated)?;
        let protocol = *buf.get(9).ok_or(TcpIpError::Truncated)?;
        let checksum = read_u16_be(buf, 10)?;
        let src = read_ipv4(buf, 12)?;
        let dst = read_ipv4(buf, 16)?;
        let payload = buf.get(hdr_len..total_usize).ok_or(TcpIpError::Truncated)?;

        Ok((
            Self {
                version,
                ihl,
                dscp_ecn,
                total_len,
                identification,
                flags_frag,
                ttl,
                protocol,
                checksum,
                src,
                dst,
            },
            payload,
        ))
    }

    fn encode_raw(&self, out: &mut [u8], with_checksum: bool) -> Result<usize, TcpIpError> {
        if out.len() < IPV4_MIN_HDR_LEN {
            return Err(TcpIpError::BufferTooSmall);
        }
        // `encode` always emits a 20-byte header with no options (`ihl = 5`).
        let ver_ihl = (IPV4_VERSION << 4) | 5u8;
        write_bytes(out, 0, &[ver_ihl, self.dscp_ecn])?;
        write_bytes(out, 2, &self.total_len.to_be_bytes())?;
        write_bytes(out, 4, &self.identification.to_be_bytes())?;
        write_bytes(out, 6, &self.flags_frag.to_be_bytes())?;
        write_bytes(out, 8, &[self.ttl, self.protocol])?;
        let csum = if with_checksum { self.checksum } else { 0 };
        write_bytes(out, 10, &csum.to_be_bytes())?;
        write_bytes(out, 12, self.src.as_bytes())?;
        write_bytes(out, 16, self.dst.as_bytes())?;
        Ok(IPV4_MIN_HDR_LEN)
    }

    /// Encodes a 20-byte IPv4 header with a freshly computed header checksum.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, TcpIpError> {
        let len = self.encode_raw(out, false)?;
        let hdr_slice = out.get(..len).ok_or(TcpIpError::BufferTooSmall)?;
        let csum = internet_checksum(hdr_slice);
        write_bytes(out, 10, &csum.to_be_bytes())?;
        Ok(len)
    }
}
