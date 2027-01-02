//! UDP datagram header parsing and encoding with IPv4 pseudo-header checksums.

use crate::{IP_PROTO_UDP, Ipv4Addr, TcpIpError, pseudo_header_checksum, read_u16_be, write_bytes};

/// UDP header length in bytes.
pub const UDP_HDR_LEN: usize = 8;

/// Parsed UDP header.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
}

impl UdpHeader {
    /// Parses a UDP datagram from `buf`, verifying length and optional RFC 768 checksum.
    pub fn parse(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        buf: &[u8],
    ) -> Result<(Self, &[u8]), TcpIpError> {
        if buf.len() < UDP_HDR_LEN {
            return Err(TcpIpError::Truncated);
        }
        let src_port = read_u16_be(buf, 0)?;
        let dst_port = read_u16_be(buf, 2)?;
        let length = read_u16_be(buf, 4)?;
        let checksum = read_u16_be(buf, 6)?;
        let len_usize = usize::from(length);
        if len_usize < UDP_HDR_LEN || len_usize > buf.len() {
            return Err(TcpIpError::InvalidLength);
        }
        let segment = buf.get(..len_usize).ok_or(TcpIpError::Truncated)?;
        if checksum != 0
            && pseudo_header_checksum(src_ip, dst_ip, IP_PROTO_UDP, length, segment) != 0
        {
            return Err(TcpIpError::InvalidChecksum);
        }
        let payload = buf
            .get(UDP_HDR_LEN..len_usize)
            .ok_or(TcpIpError::Truncated)?;
        Ok((
            Self {
                src_port,
                dst_port,
                length,
                checksum,
            },
            payload,
        ))
    }

    /// Encodes a UDP datagram with a computed IPv4 pseudo-header checksum into `out`.
    pub fn encode(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, TcpIpError> {
        let total = UDP_HDR_LEN
            .checked_add(payload.len())
            .ok_or(TcpIpError::Overflow)?;
        let length = u16::try_from(total).map_err(|_| TcpIpError::InvalidLength)?;
        if out.len() < total {
            return Err(TcpIpError::BufferTooSmall);
        }
        write_bytes(out, 0, &src_port.to_be_bytes())?;
        write_bytes(out, 2, &dst_port.to_be_bytes())?;
        write_bytes(out, 4, &length.to_be_bytes())?;
        write_bytes(out, 6, &[0, 0])?;
        write_bytes(out, UDP_HDR_LEN, payload)?;
        let segment = out.get(..total).ok_or(TcpIpError::BufferTooSmall)?;
        let mut csum = pseudo_header_checksum(src_ip, dst_ip, IP_PROTO_UDP, length, segment);
        if csum == 0 {
            csum = 0xffff;
        }
        write_bytes(out, 6, &csum.to_be_bytes())?;
        Ok(total)
    }
}
