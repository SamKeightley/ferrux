//! ICMP Echo Request/Reply header parsing and encoding.

use crate::{TcpIpError, internet_checksum, read_u16_be, write_bytes};

/// ICMP header length in bytes (type, code, checksum, id, seq).
pub const ICMP_HDR_LEN: usize = 8;
/// ICMP type: Echo Reply.
pub const ICMP_ECHO_REPLY: u8 = 0;
/// ICMP type: Echo Request.
pub const ICMP_ECHO_REQUEST: u8 = 8;

/// ICMP Echo Request or Echo Reply header.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct IcmpEcho {
    pub msg_type: u8,
    pub code: u8,
    pub checksum: u16,
    pub id: u16,
    pub seq: u16,
}

impl IcmpEcho {
    /// Parses and validates an ICMP Echo packet from `buf`.
    pub fn parse(buf: &[u8]) -> Result<(Self, &[u8]), TcpIpError> {
        if buf.len() < ICMP_HDR_LEN {
            return Err(TcpIpError::Truncated);
        }
        if internet_checksum(buf) != 0 {
            return Err(TcpIpError::InvalidChecksum);
        }
        let msg_type = *buf.first().ok_or(TcpIpError::Truncated)?;
        let code = *buf.get(1).ok_or(TcpIpError::Truncated)?;
        if msg_type != ICMP_ECHO_REQUEST && msg_type != ICMP_ECHO_REPLY {
            return Err(TcpIpError::UnsupportedIcmp);
        }
        if code != 0 {
            return Err(TcpIpError::UnsupportedIcmp);
        }
        let checksum = read_u16_be(buf, 2)?;
        let id = read_u16_be(buf, 4)?;
        let seq = read_u16_be(buf, 6)?;
        let payload = buf.get(ICMP_HDR_LEN..).ok_or(TcpIpError::Truncated)?;
        Ok((
            Self {
                msg_type,
                code,
                checksum,
                id,
                seq,
            },
            payload,
        ))
    }

    /// Constructs an Echo Reply header corresponding to an Echo Request.
    pub fn reply_for_request(&self) -> Result<Self, TcpIpError> {
        if self.msg_type != ICMP_ECHO_REQUEST {
            return Err(TcpIpError::UnsupportedIcmp);
        }
        Ok(Self {
            msg_type: ICMP_ECHO_REPLY,
            code: 0,
            checksum: 0,
            id: self.id,
            seq: self.seq,
        })
    }

    /// Encodes the ICMP Echo header and `payload` into `out` with a valid checksum.
    pub fn encode(&self, payload: &[u8], out: &mut [u8]) -> Result<usize, TcpIpError> {
        let total = ICMP_HDR_LEN
            .checked_add(payload.len())
            .ok_or(TcpIpError::Overflow)?;
        if out.len() < total {
            return Err(TcpIpError::BufferTooSmall);
        }
        write_bytes(out, 0, &[self.msg_type, self.code, 0, 0])?;
        write_bytes(out, 4, &self.id.to_be_bytes())?;
        write_bytes(out, 6, &self.seq.to_be_bytes())?;
        write_bytes(out, ICMP_HDR_LEN, payload)?;
        let pkt = out.get(..total).ok_or(TcpIpError::BufferTooSmall)?;
        let csum = internet_checksum(pkt);
        write_bytes(out, 2, &csum.to_be_bytes())?;
        Ok(total)
    }
}
