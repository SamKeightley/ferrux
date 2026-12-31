//! Deterministic, zero-allocation TACACS+ (RFC 8907) 12-byte packet header
//! codec (big-endian network order).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed size of a TACACS+ packet header in bytes (`12`).
pub const TACACS_HEADER_LEN: usize = 12;
/// Standard TCP port for TACACS+ (`49`).
pub const TACACS_TCP_PORT: u16 = 49;
/// TACACS+ major version (`0xC`).
pub const TACACS_MAJOR_VERSION: u8 = 0xC;
/// Authentication packet type (`0x01`).
pub const TACACS_TYPE_AUTHEN: u8 = 0x01;
/// Authorization packet type (`0x02`).
pub const TACACS_TYPE_AUTHOR: u8 = 0x02;
/// Accounting packet type (`0x03`).
pub const TACACS_TYPE_ACCT: u8 = 0x03;
/// Flag indicating an unencrypted packet body (`0x01`).
pub const TACACS_FLAG_UNENCRYPTED: u8 = 0x01;
/// Flag requesting single-connection mode (`0x04`).
pub const TACACS_FLAG_SINGLE_CONNECT: u8 = 0x04;

/// TACACS+ packet type discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TacacsType {
    /// Authentication (`0x01`).
    Authen = TACACS_TYPE_AUTHEN,
    /// Authorization (`0x02`).
    Author = TACACS_TYPE_AUTHOR,
    /// Accounting (`0x03`).
    Acct = TACACS_TYPE_ACCT,
}

impl TacacsType {
    /// Converts a raw byte into a [`TacacsType`].
    pub fn from_u8(v: u8) -> Result<Self, Errno> {
        match v {
            TACACS_TYPE_AUTHEN => Ok(Self::Authen),
            TACACS_TYPE_AUTHOR => Ok(Self::Author),
            TACACS_TYPE_ACCT => Ok(Self::Acct),
            _ => Err(Errno::Einval),
        }
    }
}

/// Decoded 12-byte TACACS+ packet header (RFC 8907).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TacacsHeader {
    /// Major protocol version (`0xC`).
    pub major_version: u8,
    /// Minor protocol version (`0x0..=0xF`).
    pub minor_version: u8,
    /// Packet type (Authentication, Authorization, or Accounting).
    pub pkt_type: TacacsType,
    /// Sequence number (`>= 1`).
    pub seq_no: u8,
    /// Header flags bitmask (`TACACS_FLAG_*`).
    pub flags: u8,
    /// Session identifier.
    pub session_id: u32,
    /// Length of the packet body in bytes.
    pub length: u32,
}

impl TacacsHeader {
    /// Returns `true` if [`TACACS_FLAG_UNENCRYPTED`] is set.
    pub fn is_unencrypted(&self) -> bool {
        (self.flags & TACACS_FLAG_UNENCRYPTED) != 0
    }

    /// Returns `true` if [`TACACS_FLAG_SINGLE_CONNECT`] is set.
    pub fn is_single_connect(&self) -> bool {
        (self.flags & TACACS_FLAG_SINGLE_CONNECT) != 0
    }

    /// Parses a 12-byte TACACS+ header and borrows the packet body from `buf`.
    ///
    /// Validates `buf.len() >= 12`, `major_version == 0xC`, valid `pkt_type`,
    /// `seq_no >= 1`, and `12 + length <= buf.len()` with checked arithmetic.
    /// Returns `(header, body)`.
    pub fn parse_packet(buf: &[u8]) -> Result<(Self, &[u8]), Errno> {
        if buf.len() < TACACS_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let version_byte = buf.first().copied().ok_or(Errno::Einval)?;
        let major_version = version_byte >> 4;
        let minor_version = version_byte & 0x0F;
        if major_version != TACACS_MAJOR_VERSION {
            return Err(Errno::Einval);
        }
        let pkt_type = TacacsType::from_u8(buf.get(1).copied().ok_or(Errno::Einval)?)?;
        let seq_no = buf.get(2).copied().ok_or(Errno::Einval)?;
        if seq_no == 0 {
            return Err(Errno::Einval);
        }
        let flags = buf.get(3).copied().ok_or(Errno::Einval)?;
        let session_id = read_u32_be(buf, 4)?;
        let length = read_u32_be(buf, 8)?;
        let len_usize = usize::try_from(length).map_err(|_| Errno::Einval)?;
        let end = TACACS_HEADER_LEN
            .checked_add(len_usize)
            .ok_or(Errno::Einval)?;
        let body = buf.get(TACACS_HEADER_LEN..end).ok_or(Errno::Einval)?;

        Ok((
            Self {
                major_version,
                minor_version,
                pkt_type,
                seq_no,
                flags,
                session_id,
                length,
            },
            body,
        ))
    }

    /// Encodes this 12-byte TACACS+ header into `out`, returning `12`.
    ///
    /// Validates `major_version == 0xC`, `minor_version <= 0x0F`, and
    /// `seq_no >= 1` (`Errno::Einval`), and returns [`Errno::Enomem`] if
    /// `out.len() < 12`.
    pub fn encode_header(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if self.major_version != TACACS_MAJOR_VERSION
            || self.minor_version > 0x0F
            || self.seq_no == 0
        {
            return Err(Errno::Einval);
        }
        let dst = out.get_mut(..TACACS_HEADER_LEN).ok_or(Errno::Enomem)?;
        if let Some(b) = dst.first_mut() {
            *b = (self.major_version << 4) | (self.minor_version & 0x0F);
        }
        if let Some(b) = dst.get_mut(1) {
            *b = self.pkt_type as u8;
        }
        if let Some(b) = dst.get_mut(2) {
            *b = self.seq_no;
        }
        if let Some(b) = dst.get_mut(3) {
            *b = self.flags;
        }
        write_u32_be(dst, 4, self.session_id)?;
        write_u32_be(dst, 8, self.length)?;
        Ok(TACACS_HEADER_LEN)
    }
}

fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(s);
    Ok(u32::from_be_bytes(bytes))
}

fn write_u32_be(out: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    s.copy_from_slice(&val.to_be_bytes());
    Ok(())
}
