//! Deterministic, zero-allocation Diameter Base Protocol (RFC 6733)
//! message header and AVP framing codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Diameter Base Protocol version (RFC 6733 §3).
pub const DIAMETER_VERSION: u8 = 1;
/// Fixed length of a Diameter message header in bytes.
pub const DIAMETER_HEADER_LEN: usize = 20;
/// Default Diameter TCP/SCTP port.
pub const DIAMETER_PORT: u16 = 3868;
/// Command flag: Request (`R`).
pub const CMD_FLAG_REQUEST: u8 = 0x80;
/// Command flag: Proxiable (`P`).
pub const CMD_FLAG_PROXIABLE: u8 = 0x40;
/// Command flag: Error (`E`).
pub const CMD_FLAG_ERROR: u8 = 0x20;
/// Command flag: Potentially re-transmitted message (`T`).
pub const CMD_FLAG_RETRANSMIT: u8 = 0x10;
/// AVP flag: Vendor-Specific (`V`).
pub const AVP_FLAG_VENDOR: u8 = 0x80;
/// AVP flag: Mandatory (`M`).
pub const AVP_FLAG_MANDATORY: u8 = 0x40;
/// AVP flag: Protected (`P`).
pub const AVP_FLAG_PROTECTED: u8 = 0x20;

const MAX_U24: u32 = 0x00FF_FFFF;
const AVP_HDR_LEN: usize = 8;
const AVP_VENDOR_HDR_LEN: usize = 12;

fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let &[b0, b1, b2, b3] = slice else {
        return Err(Errno::Einval);
    };
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn read_u24_be(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(3).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let &[b0, b1, b2] = slice else {
        return Err(Errno::Einval);
    };
    Ok(u32::from_be_bytes([0, b0, b1, b2]))
}

fn write_u32_be(out: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    dst.copy_from_slice(&val.to_be_bytes());
    Ok(())
}

fn write_u24_be(out: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    if val > MAX_U24 {
        return Err(Errno::Einval);
    }
    let end = offset.checked_add(3).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    let [_, b1, b2, b3] = val.to_be_bytes();
    dst.copy_from_slice(&[b1, b2, b3]);
    Ok(())
}

fn align4(n: usize) -> Result<usize, Errno> {
    let rem = n % 4;
    if rem == 0 {
        Ok(n)
    } else {
        n.checked_add(4usize.checked_sub(rem).ok_or(Errno::Einval)?)
            .ok_or(Errno::Einval)
    }
}

/// Parsed 20-byte Diameter message header (RFC 6733 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiameterHeader {
    /// Diameter version (must be [`DIAMETER_VERSION`]).
    pub version: u8,
    /// Total message length in bytes (24-bit, `>= 20`, `<= 0x00FF_FFFF`).
    pub message_length: u32,
    /// Command flags byte.
    pub command_flags: u8,
    /// Command code (24-bit, `<= 0x00FF_FFFF`).
    pub command_code: u32,
    /// Application-ID.
    pub application_id: u32,
    /// Hop-by-Hop Identifier.
    pub hop_by_hop_id: u32,
    /// End-to-End Identifier.
    pub end_to_end_id: u32,
}

impl DiameterHeader {
    /// Parse a 20-byte Diameter message header from `buf`, returning the header
    /// and the borrowed AVP bytes slice (`20..message_length`).
    pub fn parse_header(buf: &[u8]) -> Result<(Self, &[u8]), Errno> {
        let Some(&version) = buf.first() else {
            return Err(Errno::Einval);
        };
        if buf.len() < DIAMETER_HEADER_LEN || version != DIAMETER_VERSION {
            return Err(Errno::Einval);
        }

        let message_length = read_u24_be(buf, 1)?;
        let msg_len_usize = usize::try_from(message_length).map_err(|_| Errno::Einval)?;
        if msg_len_usize < DIAMETER_HEADER_LEN || msg_len_usize > buf.len() {
            return Err(Errno::Einval);
        }

        let Some(&command_flags) = buf.get(4) else {
            return Err(Errno::Einval);
        };
        let command_code = read_u24_be(buf, 5)?;
        let application_id = read_u32_be(buf, 8)?;
        let hop_by_hop_id = read_u32_be(buf, 12)?;
        let end_to_end_id = read_u32_be(buf, 16)?;
        let avps = buf.get(DIAMETER_HEADER_LEN..msg_len_usize).ok_or(Errno::Einval)?;

        Ok((
            Self {
                version,
                message_length,
                command_flags,
                command_code,
                application_id,
                hop_by_hop_id,
                end_to_end_id,
            },
            avps,
        ))
    }

    /// Encode this 20-byte Diameter header into `out`.
    ///
    /// Returns [`Errno::Einval`] if `version != 1`, `message_length < 20`, or
    /// either 24-bit field exceeds `0x00FF_FFFF`; returns [`Errno::Enomem`] if
    /// `out` is shorter than 20 bytes.
    pub fn encode_header(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if self.version != DIAMETER_VERSION
            || self.message_length < 20
            || self.message_length > MAX_U24
            || self.command_code > MAX_U24
        {
            return Err(Errno::Einval);
        }

        let dst = out.get_mut(..DIAMETER_HEADER_LEN).ok_or(Errno::Enomem)?;
        if let Some(v) = dst.first_mut() {
            *v = self.version;
        }
        write_u24_be(dst, 1, self.message_length)?;
        if let Some(f) = dst.get_mut(4) {
            *f = self.command_flags;
        }
        write_u24_be(dst, 5, self.command_code)?;
        write_u32_be(dst, 8, self.application_id)?;
        write_u32_be(dst, 12, self.hop_by_hop_id)?;
        write_u32_be(dst, 16, self.end_to_end_id)?;
        Ok(DIAMETER_HEADER_LEN)
    }
}

/// Borrowed Diameter Attribute-Value Pair (AVP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiameterAvp<'a> {
    /// AVP Code.
    pub code: u32,
    /// AVP Flags byte.
    pub flags: u8,
    /// Optional Vendor-ID (present iff `flags & AVP_FLAG_VENDOR != 0`).
    pub vendor_id: Option<u32>,
    /// Borrowed unpadded AVP data slice.
    pub data: &'a [u8],
}

/// Zero-allocation iterator over 4-byte padded Diameter AVPs.
#[derive(Debug, Clone)]
pub struct AvpIter<'a> {
    remaining: &'a [u8],
}

impl<'a> AvpIter<'a> {
    /// Create a new iterator over raw AVP bytes following a Diameter header.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { remaining: buf }
    }
}

impl<'a> Iterator for AvpIter<'a> {
    type Item = Result<DiameterAvp<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }

        let buf = self.remaining;
        let Ok(code) = read_u32_be(buf, 0) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };
        let Some(&flags) = buf.get(4) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };
        let Ok(avp_len_u32) = read_u24_be(buf, 5) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };
        let Ok(avp_len) = usize::try_from(avp_len_u32) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };

        let (hdr_len, vendor_id) = if (flags & AVP_FLAG_VENDOR) != 0 {
            let Ok(vid) = read_u32_be(buf, 8) else {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            };
            (AVP_VENDOR_HDR_LEN, Some(vid))
        } else {
            (AVP_HDR_LEN, None)
        };

        if avp_len < hdr_len {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        }
        let Ok(padded_len) = align4(avp_len) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };

        let (Some(data), Some(rest)) = (buf.get(hdr_len..avp_len), buf.get(padded_len..)) else {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        };

        self.remaining = rest;
        Some(Ok(DiameterAvp {
            code,
            flags,
            vendor_id,
            data,
        }))
    }
}

/// Encode a Diameter AVP into `out` with zero padding to a 4-byte boundary.
///
/// Validates `vendor_id.is_some() == (flags & AVP_FLAG_VENDOR != 0)` and that the
/// unpadded 24-bit AVP length fits in `0x00FF_FFFF`. Returns [`Errno::Enomem`]
/// if `out` is too short for the padded AVP.
pub fn encode_avp(
    code: u32,
    flags: u8,
    vendor_id: Option<u32>,
    data: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let has_vendor_flag = (flags & AVP_FLAG_VENDOR) != 0;
    if vendor_id.is_some() != has_vendor_flag {
        return Err(Errno::Einval);
    }

    let hdr_len = if has_vendor_flag {
        AVP_VENDOR_HDR_LEN
    } else {
        AVP_HDR_LEN
    };
    let avp_len = hdr_len.checked_add(data.len()).ok_or(Errno::Einval)?;
    let avp_len_u32 = u32::try_from(avp_len).map_err(|_| Errno::Einval)?;
    if avp_len_u32 > MAX_U24 {
        return Err(Errno::Einval);
    }
    let padded_len = align4(avp_len)?;

    let dst = out.get_mut(..padded_len).ok_or(Errno::Enomem)?;
    write_u32_be(dst, 0, code)?;
    if let Some(f) = dst.get_mut(4) {
        *f = flags;
    }
    write_u24_be(dst, 5, avp_len_u32)?;
    if let Some(vid) = vendor_id {
        write_u32_be(dst, 8, vid)?;
    }
    if let Some(payload) = dst.get_mut(hdr_len..avp_len) {
        payload.copy_from_slice(data);
    }
    if let Some(pad) = dst.get_mut(avp_len..padded_len) {
        pad.fill(0);
    }

    Ok(padded_len)
}
