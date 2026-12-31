#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation RADIUS (RFC 2865) packet header and
//! attribute TLV codec.

use ferrux_types::Errno;

/// Length of the fixed RADIUS packet header in bytes.
pub const RADIUS_HEADER_LEN: usize = 20;

/// Length of the RADIUS authenticator field in bytes.
pub const RADIUS_AUTHENTICATOR_LEN: usize = 16;

/// Minimum valid RADIUS packet length in bytes.
pub const RADIUS_MIN_LEN: usize = 20;

/// Maximum valid RADIUS packet length in bytes (RFC 2865 Section 3).
pub const RADIUS_MAX_LEN: usize = 4096;

/// RADIUS packet code (RFC 2865 Section 3 / RFC 5997).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RadiusCode {
    /// Access-Request (`1`).
    AccessRequest = 1,
    /// Access-Accept (`2`).
    AccessAccept = 2,
    /// Access-Reject (`3`).
    AccessReject = 3,
    /// Accounting-Request (`4`).
    AccountingRequest = 4,
    /// Accounting-Response (`5`).
    AccountingResponse = 5,
    /// Access-Challenge (`11`).
    AccessChallenge = 11,
    /// Status-Server (`12`).
    StatusServer = 12,
    /// Status-Client (`13`).
    StatusClient = 13,
}

impl RadiusCode {
    /// Converts a raw byte into a `RadiusCode`.
    ///
    /// Returns `Err(Errno::Einval)` for unknown packet codes.
    pub const fn from_u8(v: u8) -> Result<Self, Errno> {
        match v {
            1 => Ok(Self::AccessRequest),
            2 => Ok(Self::AccessAccept),
            3 => Ok(Self::AccessReject),
            4 => Ok(Self::AccountingRequest),
            5 => Ok(Self::AccountingResponse),
            11 => Ok(Self::AccessChallenge),
            12 => Ok(Self::StatusServer),
            13 => Ok(Self::StatusClient),
            _ => Err(Errno::Einval),
        }
    }
}

/// Fixed 20-byte RFC 2865 RADIUS packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadiusHeader {
    /// RADIUS packet code.
    pub code: RadiusCode,
    /// Packet identifier for matching requests and replies.
    pub identifier: u8,
    /// Total packet length in bytes (`20..=4096`), including header and attributes.
    pub length: u16,
    /// 16-byte Request or Response Authenticator.
    pub authenticator: [u8; 16],
}

impl RadiusHeader {
    /// Encodes this 20-byte RADIUS header into `out`.
    ///
    /// Returns `Err(Errno::Einval)` if `length` is outside `20..=4096`, or
    /// `Err(Errno::Enomem)` if `out` is shorter than 20 bytes.
    pub fn encode_header(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let len_usize = usize::from(self.length);
        if !(RADIUS_MIN_LEN..=RADIUS_MAX_LEN).contains(&len_usize) {
            return Err(Errno::Einval);
        }

        let dst = out.get_mut(..RADIUS_HEADER_LEN).ok_or(Errno::Enomem)?;
        let len_be = self.length.to_be_bytes();
        let (Some(&l0), Some(&l1)) = (len_be.first(), len_be.get(1)) else {
            return Err(Errno::Einval);
        };

        if let Some(slot) = dst.first_mut() {
            *slot = self.code as u8;
        }
        if let Some(slot) = dst.get_mut(1) {
            *slot = self.identifier;
        }
        if let Some(slot) = dst.get_mut(2..4) {
            slot.copy_from_slice(&[l0, l1]);
        }
        if let Some(slot) = dst.get_mut(4..RADIUS_HEADER_LEN) {
            slot.copy_from_slice(&self.authenticator);
        }

        Ok(RADIUS_HEADER_LEN)
    }
}

/// Parses a RADIUS packet from `buf`, returning `(header, attributes_slice)`.
///
/// Validates `buf.len() >= 20`, `code`, `20 <= length <= 4096`, and
/// `buf.len() >= length as usize`.
pub fn parse_packet(buf: &[u8]) -> Result<(RadiusHeader, &[u8]), Errno> {
    let hdr = buf.get(..RADIUS_HEADER_LEN).ok_or(Errno::Einval)?;
    let code = RadiusCode::from_u8(*hdr.first().ok_or(Errno::Einval)?)?;
    let identifier = *hdr.get(1).ok_or(Errno::Einval)?;
    let length = u16::from_be_bytes([
        *hdr.get(2).ok_or(Errno::Einval)?,
        *hdr.get(3).ok_or(Errno::Einval)?,
    ]);

    let len_usize = usize::from(length);
    if !(RADIUS_MIN_LEN..=RADIUS_MAX_LEN).contains(&len_usize) || buf.len() < len_usize {
        return Err(Errno::Einval);
    }

    let auth_slice = hdr.get(4..RADIUS_HEADER_LEN).ok_or(Errno::Einval)?;
    let mut authenticator = [0u8; RADIUS_AUTHENTICATOR_LEN];
    authenticator.copy_from_slice(auth_slice);

    let attrs = buf.get(RADIUS_HEADER_LEN..len_usize).ok_or(Errno::Einval)?;

    Ok((
        RadiusHeader {
            code,
            identifier,
            length,
            authenticator,
        },
        attrs,
    ))
}

/// A borrowed RFC 2865 RADIUS attribute TLV.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadiusAttr<'a> {
    /// Attribute type code.
    pub attr_type: u8,
    /// Borrowed attribute value bytes (`len - 2` bytes).
    pub value: &'a [u8],
}

/// Zero-allocation iterator over RADIUS attribute TLVs.
#[derive(Clone, Debug)]
pub struct AttrIter<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> AttrIter<'a> {
    /// Creates a new iterator over the attribute region of a RADIUS packet.
    #[must_use]
    pub const fn new(attrs: &'a [u8]) -> Self {
        Self {
            rest: attrs,
            done: false,
        }
    }
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = Result<RadiusAttr<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.rest.is_empty() {
            return None;
        }

        let hdr = match self.rest.get(..2) {
            Some(h) => h,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let (Some(&attr_type), Some(&attr_len)) = (hdr.first(), hdr.get(1)) else {
            self.done = true;
            return Some(Err(Errno::Einval));
        };

        let len_usize = usize::from(attr_len);
        if len_usize < 2 || len_usize > self.rest.len() {
            self.done = true;
            return Some(Err(Errno::Einval));
        }

        let value = match self.rest.get(2..len_usize) {
            Some(v) => v,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        self.rest = match self.rest.get(len_usize..) {
            Some(r) => r,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };

        Some(Ok(RadiusAttr { attr_type, value }))
    }
}

/// Encodes a single RFC 2865 RADIUS attribute TLV into `out`.
///
/// Validates `2 + value.len() <= 255`. Returns bytes written, or
/// `Err(Errno::Enomem)` if `out` is too small.
pub fn encode_attr(attr_type: u8, value: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let total = 2usize.checked_add(value.len()).ok_or(Errno::Einval)?;
    if total > usize::from(u8::MAX) {
        return Err(Errno::Einval);
    }
    let len_byte = u8::try_from(total).map_err(|_| Errno::Einval)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(slot) = dst.first_mut() {
        *slot = attr_type;
    }
    if let Some(slot) = dst.get_mut(1) {
        *slot = len_byte;
    }
    if let Some(slot) = dst.get_mut(2..total) {
        slot.copy_from_slice(value);
    }

    Ok(total)
}
