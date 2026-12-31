//! Deterministic, zero-allocation RFC 4443 ICMPv6 header codec, RFC 8200 §8.1
//! pseudo-header checksum, and basic RFC 4861 NDP Neighbor Solicitation parsing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Destination Unreachable message type.
pub const TYPE_DEST_UNREACH: u8 = 1;
/// Packet Too Big message type.
pub const TYPE_PACKET_TOO_BIG: u8 = 2;
/// Time Exceeded message type.
pub const TYPE_TIME_EXCEEDED: u8 = 3;
/// Echo Request message type.
pub const TYPE_ECHO_REQUEST: u8 = 128;
/// Echo Reply message type.
pub const TYPE_ECHO_REPLY: u8 = 129;
/// NDP Neighbor Solicitation message type.
pub const TYPE_NEIGHBOR_SOLICIT: u8 = 135;
/// NDP Neighbor Advertisement message type.
pub const TYPE_NEIGHBOR_ADVERT: u8 = 136;
/// Fixed ICMPv6 header length in bytes.
pub const ICMPV6_HEADER_LEN: usize = 4;

const NH_ICMPV6: u32 = 58;

/// Parsed RFC 4443 ICMPv6 4-byte header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icmpv6Header {
    /// ICMPv6 message type.
    pub msg_type: u8,
    /// Message code.
    pub code: u8,
    /// Ones'-complement checksum (big-endian on wire).
    pub checksum: u16,
}

/// Borrowed RFC 4861 NDP Neighbor Solicitation body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdpNeighborSolicit<'a> {
    /// Target IPv6 address (128-bit big-endian).
    pub target: [u8; 16],
    /// Trailing NDP options slice borrowed from the message body.
    pub options: &'a [u8],
}

/// Computes the RFC 8200 §8.1 IPv6 pseudo-header ones'-complement checksum for
/// an ICMPv6 message (next-header `58`).
#[must_use]
pub fn pseudo_header_checksum(src: [u8; 16], dst: [u8; 16], icmpv6_msg: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = add_bytes(sum, &src);
    sum = add_bytes(sum, &dst);
    let len_u32 = u32::try_from(icmpv6_msg.len()).unwrap_or(u32::MAX);
    sum = add_bytes(sum, &len_u32.to_be_bytes());
    sum = sum.wrapping_add(NH_ICMPV6);
    sum = add_bytes(sum, icmpv6_msg);

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    !(sum as u16)
}

/// Verifies the ICMPv6 pseudo-header checksum of `icmpv6_msg`.
#[must_use]
pub fn verify(src: [u8; 16], dst: [u8; 16], icmpv6_msg: &[u8]) -> bool {
    icmpv6_msg.len() >= ICMPV6_HEADER_LEN && pseudo_header_checksum(src, dst, icmpv6_msg) == 0
}

/// Parses a 4-byte ICMPv6 header and returns `(header, body_slice)`.
///
/// Rejects buffers shorter than 4 bytes with [`Errno::Einval`].
pub fn parse(buf: &[u8]) -> Result<(Icmpv6Header, &[u8]), Errno> {
    let msg_type = buf.first().copied().ok_or(Errno::Einval)?;
    let code = buf.get(1).copied().ok_or(Errno::Einval)?;
    let csum_bytes: [u8; 2] = buf
        .get(2..4)
        .ok_or(Errno::Einval)?
        .try_into()
        .map_err(|_| Errno::Einval)?;
    let checksum = u16::from_be_bytes(csum_bytes);
    let body = buf.get(ICMPV6_HEADER_LEN..).ok_or(Errno::Einval)?;
    Ok((
        Icmpv6Header {
            msg_type,
            code,
            checksum,
        },
        body,
    ))
}

/// Encodes an ICMPv6 header and body into `out` with its computed IPv6
/// pseudo-header checksum, returning total bytes written.
///
/// Returns [`Errno::Enomem`] if `out` is too small.
pub fn encode(
    src: [u8; 16],
    dst: [u8; 16],
    msg_type: u8,
    code: u8,
    body: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let total = ICMPV6_HEADER_LEN
        .checked_add(body.len())
        .ok_or(Errno::Enomem)?;
    let target = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(b) = target.first_mut() {
        *b = msg_type;
    }
    if let Some(b) = target.get_mut(1) {
        *b = code;
    }
    if let Some(csum_slot) = target.get_mut(2..4) {
        csum_slot.copy_from_slice(&[0, 0]);
    }
    if let Some(body_slot) = target.get_mut(ICMPV6_HEADER_LEN..total) {
        body_slot.copy_from_slice(body);
    }

    let csum = pseudo_header_checksum(src, dst, target);
    if let Some(csum_slot) = target.get_mut(2..4) {
        csum_slot.copy_from_slice(&csum.to_be_bytes());
    }
    Ok(total)
}

/// Parses an RFC 4861 NDP Neighbor Solicitation message body.
///
/// Validates `body.len() >= 20` (4 reserved bytes + 16-byte target address) and
/// returns the target address with any trailing options slice borrowed from `body`.
pub fn parse_neighbor_solicit(body: &[u8]) -> Result<NdpNeighborSolicit<'_>, Errno> {
    let target: [u8; 16] = body
        .get(4..20)
        .ok_or(Errno::Einval)?
        .try_into()
        .map_err(|_| Errno::Einval)?;
    let options = body.get(20..).ok_or(Errno::Einval)?;
    Ok(NdpNeighborSolicit { target, options })
}

#[inline]
fn add_bytes(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, rem) = data.as_chunks::<2>();
    for pair in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(*pair)));
    }
    if let Some(&last) = rem.first() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([last, 0])));
    }
    sum
}
