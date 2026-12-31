//! Deterministic, zero-allocation RFC 2236 IGMPv2 and basic RFC 3376 IGMPv3
//! header codec (big-endian network order, RFC 1071 ones'-complement checksum).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed length of an IGMPv2 message (and IGMPv3 report header) in bytes.
pub const IGMPV2_LEN: usize = 8;
/// Membership Query message type.
pub const TYPE_MEMBERSHIP_QUERY: u8 = 0x11;
/// IGMPv2 Membership Report message type.
pub const TYPE_V2_REPORT: u8 = 0x16;
/// IGMPv2 Leave Group message type.
pub const TYPE_LEAVE_GROUP: u8 = 0x17;
/// IGMPv3 Membership Report message type.
pub const TYPE_V3_REPORT: u8 = 0x22;

/// Parsed RFC 2236 IGMPv2 message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Igmpv2Message {
    /// IGMP message type.
    pub msg_type: u8,
    /// Maximum response time code (in 1/10 second units for queries).
    pub max_resp_code: u8,
    /// RFC 1071 ones'-complement checksum (big-endian on wire).
    pub checksum: u16,
    /// Multicast group address (`0.0.0.0` for General Queries).
    pub group_addr: [u8; 4],
}

/// Borrowed RFC 3376 IGMPv3 group record descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Igmpv3Record<'a> {
    /// Record type code.
    pub record_type: u8,
    /// Auxiliary data length in 32-bit words.
    pub aux_data_len_words: u8,
    /// Number of IPv4 source addresses in `sources`.
    pub num_sources: u16,
    /// Multicast group address.
    pub multicast_addr: [u8; 4],
    /// Borrowed source address bytes (`num_sources * 4` bytes).
    pub sources: &'a [u8],
}

/// Computes the RFC 1071 ones'-complement checksum over `msg`.
#[must_use]
pub fn checksum(msg: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rem) = msg.as_chunks::<2>();
    for pair in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(*pair)));
    }
    if let Some(&last) = rem.first() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([last, 0])));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    !(sum as u16)
}

/// Parses an 8-byte RFC 2236 IGMPv2 message from `buf` and validates its checksum.
///
/// Rejects buffers shorter than 8 bytes or invalid checksums with [`Errno::Einval`].
pub fn parse_v2(buf: &[u8]) -> Result<Igmpv2Message, Errno> {
    let msg = buf.get(..IGMPV2_LEN).ok_or(Errno::Einval)?;
    if checksum(msg) != 0 {
        return Err(Errno::Einval);
    }
    let msg_type = msg.first().copied().ok_or(Errno::Einval)?;
    let max_resp_code = msg.get(1).copied().ok_or(Errno::Einval)?;
    let csum_bytes: [u8; 2] = msg
        .get(2..4)
        .ok_or(Errno::Einval)?
        .try_into()
        .map_err(|_| Errno::Einval)?;
    let group_addr: [u8; 4] = msg
        .get(4..8)
        .ok_or(Errno::Einval)?
        .try_into()
        .map_err(|_| Errno::Einval)?;
    Ok(Igmpv2Message {
        msg_type,
        max_resp_code,
        checksum: u16::from_be_bytes(csum_bytes),
        group_addr,
    })
}

/// Encodes an 8-byte RFC 2236 IGMPv2 message with its computed checksum into `out`,
/// returning `8`.
///
/// Returns [`Errno::Enomem`] if `out.len() < 8`.
pub fn encode_v2(
    msg_type: u8,
    max_resp_code: u8,
    group_addr: [u8; 4],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let dst = out.get_mut(..IGMPV2_LEN).ok_or(Errno::Enomem)?;
    if let Some(b) = dst.first_mut() {
        *b = msg_type;
    }
    if let Some(b) = dst.get_mut(1) {
        *b = max_resp_code;
    }
    if let Some(s) = dst.get_mut(2..4) {
        s.copy_from_slice(&[0, 0]);
    }
    if let Some(s) = dst.get_mut(4..8) {
        s.copy_from_slice(&group_addr);
    }
    let csum = checksum(dst);
    if let Some(s) = dst.get_mut(2..4) {
        s.copy_from_slice(&csum.to_be_bytes());
    }
    Ok(IGMPV2_LEN)
}

/// Returns `true` if `addr` is in the IPv4 multicast range `224.0.0.0/4`.
#[must_use]
pub const fn is_multicast_ipv4(addr: [u8; 4]) -> bool {
    (addr[0] & 0xf0) == 0xe0
}

/// Parses an RFC 3376 IGMPv3 Membership Report header from `buf`.
///
/// Validates `buf.len() >= 8`, `buf[0] == 0x22` ([`TYPE_V3_REPORT`]), and the
/// RFC 1071 checksum across the full message `buf`. Returns
/// `(num_records, records_slice)` on success.
pub fn parse_v3_report_header(buf: &[u8]) -> Result<(u16, &[u8]), Errno> {
    if buf.len() < IGMPV2_LEN {
        return Err(Errno::Einval);
    }
    if buf.first().copied() != Some(TYPE_V3_REPORT) {
        return Err(Errno::Einval);
    }
    if checksum(buf) != 0 {
        return Err(Errno::Einval);
    }
    let num_bytes: [u8; 2] = buf
        .get(6..8)
        .ok_or(Errno::Einval)?
        .try_into()
        .map_err(|_| Errno::Einval)?;
    let num_records = u16::from_be_bytes(num_bytes);
    let records = buf.get(IGMPV2_LEN..).ok_or(Errno::Einval)?;
    Ok((num_records, records))
}
