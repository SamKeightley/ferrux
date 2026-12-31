#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation ICMPv4/ICMPv6 packet codec and RFC 1071
//! Internet Checksum implementation.

use ferrux_types::Errno;

/// ICMPv4 Echo Reply message type.
pub const ICMPV4_ECHO_REPLY: u8 = 0;
/// ICMPv4 Echo Request message type.
pub const ICMPV4_ECHO_REQUEST: u8 = 8;
/// IPv6 next-header number for ICMPv6.
pub const IPV6_NEXT_HEADER_ICMPV6: u8 = 58;
/// Size of an ICMPv4 header in bytes.
pub const ICMPV4_HEADER_LEN: usize = 8;

/// Parsed ICMPv4 8-byte header in host byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IcmpV4Header {
    /// ICMP message type.
    pub icmp_type: u8,
    /// ICMP message subtype/code.
    pub code: u8,
    /// RFC 1071 ones'-complement checksum.
    pub checksum: u16,
    /// Type-specific 4-byte field (e.g., Echo identifier and sequence number).
    pub rest: [u8; 4],
}

impl IcmpV4Header {
    /// Parses an ICMPv4 packet, validating minimum length and RFC 1071 checksum.
    ///
    /// Returns [`Errno::Einval`] if `packet` is shorter than 8 bytes or if the
    /// checksum does not verify.
    pub fn parse(packet: &[u8]) -> Result<(Self, &[u8]), Errno> {
        let header_bytes = packet.get(..ICMPV4_HEADER_LEN).ok_or(Errno::Einval)?;
        if !verify_checksum(packet) {
            return Err(Errno::Einval);
        }
        let icmp_type = *header_bytes.first().ok_or(Errno::Einval)?;
        let code = *header_bytes.get(1).ok_or(Errno::Einval)?;
        let c0 = *header_bytes.get(2).ok_or(Errno::Einval)?;
        let c1 = *header_bytes.get(3).ok_or(Errno::Einval)?;
        let rest = [
            *header_bytes.get(4).ok_or(Errno::Einval)?,
            *header_bytes.get(5).ok_or(Errno::Einval)?,
            *header_bytes.get(6).ok_or(Errno::Einval)?,
            *header_bytes.get(7).ok_or(Errno::Einval)?,
        ];
        let payload = packet.get(ICMPV4_HEADER_LEN..).ok_or(Errno::Einval)?;
        Ok((
            Self {
                icmp_type,
                code,
                checksum: u16::from_be_bytes([c0, c1]),
                rest,
            },
            payload,
        ))
    }

    /// Encodes an ICMPv4 Echo Request (type 8, code 0) with computed checksum.
    ///
    /// Returns [`Errno::Enomem`] if `out` is too small.
    pub fn encode_echo_request(
        id: u16,
        seq: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        encode_echo(ICMPV4_ECHO_REQUEST, id, seq, payload, out)
    }

    /// Encodes an ICMPv4 Echo Reply (type 0, code 0) with computed checksum.
    ///
    /// Returns [`Errno::Enomem`] if `out` is too small.
    pub fn encode_echo_reply(
        id: u16,
        seq: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        encode_echo(ICMPV4_ECHO_REPLY, id, seq, payload, out)
    }

    /// Interprets `rest` as big-endian Echo `(identifier, sequence)`.
    #[inline]
    pub const fn echo_fields(&self) -> (u16, u16) {
        let id = u16::from_be_bytes([self.rest[0], self.rest[1]]);
        let seq = u16::from_be_bytes([self.rest[2], self.rest[3]]);
        (id, seq)
    }
}

fn encode_echo(
    icmp_type: u8,
    id: u16,
    seq: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let total_len = ICMPV4_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(Errno::Enomem)?;
    let packet = out.get_mut(..total_len).ok_or(Errno::Enomem)?;

    let id_be = id.to_be_bytes();
    let seq_be = seq.to_be_bytes();
    if let Some(hdr) = packet.get_mut(..ICMPV4_HEADER_LEN) {
        hdr.copy_from_slice(&[icmp_type, 0, 0, 0, id_be[0], id_be[1], seq_be[0], seq_be[1]]);
    }
    if let Some(body) = packet.get_mut(ICMPV4_HEADER_LEN..total_len) {
        body.copy_from_slice(payload);
    }

    let csum = internet_checksum(packet).to_be_bytes();
    if let Some(csum_slot) = packet.get_mut(2..4) {
        csum_slot.copy_from_slice(&csum);
    }
    Ok(total_len)
}

/// Computes the RFC 1071 ones'-complement Internet Checksum over `data`.
///
/// Odd-length slices are padded conceptually with a trailing zero byte.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let sum = add_ones_complement(0, data);
    fold_checksum(sum)
}

/// Returns `true` if `data` contains a valid RFC 1071 checksum.
#[inline]
pub fn verify_checksum(data: &[u8]) -> bool {
    internet_checksum(data) == 0
}

/// Computes the ICMPv6 checksum including the IPv6 pseudo-header (next-header
/// `58`).
pub fn icmpv6_checksum(src: &[u8; 16], dst: &[u8; 16], icmp_packet: &[u8]) -> u16 {
    let mut sum = 0_u32;
    sum = add_ones_complement(sum, src);
    sum = add_ones_complement(sum, dst);
    let len_be = u32::try_from(icmp_packet.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    sum = add_ones_complement(sum, &len_be);
    let next_hdr = [0, 0, 0, IPV6_NEXT_HEADER_ICMPV6];
    sum = add_ones_complement(sum, &next_hdr);
    sum = add_ones_complement(sum, icmp_packet);
    fold_checksum(sum)
}

fn add_ones_complement(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, rem) = data.as_chunks::<2>();
    for pair in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(*pair)));
    }
    if let Some(&last) = rem.first() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([last, 0])));
    }
    sum
}

#[inline]
fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF).wrapping_add(sum >> 16);
    }
    !(sum as u16)
}
