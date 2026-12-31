#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation RFC 768 UDP header codec with IPv4 and IPv6
//! pseudo-header checksum support.

use ferrux_types::Errno;

/// Fixed length of a UDP header in bytes.
pub const UDP_HEADER_LEN: usize = 8;
/// IP protocol / next-header number for UDP.
pub const IP_PROTO_UDP: u8 = 17;

/// Parsed 8-byte RFC 768 UDP header in host byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpHeader {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Total datagram length (header + payload) in bytes.
    pub length: u16,
    /// RFC 768 ones'-complement checksum (`0` indicates disabled for IPv4).
    pub checksum: u16,
}

/// Parses an 8-byte UDP header and borrows its payload slice from `buf`.
///
/// Validates `buf.len() >= 8` and `8 <= header.length <= buf.len()`, returning
/// [`Errno::Einval`] otherwise.
pub fn parse(buf: &[u8]) -> Result<(UdpHeader, &[u8]), Errno> {
    let hdr = buf.get(..UDP_HEADER_LEN).ok_or(Errno::Einval)?;
    let src_port = read_u16_be(hdr, 0)?;
    let dst_port = read_u16_be(hdr, 2)?;
    let length = read_u16_be(hdr, 4)?;
    let checksum = read_u16_be(hdr, 6)?;

    let len_usize = usize::from(length);
    if len_usize < UDP_HEADER_LEN || len_usize > buf.len() {
        return Err(Errno::Einval);
    }

    let payload = buf.get(UDP_HEADER_LEN..len_usize).ok_or(Errno::Einval)?;
    Ok((
        UdpHeader {
            src_port,
            dst_port,
            length,
            checksum,
        },
        payload,
    ))
}

/// Computes the RFC 768 UDP checksum over an IPv4 pseudo-header and
/// `udp_packet`.
///
/// Per RFC 768, a computed checksum of `0x0000` is transmitted as `0xFFFF`.
pub fn checksum_ipv4(src: [u8; 4], dst: [u8; 4], udp_packet: &[u8]) -> u16 {
    let raw = raw_checksum_ipv4(src, dst, udp_packet);
    if raw == 0 { 0xFFFF } else { raw }
}

/// Computes the RFC 2460/8200 UDP checksum over an IPv6 pseudo-header and
/// `udp_packet`.
///
/// Per RFC 8200, a computed checksum of `0x0000` is transmitted as `0xFFFF`.
pub fn checksum_ipv6(src: [u8; 16], dst: [u8; 16], udp_packet: &[u8]) -> u16 {
    let raw = raw_checksum_ipv6(src, dst, udp_packet);
    if raw == 0 { 0xFFFF } else { raw }
}

/// Encodes a complete IPv4 UDP datagram (8-byte header with computed checksum
/// followed by `payload`) into `out`.
///
/// Returns [`Errno::Einval`] if `8 + payload.len() > u16::MAX`, or
/// [`Errno::Enomem`] if `out` is too small.
pub fn encode_ipv4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let total_len = UDP_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(Errno::Einval)?;
    let len_u16 = u16::try_from(total_len).map_err(|_| Errno::Einval)?;
    let packet = out.get_mut(..total_len).ok_or(Errno::Enomem)?;

    if let Some(hdr) = packet.get_mut(..UDP_HEADER_LEN) {
        let sp = src_port.to_be_bytes();
        let dp = dst_port.to_be_bytes();
        let lb = len_u16.to_be_bytes();
        hdr.copy_from_slice(&[sp[0], sp[1], dp[0], dp[1], lb[0], lb[1], 0, 0]);
    }
    if let Some(body) = packet.get_mut(UDP_HEADER_LEN..total_len) {
        body.copy_from_slice(payload);
    }

    let csum = checksum_ipv4(src_ip, dst_ip, packet).to_be_bytes();
    if let Some(slot) = packet.get_mut(6..8) {
        slot.copy_from_slice(&csum);
    }
    Ok(total_len)
}

/// Verifies an IPv4 UDP datagram checksum.
///
/// Per RFC 768, a checksum field of `0x0000` means checksum verification is
/// disabled and returns `true` for any well-sized packet (`>= 8` bytes).
pub fn verify_ipv4(src_ip: [u8; 4], dst_ip: [u8; 4], udp_packet: &[u8]) -> bool {
    let Ok(csum) = read_u16_be(udp_packet, 6) else {
        return false;
    };
    if csum == 0 {
        return true;
    }
    raw_checksum_ipv4(src_ip, dst_ip, udp_packet) == 0
}

fn raw_checksum_ipv4(src: [u8; 4], dst: [u8; 4], udp_packet: &[u8]) -> u16 {
    let mut sum = 0_u32;
    sum = add_ones_complement(sum, &src);
    sum = add_ones_complement(sum, &dst);
    let len_be = u16::try_from(udp_packet.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    sum = add_ones_complement(sum, &[0, IP_PROTO_UDP, len_be[0], len_be[1]]);
    sum = add_ones_complement(sum, udp_packet);
    fold_checksum(sum)
}

fn raw_checksum_ipv6(src: [u8; 16], dst: [u8; 16], udp_packet: &[u8]) -> u16 {
    let mut sum = 0_u32;
    sum = add_ones_complement(sum, &src);
    sum = add_ones_complement(sum, &dst);
    let len_be = u32::try_from(udp_packet.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    sum = add_ones_complement(sum, &len_be);
    sum = add_ones_complement(sum, &[0, 0, 0, IP_PROTO_UDP]);
    sum = add_ones_complement(sum, udp_packet);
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

#[inline]
fn read_u16_be(buf: &[u8], offset: usize) -> Result<u16, Errno> {
    let hi = *buf.get(offset).ok_or(Errno::Einval)?;
    let lo = *buf.get(offset.saturating_add(1)).ok_or(Errno::Einval)?;
    Ok(u16::from_be_bytes([hi, lo]))
}
