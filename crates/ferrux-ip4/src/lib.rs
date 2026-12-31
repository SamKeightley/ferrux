//! Deterministic, zero-allocation RFC 791 IPv4 packet header codec with
//! RFC 1071 ones'-complement header checksum calculation and verification.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard IPv4 header length without options.
pub const IPV4_MIN_HEADER_LEN: usize = 20;

/// More Fragments (MF) flag bit within the 3-bit `flags` field.
pub const FLAG_MF: u8 = 0b001;
/// Don't Fragment (DF) flag bit within the 3-bit `flags` field.
pub const FLAG_DF: u8 = 0b010;

/// Parsed RFC 791 IPv4 packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ipv4Header {
    /// Differentiated Services Code Point (6 bits, `0..=63`).
    pub dscp: u8,
    /// Explicit Congestion Notification (2 bits, `0..=3`).
    pub ecn: u8,
    /// Total datagram length in bytes (header + options + payload).
    pub total_len: u16,
    /// Datagram identification value.
    pub identification: u16,
    /// Control flags (3 bits, `0..=7`: bit 1 = DF, bit 0 = MF).
    pub flags: u8,
    /// Fragment offset in 8-octet units (13 bits, `0..=8191`).
    pub frag_offset: u16,
    /// Time to live.
    pub ttl: u8,
    /// Upper-layer protocol number (e.g. `6` = TCP, `17` = UDP, `1` = ICMP).
    pub protocol: u8,
    /// Header checksum (big-endian on wire).
    pub checksum: u16,
    /// Source IPv4 address.
    pub src: [u8; 4],
    /// Destination IPv4 address.
    pub dst: [u8; 4],
    /// Header length in bytes (`ihl * 4`, minimum `20`).
    pub ihl_bytes: u8,
}

impl Ipv4Header {
    /// Returns `true` if this packet is a fragment (`MF` bit set or `frag_offset != 0`).
    #[must_use]
    pub const fn is_fragment(&self) -> bool {
        (self.flags & FLAG_MF) != 0 || self.frag_offset != 0
    }
}

/// Computes the RFC 1071 ones'-complement Internet checksum over `hdr`.
#[must_use]
pub fn header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rem) = hdr.as_chunks::<2>();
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

/// Parses an RFC 791 IPv4 packet from `packet`.
///
/// Validates `packet.len() >= 20`, `version == 4`, `ihl >= 5`,
/// `ihl_bytes <= total_len <= packet.len()`, and the RFC 1071 header checksum.
/// Returns `(header, options_slice, payload_slice)` on success.
pub fn parse(packet: &[u8]) -> Result<(Ipv4Header, &[u8], &[u8]), Errno> {
    if packet.len() < IPV4_MIN_HEADER_LEN {
        return Err(Errno::Einval);
    }
    let ver_ihl = packet.first().copied().ok_or(Errno::Einval)?;
    let version = ver_ihl >> 4;
    let ihl = ver_ihl & 0x0f;
    if version != 4 || ihl < 5 {
        return Err(Errno::Einval);
    }
    let ihl_bytes = ihl.saturating_mul(4);
    let ihl_len = usize::from(ihl_bytes);

    let total_len = u16::from_be_bytes(read_array::<2>(packet, 2)?);
    let total_usize = usize::from(total_len);
    if total_usize < ihl_len || total_usize > packet.len() {
        return Err(Errno::Einval);
    }

    let hdr_bytes = packet.get(..ihl_len).ok_or(Errno::Einval)?;
    if header_checksum(hdr_bytes) != 0 {
        return Err(Errno::Einval);
    }

    let dscp_ecn = packet.get(1).copied().ok_or(Errno::Einval)?;
    let dscp = dscp_ecn >> 2;
    let ecn = dscp_ecn & 0b11;

    let identification = u16::from_be_bytes(read_array::<2>(packet, 4)?);
    let flags_frag = u16::from_be_bytes(read_array::<2>(packet, 6)?);
    let flags = (flags_frag >> 13) as u8;
    let frag_offset = flags_frag & 0x1fff;

    let ttl = packet.get(8).copied().ok_or(Errno::Einval)?;
    let protocol = packet.get(9).copied().ok_or(Errno::Einval)?;
    let checksum = u16::from_be_bytes(read_array::<2>(packet, 10)?);
    let src = read_array::<4>(packet, 12)?;
    let dst = read_array::<4>(packet, 16)?;

    let options = packet.get(IPV4_MIN_HEADER_LEN..ihl_len).ok_or(Errno::Einval)?;
    let payload = packet.get(ihl_len..total_usize).ok_or(Errno::Einval)?;

    Ok((
        Ipv4Header {
            dscp,
            ecn,
            total_len,
            identification,
            flags,
            frag_offset,
            ttl,
            protocol,
            checksum,
            src,
            dst,
            ihl_bytes,
        },
        options,
        payload,
    ))
}

/// Encodes a standard 20-byte IPv4 header (with computed `total_len` and header
/// checksum) followed by `payload` into `out`, returning total bytes written.
///
/// Rejects `dscp > 63`, `ecn > 3`, `flags > 7`, `frag_offset > 8191`, or
/// `20 + payload.len() > u16::MAX` with [`Errno::Einval`]. Returns
/// [`Errno::Enomem`] if `out` is too small.
pub fn encode(hdr: &Ipv4Header, payload: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if hdr.dscp > 63 || hdr.ecn > 3 || hdr.flags > 7 || hdr.frag_offset > 8191 {
        return Err(Errno::Einval);
    }
    let total_usize = IPV4_MIN_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(Errno::Einval)?;
    let total_len = u16::try_from(total_usize).map_err(|_| Errno::Einval)?;

    let dst = out.get_mut(..total_usize).ok_or(Errno::Enomem)?;
    if let Some(hdr_dst) = dst.get_mut(..IPV4_MIN_HEADER_LEN) {
        if let Some(b) = hdr_dst.first_mut() {
            *b = 0x45; // version=4, ihl=5 (20 bytes)
        }
        if let Some(b) = hdr_dst.get_mut(1) {
            *b = (hdr.dscp << 2) | (hdr.ecn & 0b11);
        }
        write_slice(hdr_dst, 2, &total_len.to_be_bytes());
        write_slice(hdr_dst, 4, &hdr.identification.to_be_bytes());
        let flags_frag = (u16::from(hdr.flags) << 13) | (hdr.frag_offset & 0x1fff);
        write_slice(hdr_dst, 6, &flags_frag.to_be_bytes());
        if let Some(b) = hdr_dst.get_mut(8) {
            *b = hdr.ttl;
        }
        if let Some(b) = hdr_dst.get_mut(9) {
            *b = hdr.protocol;
        }
        write_slice(hdr_dst, 10, &[0, 0]);
        write_slice(hdr_dst, 12, &hdr.src);
        write_slice(hdr_dst, 16, &hdr.dst);

        let csum = header_checksum(hdr_dst);
        write_slice(hdr_dst, 10, &csum.to_be_bytes());
    }
    if let Some(payload_dst) = dst.get_mut(IPV4_MIN_HEADER_LEN..total_usize) {
        payload_dst.copy_from_slice(payload);
    }
    Ok(total_usize)
}

#[inline]
fn read_array<const N: usize>(buf: &[u8], offset: usize) -> Result<[u8; N], Errno> {
    let end = offset.checked_add(N).ok_or(Errno::Einval)?;
    buf.get(offset..end)
        .ok_or(Errno::Einval)?
        .try_into()
        .map_err(|_| Errno::Einval)
}

#[inline]
fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) {
    if let Some(end) = offset.checked_add(src.len())
        && let Some(target) = dst.get_mut(offset..end)
    {
        target.copy_from_slice(src);
    }
}
