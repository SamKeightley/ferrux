#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Minimal deterministic `#![no_std]`, `#![forbid(unsafe_code)]` TCP/IP protocol stack core.
//!
//! Provides bounded, zero-heap, Sans-IO protocol primitives for:
//! - Ethernet II header parsing and encoding
//! - ARP packet framing and fixed-capacity deterministic cache
//! - IPv4 header parsing, encoding, and RFC 1071 checksums
//! - ICMP Echo request/reply handling
//! - UDP datagram framing with pseudo-header checksums
//! - Minimal TCP header framing and handshake/data/close state machine
//! - Deterministic `hash_state` and `verify_invariants` hooks

use ferrux::checksum::{csum_fold, csum_partial, ip_compute_csum};
use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

/// Ethernet II header size in bytes.
pub const ETH_HDR_LEN: usize = 14;
/// EtherType: IPv4.
pub const ETH_TYPE_IPV4: u16 = 0x0800;
/// EtherType: ARP.
pub const ETH_TYPE_ARP: u16 = 0x0806;

/// ARP packet size for Ethernet/IPv4 in bytes.
pub const ARP_PACKET_LEN: usize = 28;
/// ARP hardware type: Ethernet.
pub const ARP_HTYPE_ETHERNET: u16 = 1;
/// ARP protocol type: IPv4.
pub const ARP_PTYPE_IPV4: u16 = 0x0800;
/// ARP hardware address length: Ethernet MAC (6 bytes).
pub const ARP_HLEN_ETHERNET: u8 = 6;
/// ARP protocol address length: IPv4 (4 bytes).
pub const ARP_PLEN_IPV4: u8 = 4;
/// ARP operation: request.
pub const ARP_OP_REQUEST: u16 = 1;
/// ARP operation: reply.
pub const ARP_OP_REPLY: u16 = 2;

/// IPv4 version number.
pub const IPV4_VERSION: u8 = 4;
/// Minimum IPv4 header length in bytes (IHL = 5).
pub const IPV4_MIN_HDR_LEN: usize = 20;
/// IPv4 More Fragments (MF) flag bit in `flags_frag`.
pub const IPV4_FLAG_MF: u16 = 0x2000;
/// IPv4 fragment offset bitmask (bits 12..0) in `flags_frag`.
pub const IPV4_FRAG_OFFSET_MASK: u16 = 0x1fff;
/// IP protocol number: ICMP.
pub const IP_PROTO_ICMP: u8 = 1;
/// IP protocol number: TCP.
pub const IP_PROTO_TCP: u8 = 6;
/// IP protocol number: UDP.
pub const IP_PROTO_UDP: u8 = 17;

/// ICMP header length in bytes (type, code, checksum, id, seq).
pub const ICMP_HDR_LEN: usize = 8;
/// ICMP type: Echo Reply.
pub const ICMP_ECHO_REPLY: u8 = 0;
/// ICMP type: Echo Request.
pub const ICMP_ECHO_REQUEST: u8 = 8;

/// UDP header length in bytes.
pub const UDP_HDR_LEN: usize = 8;

/// Minimum TCP header length in bytes (data offset = 5).
pub const TCP_MIN_HDR_LEN: usize = 20;
/// TCP control flag: FIN.
pub const TCP_FIN: u8 = 0x01;
/// TCP control flag: SYN.
pub const TCP_SYN: u8 = 0x02;
/// TCP control flag: RST.
pub const TCP_RST: u8 = 0x04;
/// TCP control flag: PSH.
pub const TCP_PSH: u8 = 0x08;
/// TCP control flag: ACK.
pub const TCP_ACK: u8 = 0x10;

/// Errors returned by protocol parsing, encoding, and state-machine operations.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum TcpIpError {
    /// Input buffer is shorter than the required header or declared length.
    Truncated,
    /// Output buffer is too small for the encoded packet.
    BufferTooSmall,
    /// Unsupported or unexpected EtherType.
    InvalidEtherType,
    /// Unsupported IP version (expected IPv4).
    InvalidVersion,
    /// Invalid IPv4 IHL or TCP data offset.
    InvalidHeaderLength,
    /// Declared packet length is inconsistent with header or buffer bounds.
    InvalidLength,
    /// Header or payload checksum verification failed.
    InvalidChecksum,
    /// Unsupported ARP hardware/protocol type or operation.
    UnsupportedArp,
    /// Unsupported ICMP type.
    UnsupportedIcmp,
    /// Unsupported IP protocol number.
    InvalidProtocol,
    /// TCP state transition is not permitted in the current state.
    InvalidState,
    /// Receive buffer does not have enough capacity for the payload.
    BufferFull,
    /// Arithmetic overflow or invalid numeric conversion.
    Overflow,
}

impl From<TcpIpError> for Errno {
    fn from(err: TcpIpError) -> Self {
        match err {
            TcpIpError::BufferTooSmall | TcpIpError::BufferFull => Self::Enospc,
            TcpIpError::Overflow => Self::Eoverflow,
            TcpIpError::InvalidState => Self::Eagain,
            TcpIpError::Truncated
            | TcpIpError::InvalidEtherType
            | TcpIpError::InvalidVersion
            | TcpIpError::InvalidHeaderLength
            | TcpIpError::InvalidLength
            | TcpIpError::InvalidChecksum
            | TcpIpError::UnsupportedArp
            | TcpIpError::UnsupportedIcmp
            | TcpIpError::InvalidProtocol => Self::Einval,
        }
    }
}

/// 48-bit IEEE 802 MAC address.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// All-zero MAC address (`00:00:00:00:00:00`).
    pub const ZERO: Self = Self([0; 6]);
    /// Broadcast MAC address (`ff:ff:ff:ff:ff:ff`).
    pub const BROADCAST: Self = Self([0xff; 6]);

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    #[must_use]
    pub fn is_broadcast(self) -> bool {
        self == Self::BROADCAST
    }

    #[must_use]
    pub fn is_zero(self) -> bool {
        self == Self::ZERO
    }

    #[must_use]
    pub const fn is_multicast(self) -> bool {
        (self.0[0] & 0x01) != 0
    }
}

/// 32-bit IPv4 address stored in network byte order octets.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ipv4Addr(pub [u8; 4]);

impl Ipv4Addr {
    /// Unspecified address (`0.0.0.0`).
    pub const UNSPECIFIED: Self = Self([0; 4]);
    /// Limited broadcast address (`255.255.255.255`).
    pub const BROADCAST: Self = Self([255; 4]);
    /// Loopback address (`127.0.0.1`).
    pub const LOOPBACK: Self = Self([127, 0, 0, 1]);

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 4] {
        &self.0
    }

    #[must_use]
    pub const fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    #[must_use]
    pub const fn from_u32(val: u32) -> Self {
        Self(val.to_be_bytes())
    }

    #[must_use]
    pub fn is_broadcast(self) -> bool {
        self == Self::BROADCAST
    }

    #[must_use]
    pub const fn is_multicast(self) -> bool {
        (self.0[0] & 0xf0) == 0xe0
    }
}

// ---------------------------------------------------------------------------
// Slice helpers (zero indexing/slicing panics)
// ---------------------------------------------------------------------------

fn read_u16_be(buf: &[u8], offset: usize) -> Result<u16, TcpIpError> {
    let end = offset.checked_add(2).ok_or(TcpIpError::Overflow)?;
    let slice = buf.get(offset..end).ok_or(TcpIpError::Truncated)?;
    let b0 = *slice.first().ok_or(TcpIpError::Truncated)?;
    let b1 = *slice.get(1).ok_or(TcpIpError::Truncated)?;
    Ok(u16::from_be_bytes([b0, b1]))
}

fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, TcpIpError> {
    let end = offset.checked_add(4).ok_or(TcpIpError::Overflow)?;
    let slice = buf.get(offset..end).ok_or(TcpIpError::Truncated)?;
    let b0 = *slice.first().ok_or(TcpIpError::Truncated)?;
    let b1 = *slice.get(1).ok_or(TcpIpError::Truncated)?;
    let b2 = *slice.get(2).ok_or(TcpIpError::Truncated)?;
    let b3 = *slice.get(3).ok_or(TcpIpError::Truncated)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn read_mac(buf: &[u8], offset: usize) -> Result<MacAddr, TcpIpError> {
    let end = offset.checked_add(6).ok_or(TcpIpError::Overflow)?;
    let slice = buf.get(offset..end).ok_or(TcpIpError::Truncated)?;
    let mut out = [0u8; 6];
    out.copy_from_slice(slice);
    Ok(MacAddr(out))
}

fn read_ipv4(buf: &[u8], offset: usize) -> Result<Ipv4Addr, TcpIpError> {
    let end = offset.checked_add(4).ok_or(TcpIpError::Overflow)?;
    let slice = buf.get(offset..end).ok_or(TcpIpError::Truncated)?;
    let mut out = [0u8; 4];
    out.copy_from_slice(slice);
    Ok(Ipv4Addr(out))
}

fn write_bytes(out: &mut [u8], offset: usize, src: &[u8]) -> Result<(), TcpIpError> {
    let end = offset.checked_add(src.len()).ok_or(TcpIpError::Overflow)?;
    let dst = out.get_mut(offset..end).ok_or(TcpIpError::BufferTooSmall)?;
    dst.copy_from_slice(src);
    Ok(())
}

// ---------------------------------------------------------------------------
// RFC 1071 Internet Checksum (backed by `ferrux::checksum`)
// ---------------------------------------------------------------------------

/// Computes the RFC 1071 one's-complement internet checksum over `data` using [`ferrux::checksum`].
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    u16::from_be_bytes(ip_compute_csum(data).to_le_bytes())
}

/// Computes the transport-layer checksum with an IPv4 pseudo-header (UDP/TCP) using [`ferrux::checksum`].
#[must_use]
pub fn pseudo_header_checksum(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    segment_len: u16,
    segment: &[u8],
) -> u16 {
    let [s0, s1, s2, s3] = *src.as_bytes();
    let [d0, d1, d2, d3] = *dst.as_bytes();
    let [l0, l1] = segment_len.to_be_bytes();
    let pseudo = [s0, s1, s2, s3, d0, d1, d2, d3, 0, proto, l0, l1];
    let sum = csum_partial(segment, csum_partial(&pseudo, 0));
    u16::from_be_bytes(csum_fold(sum).to_le_bytes())
}

// ---------------------------------------------------------------------------
// Ethernet II
// ---------------------------------------------------------------------------

/// Parsed Ethernet II frame header.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct EthHeader {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub ethertype: u16,
}

impl EthHeader {
    /// Parses an Ethernet II header from `buf`, returning `(header, payload)`.
    pub fn parse(buf: &[u8]) -> Result<(Self, &[u8]), TcpIpError> {
        if buf.len() < ETH_HDR_LEN {
            return Err(TcpIpError::Truncated);
        }
        let dst = read_mac(buf, 0)?;
        let src = read_mac(buf, 6)?;
        let ethertype = read_u16_be(buf, 12)?;
        let payload = buf.get(ETH_HDR_LEN..).ok_or(TcpIpError::Truncated)?;
        Ok((
            Self {
                dst,
                src,
                ethertype,
            },
            payload,
        ))
    }

    /// Encodes the Ethernet II header into `out`, returning bytes written (`14`).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, TcpIpError> {
        if out.len() < ETH_HDR_LEN {
            return Err(TcpIpError::BufferTooSmall);
        }
        write_bytes(out, 0, self.dst.as_bytes())?;
        write_bytes(out, 6, self.src.as_bytes())?;
        write_bytes(out, 12, &self.ethertype.to_be_bytes())?;
        Ok(ETH_HDR_LEN)
    }
}

// ---------------------------------------------------------------------------
// ARP Packet & Deterministic Cache
// ---------------------------------------------------------------------------

/// Ethernet/IPv4 ARP packet.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ArpPacket {
    pub operation: u16,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

impl ArpPacket {
    /// Parses an Ethernet/IPv4 ARP packet from `buf`.
    pub fn parse(buf: &[u8]) -> Result<Self, TcpIpError> {
        if buf.len() < ARP_PACKET_LEN {
            return Err(TcpIpError::Truncated);
        }
        let htype = read_u16_be(buf, 0)?;
        let ptype = read_u16_be(buf, 2)?;
        let hlen = *buf.get(4).ok_or(TcpIpError::Truncated)?;
        let plen = *buf.get(5).ok_or(TcpIpError::Truncated)?;
        let operation = read_u16_be(buf, 6)?;

        if htype != ARP_HTYPE_ETHERNET
            || ptype != ARP_PTYPE_IPV4
            || hlen != ARP_HLEN_ETHERNET
            || plen != ARP_PLEN_IPV4
        {
            return Err(TcpIpError::UnsupportedArp);
        }
        if operation != ARP_OP_REQUEST && operation != ARP_OP_REPLY {
            return Err(TcpIpError::UnsupportedArp);
        }

        let sender_mac = read_mac(buf, 8)?;
        let sender_ip = read_ipv4(buf, 14)?;
        let target_mac = read_mac(buf, 18)?;
        let target_ip = read_ipv4(buf, 24)?;

        if sender_mac.is_zero() || sender_mac.is_broadcast() || sender_mac.is_multicast() {
            return Err(TcpIpError::UnsupportedArp);
        }
        if sender_ip == Ipv4Addr::UNSPECIFIED
            || sender_ip.is_broadcast()
            || sender_ip.is_multicast()
        {
            return Err(TcpIpError::UnsupportedArp);
        }
        if target_ip == Ipv4Addr::UNSPECIFIED
            || target_ip.is_broadcast()
            || target_ip.is_multicast()
        {
            return Err(TcpIpError::UnsupportedArp);
        }

        Ok(Self {
            operation,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        })
    }

    /// Encodes the ARP packet into `out`, returning bytes written (`28`).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, TcpIpError> {
        if out.len() < ARP_PACKET_LEN {
            return Err(TcpIpError::BufferTooSmall);
        }
        write_bytes(out, 0, &ARP_HTYPE_ETHERNET.to_be_bytes())?;
        write_bytes(out, 2, &ARP_PTYPE_IPV4.to_be_bytes())?;
        write_bytes(out, 4, &[ARP_HLEN_ETHERNET, ARP_PLEN_IPV4])?;
        write_bytes(out, 6, &self.operation.to_be_bytes())?;
        write_bytes(out, 8, self.sender_mac.as_bytes())?;
        write_bytes(out, 14, self.sender_ip.as_bytes())?;
        write_bytes(out, 18, self.target_mac.as_bytes())?;
        write_bytes(out, 24, self.target_ip.as_bytes())?;
        Ok(ARP_PACKET_LEN)
    }
}

/// Entry stored inside [`ArpCache`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub updated_at: LogicalTick,
}

/// Fixed-capacity deterministic ARP cache with oldest-entry eviction.
#[derive(Debug, Clone)]
pub struct ArpCache<const N: usize> {
    entries: [Option<ArpEntry>; N],
    len: usize,
}

impl<const N: usize> Default for ArpCache<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ArpCache<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; N],
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Inserts or updates `(ip, mac)` stamped with `now`.
    /// When full, evicts the entry with the smallest `updated_at` (lowest index breaks ties).
    pub fn insert(
        &mut self,
        ip: Ipv4Addr,
        mac: MacAddr,
        now: LogicalTick,
    ) -> Result<(), TcpIpError> {
        if N == 0 {
            return Err(TcpIpError::BufferFull);
        }
        // Update existing mapping in place.
        for slot in &mut self.entries {
            if let Some(entry) = slot
                && entry.ip == ip
            {
                entry.mac = mac;
                entry.updated_at = now;
                return Ok(());
            }
        }
        // Fill first vacant slot.
        for slot in &mut self.entries {
            if slot.is_none() {
                *slot = Some(ArpEntry {
                    ip,
                    mac,
                    updated_at: now,
                });
                self.len = self.len.saturating_add(1);
                return Ok(());
            }
        }
        // Evict oldest entry deterministically.
        let mut oldest_idx = 0usize;
        let mut oldest_tick = u64::MAX;
        for (idx, slot) in self.entries.iter().enumerate() {
            if let Some(entry) = slot
                && entry.updated_at.0 < oldest_tick
            {
                oldest_tick = entry.updated_at.0;
                oldest_idx = idx;
            }
        }
        if let Some(slot) = self.entries.get_mut(oldest_idx) {
            *slot = Some(ArpEntry {
                ip,
                mac,
                updated_at: now,
            });
            Ok(())
        } else {
            Err(TcpIpError::BufferFull)
        }
    }

    #[must_use]
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<MacAddr> {
        for slot in &self.entries {
            if let Some(entry) = slot
                && entry.ip == ip
            {
                return Some(entry.mac);
            }
        }
        None
    }

    pub fn remove(&mut self, ip: Ipv4Addr) -> bool {
        for slot in &mut self.entries {
            if let Some(entry) = slot
                && entry.ip == ip
            {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return true;
            }
        }
        false
    }

    /// Removes all entries with `updated_at < cutoff`, returning the count removed.
    pub fn prune_older_than(&mut self, cutoff: LogicalTick) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.entries {
            if let Some(entry) = slot
                && entry.updated_at < cutoff
            {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    /// Verifies cache invariants: accurate `len` and no duplicate IPv4 keys.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut actual_len = 0usize;
        for (i, slot_i) in self.entries.iter().enumerate() {
            if let Some(entry_i) = slot_i {
                actual_len = actual_len.saturating_add(1);
                for slot_j in self.entries.iter().skip(i.saturating_add(1)) {
                    if let Some(entry_j) = slot_j
                        && entry_i.ip == entry_j.ip
                    {
                        return Err(Errno::Eexist);
                    }
                }
            }
        }
        if actual_len != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the canonical ARP cache state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        for slot in &self.entries {
            match slot {
                Some(entry) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_bytes(entry.ip.as_bytes());
                    hasher.write_bytes(entry.mac.as_bytes());
                    hasher.write_u64(entry.updated_at.0);
                }
                None => hasher.write_bytes(&[0]),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// IPv4 Header
// ---------------------------------------------------------------------------

/// Parsed IPv4 header (minimum 20 bytes; options preserved via payload offset).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    pub version: u8,
    pub ihl: u8,
    pub dscp_ecn: u8,
    pub total_len: u16,
    pub identification: u16,
    pub flags_frag: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

impl Ipv4Header {
    /// Builds a standard 20-byte IPv4 header with a computed checksum.
    pub fn new(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: u8,
        payload_len: usize,
        identification: u16,
        ttl: u8,
    ) -> Result<Self, TcpIpError> {
        let total = IPV4_MIN_HDR_LEN
            .checked_add(payload_len)
            .ok_or(TcpIpError::Overflow)?;
        let total_len = u16::try_from(total).map_err(|_| TcpIpError::InvalidLength)?;
        let mut hdr = Self {
            version: IPV4_VERSION,
            ihl: 5,
            dscp_ecn: 0,
            total_len,
            identification,
            flags_frag: 0,
            ttl,
            protocol,
            checksum: 0,
            src,
            dst,
        };
        let mut raw = [0u8; IPV4_MIN_HDR_LEN];
        hdr.encode_raw(&mut raw, false)?;
        hdr.checksum = internet_checksum(&raw);
        Ok(hdr)
    }

    #[must_use]
    pub const fn header_len(&self) -> usize {
        (self.ihl as usize).saturating_mul(4)
    }

    /// Returns `true` if the IPv4 MF flag or a non-zero fragment offset is set.
    #[must_use]
    pub const fn is_fragmented(&self) -> bool {
        (self.flags_frag & (IPV4_FLAG_MF | IPV4_FRAG_OFFSET_MASK)) != 0
    }

    /// Parses and validates an IPv4 header and returns `(header, payload)`.
    pub fn parse(buf: &[u8]) -> Result<(Self, &[u8]), TcpIpError> {
        if buf.len() < IPV4_MIN_HDR_LEN {
            return Err(TcpIpError::Truncated);
        }
        let ver_ihl = *buf.first().ok_or(TcpIpError::Truncated)?;
        let version = ver_ihl >> 4;
        let ihl = ver_ihl & 0x0f;
        if version != IPV4_VERSION {
            return Err(TcpIpError::InvalidVersion);
        }
        let hdr_len = (ihl as usize).saturating_mul(4);
        if hdr_len < IPV4_MIN_HDR_LEN || buf.len() < hdr_len {
            return Err(TcpIpError::InvalidHeaderLength);
        }
        let dscp_ecn = *buf.get(1).ok_or(TcpIpError::Truncated)?;
        let total_len = read_u16_be(buf, 2)?;
        let total_usize = usize::from(total_len);
        if total_usize < hdr_len || total_usize > buf.len() {
            return Err(TcpIpError::InvalidLength);
        }
        let hdr_bytes = buf.get(..hdr_len).ok_or(TcpIpError::Truncated)?;
        if internet_checksum(hdr_bytes) != 0 {
            return Err(TcpIpError::InvalidChecksum);
        }
        let identification = read_u16_be(buf, 4)?;
        let flags_frag = read_u16_be(buf, 6)?;
        let ttl = *buf.get(8).ok_or(TcpIpError::Truncated)?;
        let protocol = *buf.get(9).ok_or(TcpIpError::Truncated)?;
        let checksum = read_u16_be(buf, 10)?;
        let src = read_ipv4(buf, 12)?;
        let dst = read_ipv4(buf, 16)?;
        let payload = buf.get(hdr_len..total_usize).ok_or(TcpIpError::Truncated)?;

        Ok((
            Self {
                version,
                ihl,
                dscp_ecn,
                total_len,
                identification,
                flags_frag,
                ttl,
                protocol,
                checksum,
                src,
                dst,
            },
            payload,
        ))
    }

    fn encode_raw(&self, out: &mut [u8], with_checksum: bool) -> Result<usize, TcpIpError> {
        if out.len() < IPV4_MIN_HDR_LEN {
            return Err(TcpIpError::BufferTooSmall);
        }
        // `encode` always emits a 20-byte header with no options (`ihl = 5`).
        let ver_ihl = (IPV4_VERSION << 4) | 5u8;
        write_bytes(out, 0, &[ver_ihl, self.dscp_ecn])?;
        write_bytes(out, 2, &self.total_len.to_be_bytes())?;
        write_bytes(out, 4, &self.identification.to_be_bytes())?;
        write_bytes(out, 6, &self.flags_frag.to_be_bytes())?;
        write_bytes(out, 8, &[self.ttl, self.protocol])?;
        let csum = if with_checksum { self.checksum } else { 0 };
        write_bytes(out, 10, &csum.to_be_bytes())?;
        write_bytes(out, 12, self.src.as_bytes())?;
        write_bytes(out, 16, self.dst.as_bytes())?;
        Ok(IPV4_MIN_HDR_LEN)
    }

    /// Encodes a 20-byte IPv4 header with a freshly computed header checksum.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, TcpIpError> {
        let len = self.encode_raw(out, false)?;
        let hdr_slice = out.get(..len).ok_or(TcpIpError::BufferTooSmall)?;
        let csum = internet_checksum(hdr_slice);
        write_bytes(out, 10, &csum.to_be_bytes())?;
        Ok(len)
    }
}

// ---------------------------------------------------------------------------
// ICMP Echo
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// UDP Datagrams
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// TCP Header & Minimal State Machine
// ---------------------------------------------------------------------------

/// Parsed TCP header (20 bytes without options).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
}

impl TcpHeader {
    /// Creates a standard 20-byte TCP header.
    #[must_use]
    pub const fn new(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
    ) -> Self {
        Self {
            src_port,
            dst_port,
            seq,
            ack,
            data_offset: 5,
            flags,
            window,
            checksum: 0,
            urgent_ptr: 0,
        }
    }

    #[must_use]
    pub const fn has_flag(&self, flag: u8) -> bool {
        (self.flags & flag) != 0
    }

    /// Parses and validates a TCP segment from `buf`.
    pub fn parse(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        buf: &[u8],
    ) -> Result<(Self, &[u8]), TcpIpError> {
        if buf.len() < TCP_MIN_HDR_LEN {
            return Err(TcpIpError::Truncated);
        }
        let seg_len = u16::try_from(buf.len()).map_err(|_| TcpIpError::InvalidLength)?;
        if pseudo_header_checksum(src_ip, dst_ip, IP_PROTO_TCP, seg_len, buf) != 0 {
            return Err(TcpIpError::InvalidChecksum);
        }
        let src_port = read_u16_be(buf, 0)?;
        let dst_port = read_u16_be(buf, 2)?;
        let seq = read_u32_be(buf, 4)?;
        let ack = read_u32_be(buf, 8)?;
        let offset_byte = *buf.get(12).ok_or(TcpIpError::Truncated)?;
        let data_offset = offset_byte >> 4;
        let hdr_len = (data_offset as usize).saturating_mul(4);
        if hdr_len < TCP_MIN_HDR_LEN || hdr_len > buf.len() {
            return Err(TcpIpError::InvalidHeaderLength);
        }
        let flags = *buf.get(13).ok_or(TcpIpError::Truncated)?;
        let window = read_u16_be(buf, 14)?;
        let checksum = read_u16_be(buf, 16)?;
        let urgent_ptr = read_u16_be(buf, 18)?;
        let payload = buf.get(hdr_len..).ok_or(TcpIpError::Truncated)?;
        Ok((
            Self {
                src_port,
                dst_port,
                seq,
                ack,
                data_offset,
                flags,
                window,
                checksum,
                urgent_ptr,
            },
            payload,
        ))
    }

    /// Encodes the 20-byte TCP header and `payload` into `out` with a valid checksum.
    pub fn encode(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, TcpIpError> {
        let total = TCP_MIN_HDR_LEN
            .checked_add(payload.len())
            .ok_or(TcpIpError::Overflow)?;
        let seg_len = u16::try_from(total).map_err(|_| TcpIpError::InvalidLength)?;
        if out.len() < total {
            return Err(TcpIpError::BufferTooSmall);
        }
        write_bytes(out, 0, &self.src_port.to_be_bytes())?;
        write_bytes(out, 2, &self.dst_port.to_be_bytes())?;
        write_bytes(out, 4, &self.seq.to_be_bytes())?;
        write_bytes(out, 8, &self.ack.to_be_bytes())?;
        write_bytes(out, 12, &[5u8 << 4, self.flags])?;
        write_bytes(out, 14, &self.window.to_be_bytes())?;
        write_bytes(out, 16, &[0, 0])?;
        write_bytes(out, 18, &self.urgent_ptr.to_be_bytes())?;
        write_bytes(out, TCP_MIN_HDR_LEN, payload)?;
        let segment = out.get(..total).ok_or(TcpIpError::BufferTooSmall)?;
        let csum = pseudo_header_checksum(src_ip, dst_ip, IP_PROTO_TCP, seg_len, segment);
        write_bytes(out, 16, &csum.to_be_bytes())?;
        Ok(total)
    }
}

/// RFC 9293 TCP connection states.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TcpState {
    Closed = 0,
    Listen = 1,
    SynSent = 2,
    SynReceived = 3,
    Established = 4,
    FinWait1 = 5,
    FinWait2 = 6,
    CloseWait = 7,
    Closing = 8,
    LastAck = 9,
    TimeWait = 10,
}

/// Minimal deterministic single-connection TCP endpoint with bounded RX storage.
#[derive(Debug, Clone)]
pub struct TcpEndpoint<const RX_CAP: usize> {
    pub state: TcpState,
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub iss: u32,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub window: u16,
    pub last_tick: LogicalTick,
    rx_buf: [u8; RX_CAP],
    rx_len: usize,
}

impl<const RX_CAP: usize> TcpEndpoint<RX_CAP> {
    /// Creates a new endpoint in `Closed` state.
    #[must_use]
    pub const fn new(local_ip: Ipv4Addr, iss: u32) -> Self {
        let win = if RX_CAP > u16::MAX as usize {
            u16::MAX
        } else {
            RX_CAP as u16
        };
        Self {
            state: TcpState::Closed,
            local_ip,
            local_port: 0,
            remote_ip: Ipv4Addr::UNSPECIFIED,
            remote_port: 0,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            rcv_nxt: 0,
            window: win,
            last_tick: LogicalTick(0),
            rx_buf: [0; RX_CAP],
            rx_len: 0,
        }
    }

    #[must_use]
    pub const fn rx_len(&self) -> usize {
        self.rx_len
    }

    /// Places the endpoint in passive `Listen` state on `port`.
    pub fn listen(&mut self, port: u16, now: LogicalTick) -> Result<(), TcpIpError> {
        if self.state != TcpState::Closed {
            return Err(TcpIpError::InvalidState);
        }
        self.state = TcpState::Listen;
        self.local_port = port;
        self.remote_ip = Ipv4Addr::UNSPECIFIED;
        self.remote_port = 0;
        self.snd_una = self.iss;
        self.snd_nxt = self.iss;
        self.rcv_nxt = 0;
        self.rx_len = 0;
        self.last_tick = now;
        Ok(())
    }

    /// Initiates an active open toward `(remote_ip, remote_port)`, returning the `SYN` header.
    pub fn connect(
        &mut self,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        now: LogicalTick,
    ) -> Result<TcpHeader, TcpIpError> {
        if self.state != TcpState::Closed {
            return Err(TcpIpError::InvalidState);
        }
        self.local_port = local_port;
        self.remote_ip = remote_ip;
        self.remote_port = remote_port;
        self.snd_una = self.iss;
        self.snd_nxt = self.iss.wrapping_add(1);
        self.rcv_nxt = 0;
        self.rx_len = 0;
        self.state = TcpState::SynSent;
        self.last_tick = now;
        Ok(TcpHeader::new(
            local_port,
            remote_port,
            self.iss,
            0,
            TCP_SYN,
            self.window,
        ))
    }

    /// Builds a `PSH|ACK` data header and advances `snd_nxt` by `payload.len()`.
    pub fn build_data_segment(&mut self, payload: &[u8]) -> Result<TcpHeader, TcpIpError> {
        if self.state != TcpState::Established && self.state != TcpState::CloseWait {
            return Err(TcpIpError::InvalidState);
        }
        let plen = u32::try_from(payload.len()).map_err(|_| TcpIpError::InvalidLength)?;
        let seq = self.snd_nxt;
        self.snd_nxt = self.snd_nxt.wrapping_add(plen);
        Ok(TcpHeader::new(
            self.local_port,
            self.remote_port,
            seq,
            self.rcv_nxt,
            TCP_PSH | TCP_ACK,
            self.available_window(),
        ))
    }

    /// Initiates active or passive close, returning a `FIN|ACK` header when applicable.
    pub fn close(&mut self, now: LogicalTick) -> Result<Option<TcpHeader>, TcpIpError> {
        self.last_tick = now;
        match self.state {
            TcpState::Closed => Ok(None),
            TcpState::Listen | TcpState::SynSent => {
                self.state = TcpState::Closed;
                Ok(None)
            }
            TcpState::SynReceived | TcpState::Established => {
                let seq = self.snd_nxt;
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                self.state = TcpState::FinWait1;
                Ok(Some(TcpHeader::new(
                    self.local_port,
                    self.remote_port,
                    seq,
                    self.rcv_nxt,
                    TCP_FIN | TCP_ACK,
                    self.available_window(),
                )))
            }
            TcpState::CloseWait => {
                let seq = self.snd_nxt;
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                self.state = TcpState::LastAck;
                Ok(Some(TcpHeader::new(
                    self.local_port,
                    self.remote_port,
                    seq,
                    self.rcv_nxt,
                    TCP_FIN | TCP_ACK,
                    self.available_window(),
                )))
            }
            TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::Closing
            | TcpState::LastAck
            | TcpState::TimeWait => Err(TcpIpError::InvalidState),
        }
    }

    /// Advances `TimeWait` to `Closed` once `wait_ticks` have elapsed.
    pub fn poll_time_wait(&mut self, now: LogicalTick, wait_ticks: u64) -> bool {
        if self.state == TcpState::TimeWait && now.0.saturating_sub(self.last_tick.0) >= wait_ticks
        {
            self.state = TcpState::Closed;
            true
        } else {
            false
        }
    }

    /// Drains buffered received bytes into `out`, returning the count copied.
    pub fn read_rx(&mut self, out: &mut [u8]) -> usize {
        let count = core::cmp::min(self.rx_len, out.len());
        if count == 0 {
            return 0;
        }
        if let (Some(src), Some(dst)) = (self.rx_buf.get(..count), out.get_mut(..count)) {
            dst.copy_from_slice(src);
        }
        let remaining = self.rx_len.saturating_sub(count);
        self.rx_buf.copy_within(count..self.rx_len, 0);
        self.rx_len = remaining;
        count
    }

    #[must_use]
    pub fn available_window(&self) -> u16 {
        let avail = RX_CAP.saturating_sub(self.rx_len);
        if avail > u16::MAX as usize {
            u16::MAX
        } else {
            avail as u16
        }
    }

    fn push_rx(&mut self, data: &[u8]) -> Result<(), TcpIpError> {
        let new_len = self
            .rx_len
            .checked_add(data.len())
            .ok_or(TcpIpError::BufferFull)?;
        if new_len > RX_CAP {
            return Err(TcpIpError::BufferFull);
        }
        let dst = self
            .rx_buf
            .get_mut(self.rx_len..new_len)
            .ok_or(TcpIpError::BufferFull)?;
        dst.copy_from_slice(data);
        self.rx_len = new_len;
        Ok(())
    }

    fn ack_advances(&self, ack: u32) -> bool {
        let una_to_ack = ack.wrapping_sub(self.snd_una);
        let una_to_nxt = self.snd_nxt.wrapping_sub(self.snd_una);
        una_to_ack <= una_to_nxt
    }

    fn make_ack(&self) -> TcpHeader {
        TcpHeader::new(
            self.local_port,
            self.remote_port,
            self.snd_nxt,
            self.rcv_nxt,
            TCP_ACK,
            self.available_window(),
        )
    }

    /// Processes an incoming TCP segment and optionally returns a reply header.
    pub fn on_segment(
        &mut self,
        src_ip: Ipv4Addr,
        seg: &TcpHeader,
        payload: &[u8],
        now: LogicalTick,
    ) -> Result<Option<TcpHeader>, TcpIpError> {
        if self.state == TcpState::Closed {
            return Ok(None);
        }
        if seg.dst_port != self.local_port {
            return Ok(None);
        }
        if self.state != TcpState::Listen
            && (src_ip != self.remote_ip || seg.src_port != self.remote_port)
        {
            return Ok(None);
        }

        if seg.has_flag(TCP_RST) {
            return Ok(self.handle_rst(seg, now));
        }

        self.last_tick = now;
        match self.state {
            TcpState::Listen => self.handle_listen(src_ip, seg),
            TcpState::SynSent => self.handle_syn_sent(seg),
            TcpState::SynReceived => self.handle_syn_received(seg),
            TcpState::Established => self.handle_established(seg, payload),
            TcpState::FinWait1 => self.handle_fin_wait1(seg),
            TcpState::FinWait2 => self.handle_fin_wait2(seg),
            TcpState::CloseWait => {
                if seg.has_flag(TCP_ACK) && self.ack_advances(seg.ack) {
                    self.snd_una = seg.ack;
                }
                Ok(None)
            }
            TcpState::Closing => {
                if seg.has_flag(TCP_ACK) && self.ack_advances(seg.ack) {
                    self.snd_una = seg.ack;
                    if seg.ack == self.snd_nxt {
                        self.state = TcpState::TimeWait;
                    }
                }
                Ok(None)
            }
            TcpState::LastAck => {
                if seg.has_flag(TCP_ACK) && seg.ack == self.snd_nxt {
                    self.snd_una = seg.ack;
                    self.state = TcpState::Closed;
                }
                Ok(None)
            }
            TcpState::TimeWait => {
                if seg.has_flag(TCP_FIN) {
                    return Ok(Some(self.make_ack()));
                }
                Ok(None)
            }
            TcpState::Closed => Ok(None),
        }
    }

    /// Handles incoming `RST` segments per RFC 5961 §3.2:
    /// - Ignored in `Listen` and `Closed`.
    /// - In `SynSent`: accepted only when `ACK` matches `snd_nxt`.
    /// - In synchronized states: exact `seq == rcv_nxt` resets; in-window `seq`
    ///   triggers a challenge ACK without closing; out-of-window `seq` is dropped.
    fn handle_rst(&mut self, seg: &TcpHeader, now: LogicalTick) -> Option<TcpHeader> {
        match self.state {
            TcpState::Closed | TcpState::Listen => None,
            TcpState::SynSent => {
                if seg.has_flag(TCP_ACK) && seg.ack == self.snd_nxt {
                    self.state = TcpState::Closed;
                    self.last_tick = now;
                }
                None
            }
            _ => {
                if seg.seq == self.rcv_nxt {
                    self.state = TcpState::Closed;
                    self.last_tick = now;
                    None
                } else {
                    let delta = seg.seq.wrapping_sub(self.rcv_nxt);
                    if delta < u32::from(self.available_window()) {
                        self.last_tick = now;
                        Some(self.make_ack())
                    } else {
                        None
                    }
                }
            }
        }
    }

    fn handle_listen(
        &mut self,
        src_ip: Ipv4Addr,
        seg: &TcpHeader,
    ) -> Result<Option<TcpHeader>, TcpIpError> {
        if !seg.has_flag(TCP_SYN) {
            return Ok(None);
        }
        self.remote_ip = src_ip;
        self.remote_port = seg.src_port;
        self.rcv_nxt = seg.seq.wrapping_add(1);
        self.snd_una = self.iss;
        self.snd_nxt = self.iss.wrapping_add(1);
        self.state = TcpState::SynReceived;
        Ok(Some(TcpHeader::new(
            self.local_port,
            self.remote_port,
            self.iss,
            self.rcv_nxt,
            TCP_SYN | TCP_ACK,
            self.available_window(),
        )))
    }

    fn handle_syn_sent(&mut self, seg: &TcpHeader) -> Result<Option<TcpHeader>, TcpIpError> {
        if seg.has_flag(TCP_SYN) && seg.has_flag(TCP_ACK) && seg.ack == self.snd_nxt {
            self.snd_una = seg.ack;
            self.rcv_nxt = seg.seq.wrapping_add(1);
            self.state = TcpState::Established;
            return Ok(Some(self.make_ack()));
        }
        Ok(None)
    }

    fn handle_syn_received(&mut self, seg: &TcpHeader) -> Result<Option<TcpHeader>, TcpIpError> {
        if seg.has_flag(TCP_ACK) && seg.ack == self.snd_nxt {
            self.snd_una = seg.ack;
            self.state = TcpState::Established;
        }
        Ok(None)
    }

    fn handle_established(
        &mut self,
        seg: &TcpHeader,
        payload: &[u8],
    ) -> Result<Option<TcpHeader>, TcpIpError> {
        if seg.has_flag(TCP_ACK) && self.ack_advances(seg.ack) {
            self.snd_una = seg.ack;
        }
        let mut need_ack = false;
        if !payload.is_empty() && seg.seq == self.rcv_nxt {
            self.push_rx(payload)?;
            let plen = u32::try_from(payload.len()).map_err(|_| TcpIpError::InvalidLength)?;
            self.rcv_nxt = self.rcv_nxt.wrapping_add(plen);
            need_ack = true;
        }
        if seg.has_flag(TCP_FIN)
            && seg
                .seq
                .wrapping_add(u32::try_from(payload.len()).map_err(|_| TcpIpError::InvalidLength)?)
                == self.rcv_nxt
        {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.state = TcpState::CloseWait;
            need_ack = true;
        }
        if need_ack {
            Ok(Some(self.make_ack()))
        } else {
            Ok(None)
        }
    }

    fn handle_fin_wait1(&mut self, seg: &TcpHeader) -> Result<Option<TcpHeader>, TcpIpError> {
        let fin_acked = seg.has_flag(TCP_ACK) && seg.ack == self.snd_nxt;
        if fin_acked {
            self.snd_una = seg.ack;
        }
        let got_fin = seg.has_flag(TCP_FIN) && seg.seq == self.rcv_nxt;
        if got_fin {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            if fin_acked {
                self.state = TcpState::TimeWait;
            } else {
                self.state = TcpState::Closing;
            }
            return Ok(Some(self.make_ack()));
        }
        if fin_acked {
            self.state = TcpState::FinWait2;
        }
        Ok(None)
    }

    fn handle_fin_wait2(&mut self, seg: &TcpHeader) -> Result<Option<TcpHeader>, TcpIpError> {
        if seg.has_flag(TCP_FIN) && seg.seq == self.rcv_nxt {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.state = TcpState::TimeWait;
            return Ok(Some(self.make_ack()));
        }
        Ok(None)
    }

    /// Verifies TCP endpoint invariants (`rx_len <= RX_CAP`, `snd_una <= snd_nxt` mod 2^32).
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.rx_len > RX_CAP {
            return Err(Errno::Eoverflow);
        }
        let outstanding = self.snd_nxt.wrapping_sub(self.snd_una);
        if outstanding > (1u32 << 31) {
            return Err(Errno::Einval);
        }
        if self.state == TcpState::Established && self.local_port == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the canonical TCP endpoint state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[self.state as u8]);
        hasher.write_bytes(self.local_ip.as_bytes());
        hasher.write_u32(u32::from(self.local_port));
        hasher.write_bytes(self.remote_ip.as_bytes());
        hasher.write_u32(u32::from(self.remote_port));
        hasher.write_u32(self.iss);
        hasher.write_u32(self.snd_una);
        hasher.write_u32(self.snd_nxt);
        hasher.write_u32(self.rcv_nxt);
        hasher.write_u32(u32::from(self.window));
        hasher.write_u64(self.last_tick.0);
        hasher.write_u64(self.rx_len as u64);
        if let Some(buffered) = self.rx_buf.get(..self.rx_len) {
            hasher.write_bytes(buffered);
        }
    }
}

// ---------------------------------------------------------------------------
// Top-level Deterministic Stack Core
// ---------------------------------------------------------------------------

/// Deterministic packet processing counters.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct StackStats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub arp_handled: u64,
    pub icmp_replies: u64,
    pub udp_rx: u64,
    pub tcp_rx: u64,
    pub dropped: u64,
}

/// Minimal Sans-IO TCP/IP stack core tying Ethernet II, ARP, IPv4, ICMP, UDP, and TCP together.
#[derive(Debug, Clone)]
pub struct TcpIpStack<const ARP_CAP: usize, const RX_CAP: usize> {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    next_ip_id: u16,
    pub arp: ArpCache<ARP_CAP>,
    pub tcp: TcpEndpoint<RX_CAP>,
    pub stats: StackStats,
}

impl<const ARP_CAP: usize, const RX_CAP: usize> TcpIpStack<ARP_CAP, RX_CAP> {
    #[must_use]
    pub const fn new(mac: MacAddr, ip: Ipv4Addr, tcp_iss: u32) -> Self {
        Self {
            mac,
            ip,
            next_ip_id: 1,
            arp: ArpCache::new(),
            tcp: TcpEndpoint::new(ip, tcp_iss),
            stats: StackStats {
                rx_frames: 0,
                tx_frames: 0,
                arp_handled: 0,
                icmp_replies: 0,
                udp_rx: 0,
                tcp_rx: 0,
                dropped: 0,
            },
        }
    }

    fn alloc_ip_id(&mut self) -> u16 {
        let id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        id
    }

    /// Processes a single incoming Ethernet II frame.
    /// Returns `Ok(Some(len))` when a reply frame was written into `tx_buf`.
    pub fn process_frame(
        &mut self,
        frame: &[u8],
        now: LogicalTick,
        tx_buf: &mut [u8],
    ) -> Result<Option<usize>, TcpIpError> {
        self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);
        let (eth, payload) = match EthHeader::parse(frame) {
            Ok(v) => v,
            Err(e) => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                return Err(e);
            }
        };
        if eth.dst != self.mac && !eth.dst.is_broadcast() {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(None);
        }
        match eth.ethertype {
            ETH_TYPE_ARP => self.handle_arp(eth, payload, now, tx_buf),
            ETH_TYPE_IPV4 => self.handle_ipv4(eth, payload, now, tx_buf),
            _ => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                Err(TcpIpError::InvalidEtherType)
            }
        }
    }

    fn handle_arp(
        &mut self,
        eth: EthHeader,
        payload: &[u8],
        now: LogicalTick,
        tx_buf: &mut [u8],
    ) -> Result<Option<usize>, TcpIpError> {
        let arp = match ArpPacket::parse(payload) {
            Ok(pkt) => pkt,
            Err(e) => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                return Err(e);
            }
        };
        if arp.sender_ip == self.ip {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(None);
        }
        self.arp.insert(arp.sender_ip, arp.sender_mac, now)?;
        self.stats.arp_handled = self.stats.arp_handled.saturating_add(1);

        if arp.operation == ARP_OP_REQUEST && arp.target_ip == self.ip {
            let reply_eth = EthHeader {
                dst: eth.src,
                src: self.mac,
                ethertype: ETH_TYPE_ARP,
            };
            let reply_arp = ArpPacket {
                operation: ARP_OP_REPLY,
                sender_mac: self.mac,
                sender_ip: self.ip,
                target_mac: arp.sender_mac,
                target_ip: arp.sender_ip,
            };
            let eth_len = reply_eth.encode(tx_buf)?;
            let arp_out = tx_buf
                .get_mut(eth_len..)
                .ok_or(TcpIpError::BufferTooSmall)?;
            let arp_len = reply_arp.encode(arp_out)?;
            self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
            return Ok(Some(eth_len.saturating_add(arp_len)));
        }
        Ok(None)
    }

    fn handle_ipv4(
        &mut self,
        eth: EthHeader,
        payload: &[u8],
        now: LogicalTick,
        tx_buf: &mut [u8],
    ) -> Result<Option<usize>, TcpIpError> {
        let (ip_hdr, l4_payload) = Ipv4Header::parse(payload)?;
        if ip_hdr.is_fragmented() {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(None);
        }
        if ip_hdr.dst != self.ip && !ip_hdr.dst.is_broadcast() {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(None);
        }
        match ip_hdr.protocol {
            IP_PROTO_ICMP => {
                let (icmp, echo_data) = IcmpEcho::parse(l4_payload)?;
                if icmp.msg_type != ICMP_ECHO_REQUEST {
                    return Ok(None);
                }
                if ip_hdr.dst.is_broadcast()
                    || eth.dst.is_broadcast()
                    || ip_hdr.dst.is_multicast()
                    || ip_hdr.src == Ipv4Addr::UNSPECIFIED
                    || ip_hdr.src.is_broadcast()
                    || ip_hdr.src.is_multicast()
                {
                    self.stats.dropped = self.stats.dropped.saturating_add(1);
                    return Ok(None);
                }
                let reply_icmp = icmp.reply_for_request()?;
                let reply_len = ICMP_HDR_LEN
                    .checked_add(echo_data.len())
                    .ok_or(TcpIpError::Overflow)?;
                let total_len = ETH_HDR_LEN
                    .checked_add(IPV4_MIN_HDR_LEN)
                    .and_then(|v| v.checked_add(reply_len))
                    .ok_or(TcpIpError::Overflow)?;
                if tx_buf.len() < total_len {
                    return Err(TcpIpError::BufferTooSmall);
                }
                let reply_eth = EthHeader {
                    dst: eth.src,
                    src: self.mac,
                    ethertype: ETH_TYPE_IPV4,
                };
                let ip_id = self.alloc_ip_id();
                let reply_ip =
                    Ipv4Header::new(self.ip, ip_hdr.src, IP_PROTO_ICMP, reply_len, ip_id, 64)?;
                let off0 = reply_eth.encode(tx_buf)?;
                let off1 =
                    reply_ip.encode(tx_buf.get_mut(off0..).ok_or(TcpIpError::BufferTooSmall)?)?;
                let l4_out = tx_buf
                    .get_mut(off0.saturating_add(off1)..)
                    .ok_or(TcpIpError::BufferTooSmall)?;
                let off2 = reply_icmp.encode(echo_data, l4_out)?;
                self.stats.icmp_replies = self.stats.icmp_replies.saturating_add(1);
                self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
                Ok(Some(off0.saturating_add(off1).saturating_add(off2)))
            }
            IP_PROTO_UDP => {
                let _ = UdpHeader::parse(ip_hdr.src, ip_hdr.dst, l4_payload)?;
                self.stats.udp_rx = self.stats.udp_rx.saturating_add(1);
                Ok(None)
            }
            IP_PROTO_TCP => {
                let (tcp_hdr, tcp_data) = TcpHeader::parse(ip_hdr.src, ip_hdr.dst, l4_payload)?;
                self.stats.tcp_rx = self.stats.tcp_rx.saturating_add(1);
                if let Some(reply_tcp) = self.tcp.on_segment(ip_hdr.src, &tcp_hdr, tcp_data, now)? {
                    let reply_eth = EthHeader {
                        dst: eth.src,
                        src: self.mac,
                        ethertype: ETH_TYPE_IPV4,
                    };
                    let ip_id = self.alloc_ip_id();
                    let reply_ip = Ipv4Header::new(
                        self.ip,
                        ip_hdr.src,
                        IP_PROTO_TCP,
                        TCP_MIN_HDR_LEN,
                        ip_id,
                        64,
                    )?;
                    let off0 = reply_eth.encode(tx_buf)?;
                    let off1 = reply_ip
                        .encode(tx_buf.get_mut(off0..).ok_or(TcpIpError::BufferTooSmall)?)?;
                    let l4_out = tx_buf
                        .get_mut(off0.saturating_add(off1)..)
                        .ok_or(TcpIpError::BufferTooSmall)?;
                    let off2 = reply_tcp.encode(self.ip, ip_hdr.src, &[], l4_out)?;
                    self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
                    return Ok(Some(off0.saturating_add(off1).saturating_add(off2)));
                }
                Ok(None)
            }
            _ => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                Err(TcpIpError::InvalidProtocol)
            }
        }
    }

    /// Verifies invariants across all stack subcomponents.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.arp.verify_invariants()?;
        self.tcp.verify_invariants()?;
        if self.tcp.local_ip != self.ip {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the complete canonical stack state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(self.mac.as_bytes());
        hasher.write_bytes(self.ip.as_bytes());
        hasher.write_u32(u32::from(self.next_ip_id));
        self.arp.hash_state(hasher);
        self.tcp.hash_state(hasher);
        hasher.write_u64(self.stats.rx_frames);
        hasher.write_u64(self.stats.tx_frames);
        hasher.write_u64(self.stats.arp_handled);
        hasher.write_u64(self.stats.icmp_replies);
        hasher.write_u64(self.stats.udp_rx);
        hasher.write_u64(self.stats.tcp_rx);
        hasher.write_u64(self.stats.dropped);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_eth_header_parse_encode_roundtrip() {
        let buf: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let Some(slice) = buf.get(..len) else {
            return;
        };

        let res = EthHeader::parse(slice);
        if len < ETH_HDR_LEN {
            kani::assert(
                res == Err(TcpIpError::Truncated),
                "short Ethernet frame must return Truncated",
            );
            return;
        }
        if let Ok((hdr, payload)) = res {
            kani::assert(
                payload.len() == len.saturating_sub(ETH_HDR_LEN),
                "payload length must equal input length minus ETH_HDR_LEN",
            );
            let mut out = [0u8; ETH_HDR_LEN];
            let enc_res = hdr.encode(&mut out);
            kani::assert(
                enc_res == Ok(ETH_HDR_LEN),
                "encode must write ETH_HDR_LEN bytes",
            );
            let reparsed = EthHeader::parse(&out);
            kani::assert(
                reparsed == Ok((hdr, [].as_slice())),
                "re-parsing encoded Ethernet header must round-trip",
            );
        } else {
            kani::assert(false, "full-length Ethernet frame must parse");
        }
    }

    #[kani::proof]
    fn proof_ipv4_header_parse_bounds_and_checksum() {
        let buf: [u8; 32] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let Some(slice) = buf.get(..len) else {
            return;
        };

        let res = Ipv4Header::parse(slice);
        if len < IPV4_MIN_HDR_LEN {
            kani::assert(
                res == Err(TcpIpError::Truncated),
                "short IPv4 buffer must return Truncated",
            );
            return;
        }
        if let Ok((hdr, payload)) = res {
            let hlen = hdr.header_len();
            let total = usize::from(hdr.total_len);
            kani::assert(hdr.version == IPV4_VERSION, "parsed version must be IPv4");
            kani::assert(hlen >= IPV4_MIN_HDR_LEN, "header len must be >= 20");
            kani::assert(total <= len, "total_len must not exceed buffer length");
            kani::assert(
                hlen.saturating_add(payload.len()) == total,
                "header + payload length must equal total_len",
            );
            if let Some(hdr_bytes) = slice.get(..hlen) {
                kani::assert(
                    internet_checksum(hdr_bytes) == 0,
                    "parsed IPv4 header must have valid RFC 1071 checksum",
                );
            }
        }
    }

    #[kani::proof]
    fn proof_arp_cache_insert_remove_invariants() {
        let mut cache: ArpCache<3> = ArpCache::new();
        let ips: [u8; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
        let ops: [u8; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
        let ticks: [u64; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
        let mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);

        let mut i = 0usize;
        while i < 4 {
            let (Some(&ip_b), Some(&op), Some(&tick)) = (ips.get(i), ops.get(i), ticks.get(i))
            else {
                break;
            };
            let ip = Ipv4Addr([10, 0, 0, ip_b & 3]);
            match op % 3 {
                0 => {
                    let _ = cache.insert(ip, mac, LogicalTick(tick));
                }
                1 => {
                    let _ = cache.remove(ip);
                }
                _ => {
                    let _ = cache.prune_older_than(LogicalTick(tick));
                }
            }
            kani::assert(
                cache.len() <= cache.capacity(),
                "cache len must not exceed capacity",
            );
            kani::assert(
                cache.verify_invariants().is_ok(),
                "cache invariants must hold after every operation",
            );
            i = i.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod kani_invariant_tests {
    use super::*;

    #[test]
    fn eth_header_parse_encode_roundtrip() {
        let short = [0u8; 13];
        assert_eq!(EthHeader::parse(&short), Err(TcpIpError::Truncated));

        let hdr = EthHeader {
            dst: MacAddr([0xff; 6]),
            src: MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            ethertype: ETH_TYPE_IPV4,
        };
        let mut frame = [0u8; 20];
        assert_eq!(hdr.encode(&mut frame), Ok(ETH_HDR_LEN));
        let res = EthHeader::parse(&frame);
        assert!(res.is_ok());
        if let Ok((parsed, payload)) = res {
            assert_eq!(parsed, hdr);
            assert_eq!(payload.len(), 6);
        }
    }

    #[test]
    fn ipv4_header_parse_bounds_and_checksum() {
        let short = [0u8; 19];
        assert_eq!(Ipv4Header::parse(&short), Err(TcpIpError::Truncated));

        let Ok(hdr) = Ipv4Header::new(
            Ipv4Addr([10, 0, 0, 1]),
            Ipv4Addr([10, 0, 0, 2]),
            IP_PROTO_UDP,
            8,
            42,
            64,
        ) else {
            return;
        };
        let mut pkt = [0u8; 28];
        assert_eq!(hdr.encode(&mut pkt), Ok(IPV4_MIN_HDR_LEN));
        if let Ok((parsed, payload)) = Ipv4Header::parse(&pkt) {
            assert_eq!(parsed.version, IPV4_VERSION);
            assert_eq!(parsed.header_len(), IPV4_MIN_HDR_LEN);
            assert_eq!(payload.len(), 8);
            if let Some(hdr_bytes) = pkt.get(..IPV4_MIN_HDR_LEN) {
                assert_eq!(internet_checksum(hdr_bytes), 0);
            }
        }
        // Corrupt checksum byte
        if let Some(b) = pkt.get_mut(10) {
            *b ^= 0xff;
        }
        assert_eq!(Ipv4Header::parse(&pkt), Err(TcpIpError::InvalidChecksum));
    }

    #[test]
    fn arp_cache_eviction_and_invariants() {
        let mut cache: ArpCache<3> = ArpCache::new();
        let mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        for i in 0u8..5 {
            let ip = Ipv4Addr([10, 0, 0, i]);
            assert!(cache.insert(ip, mac, LogicalTick(u64::from(i))).is_ok());
            assert!(cache.len() <= cache.capacity());
            assert_eq!(cache.verify_invariants(), Ok(()));
        }
        assert_eq!(cache.prune_older_than(LogicalTick(4)), 2);
        assert_eq!(cache.verify_invariants(), Ok(()));
        let _ = cache.remove(Ipv4Addr([10, 0, 0, 4]));
        assert_eq!(cache.verify_invariants(), Ok(()));
    }
}
