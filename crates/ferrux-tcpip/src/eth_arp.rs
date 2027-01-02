//! Ethernet II framing and Ethernet/IPv4 ARP packet handling and cache.

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

use crate::{Ipv4Addr, MacAddr, TcpIpError, read_ipv4, read_mac, read_u16_be, write_bytes};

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
