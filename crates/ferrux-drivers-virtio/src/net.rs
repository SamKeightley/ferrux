// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic `virtio-net` network device state machine with bounded RX/TX frame rings.

use ferrux_types::{DeterministicHasher, Errno};

use crate::device::{
    FeatureSet, VIRTIO_F_VERSION_1, VirtioDevice, VirtioDeviceKind, VirtioLifecycle,
};
use crate::queue::Virtqueue;

/// VirtIO net feature bit: device handles packets with partial checksum.
pub const VIRTIO_NET_F_CSUM: u64 = 1u64 << 0;
/// VirtIO net feature bit: maximum transmission unit is available.
pub const VIRTIO_NET_F_MTU: u64 = 1u64 << 3;
/// VirtIO net feature bit: device has given MAC address.
pub const VIRTIO_NET_F_MAC: u64 = 1u64 << 5;
/// VirtIO net feature bit: link status is available.
pub const VIRTIO_NET_F_STATUS: u64 = 1u64 << 16;

/// VirtIO net packet header (`struct virtio_net_hdr_v1`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub num_buffers: u16,
}

/// Cumulative deterministic packet counters for `virtio-net`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct NetStats {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub drops: u64,
}

#[derive(Debug, Clone)]
struct PacketSlot<const MTU: usize> {
    len: usize,
    data: [u8; MTU],
}

impl<const MTU: usize> Default for PacketSlot<MTU> {
    fn default() -> Self {
        Self {
            len: 0,
            data: [0u8; MTU],
        }
    }
}

/// Deterministic `virtio-net` state machine with bounded RX/TX frame rings.
#[derive(Debug, Clone)]
pub struct VirtioNet<const Q: usize, const MTU: usize> {
    lifecycle: VirtioLifecycle,
    rx_queue: Virtqueue<Q>,
    tx_queue: Virtqueue<Q>,
    mac: [u8; 6],
    link_up: bool,
    rx_ring: [PacketSlot<MTU>; Q],
    rx_head: usize,
    rx_tail: usize,
    rx_count: usize,
    tx_ring: [PacketSlot<MTU>; Q],
    tx_head: usize,
    tx_tail: usize,
    tx_count: usize,
    stats: NetStats,
}

impl<const Q: usize, const MTU: usize> VirtioNet<Q, MTU> {
    /// Creates a new `virtio-net` device in the `Reset` phase with the given MAC address.
    pub fn new(mac: [u8; 6]) -> Result<Self, Errno> {
        if MTU == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            lifecycle: VirtioLifecycle::new(),
            rx_queue: Virtqueue::new()?,
            tx_queue: Virtqueue::new()?,
            mac,
            link_up: false,
            rx_ring: [const {
                PacketSlot {
                    len: 0,
                    data: [0u8; MTU],
                }
            }; Q],
            rx_head: 0,
            rx_tail: 0,
            rx_count: 0,
            tx_ring: [const {
                PacketSlot {
                    len: 0,
                    data: [0u8; MTU],
                }
            }; Q],
            tx_head: 0,
            tx_tail: 0,
            tx_count: 0,
            stats: NetStats::default(),
        })
    }

    #[must_use]
    pub const fn mac(&self) -> [u8; 6] {
        self.mac
    }

    #[must_use]
    pub const fn link_up(&self) -> bool {
        self.link_up
    }

    #[must_use]
    pub const fn stats(&self) -> NetStats {
        self.stats
    }

    #[must_use]
    pub const fn rx_pending(&self) -> usize {
        self.rx_count
    }

    #[must_use]
    pub const fn tx_pending(&self) -> usize {
        self.tx_count
    }

    #[must_use]
    pub const fn offered_features(&self) -> FeatureSet {
        FeatureSet(
            VIRTIO_F_VERSION_1
                | VIRTIO_NET_F_MAC
                | VIRTIO_NET_F_STATUS
                | VIRTIO_NET_F_MTU
                | VIRTIO_NET_F_CSUM,
        )
    }

    pub fn init(&mut self, driver_want: FeatureSet) -> Result<FeatureSet, Errno> {
        let offered = self.offered_features();
        self.lifecycle.init_full(offered, driver_want)
    }

    pub fn set_link_up(&mut self, up: bool) {
        self.link_up = up;
    }

    fn ensure_ready_and_up(&self) -> Result<(), Errno> {
        if !self.lifecycle.is_ready() {
            return Err(Errno::Eagain);
        }
        if !self.link_up {
            return Err(Errno::Eio);
        }
        Ok(())
    }

    /// Driver-side: enqueues an outgoing Ethernet frame into the TX ring.
    pub fn transmit(&mut self, frame: &[u8]) -> Result<usize, Errno> {
        self.ensure_ready_and_up()?;
        if frame.is_empty() {
            return Err(Errno::Einval);
        }
        if frame.len() > MTU {
            self.stats.drops = self.stats.drops.saturating_add(1);
            return Err(Errno::E2big);
        }
        if self.tx_count >= Q {
            self.stats.drops = self.stats.drops.saturating_add(1);
            return Err(Errno::Eagain);
        }
        let slot = self.tx_ring.get_mut(self.tx_tail).ok_or(Errno::Erange)?;
        let dst = slot.data.get_mut(..frame.len()).ok_or(Errno::E2big)?;
        dst.copy_from_slice(frame);
        slot.len = frame.len();
        self.tx_tail = self.tx_tail.wrapping_add(1) & Q.wrapping_sub(1);
        self.tx_count = self.tx_count.saturating_add(1);
        self.stats.tx_packets = self.stats.tx_packets.saturating_add(1);
        self.stats.tx_bytes = self
            .stats
            .tx_bytes
            .saturating_add(u64::try_from(frame.len()).unwrap_or(0));
        Ok(frame.len())
    }

    /// Host/simulation-side: pops the next transmitted frame into `dst`.
    pub fn drain_tx(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if self.tx_count == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.tx_ring.get_mut(self.tx_head).ok_or(Errno::Erange)?;
        let len = slot.len;
        if dst.len() < len {
            return Err(Errno::E2big);
        }
        let src = slot.data.get(..len).ok_or(Errno::Erange)?;
        let out = dst.get_mut(..len).ok_or(Errno::E2big)?;
        out.copy_from_slice(src);
        slot.len = 0;
        self.tx_head = self.tx_head.wrapping_add(1) & Q.wrapping_sub(1);
        self.tx_count = self.tx_count.saturating_sub(1);
        Ok(len)
    }

    /// Host/simulation-side: injects an incoming frame into the RX ring.
    pub fn inject_rx(&mut self, frame: &[u8]) -> Result<usize, Errno> {
        if frame.is_empty() {
            return Err(Errno::Einval);
        }
        if frame.len() > MTU {
            self.stats.drops = self.stats.drops.saturating_add(1);
            return Err(Errno::E2big);
        }
        if self.rx_count >= Q {
            self.stats.drops = self.stats.drops.saturating_add(1);
            return Err(Errno::Eagain);
        }
        let slot = self.rx_ring.get_mut(self.rx_tail).ok_or(Errno::Erange)?;
        let dst = slot.data.get_mut(..frame.len()).ok_or(Errno::E2big)?;
        dst.copy_from_slice(frame);
        slot.len = frame.len();
        self.rx_tail = self.rx_tail.wrapping_add(1) & Q.wrapping_sub(1);
        self.rx_count = self.rx_count.saturating_add(1);
        Ok(frame.len())
    }

    /// Driver-side: receives the next incoming frame into `dst`.
    pub fn receive(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.ensure_ready_and_up()?;
        if self.rx_count == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.rx_ring.get_mut(self.rx_head).ok_or(Errno::Erange)?;
        let len = slot.len;
        if dst.len() < len {
            return Err(Errno::E2big);
        }
        let src = slot.data.get(..len).ok_or(Errno::Erange)?;
        let out = dst.get_mut(..len).ok_or(Errno::E2big)?;
        out.copy_from_slice(src);
        slot.len = 0;
        self.rx_head = self.rx_head.wrapping_add(1) & Q.wrapping_sub(1);
        self.rx_count = self.rx_count.saturating_sub(1);
        self.stats.rx_packets = self.stats.rx_packets.saturating_add(1);
        self.stats.rx_bytes = self
            .stats
            .rx_bytes
            .saturating_add(u64::try_from(len).unwrap_or(0));
        Ok(len)
    }

    pub fn reset(&mut self) {
        self.lifecycle.reset();
        self.rx_queue.reset();
        self.tx_queue.reset();
        self.link_up = false;
        self.rx_head = 0;
        self.rx_tail = 0;
        self.rx_count = 0;
        self.tx_head = 0;
        self.tx_tail = 0;
        self.tx_count = 0;
        self.stats = NetStats::default();
        for slot in &mut self.rx_ring {
            slot.len = 0;
        }
        for slot in &mut self.tx_ring {
            slot.len = 0;
        }
    }
}

impl<const Q: usize, const MTU: usize> VirtioDevice for VirtioNet<Q, MTU> {
    fn kind(&self) -> VirtioDeviceKind {
        VirtioDeviceKind::Net
    }

    fn lifecycle(&self) -> &VirtioLifecycle {
        &self.lifecycle
    }

    fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(VirtioDeviceKind::Net.device_id());
        self.lifecycle.write_digest(&mut h);
        self.rx_queue.write_digest(&mut h);
        self.tx_queue.write_digest(&mut h);
        h.write_bytes(&self.mac);
        h.write_bytes(&[u8::from(self.link_up)]);
        h.write_u64(u64::try_from(self.rx_count).unwrap_or(0));
        h.write_u64(u64::try_from(self.tx_count).unwrap_or(0));
        h.write_u64(self.stats.tx_packets);
        h.write_u64(self.stats.tx_bytes);
        h.write_u64(self.stats.rx_packets);
        h.write_u64(self.stats.rx_bytes);
        h.write_u64(self.stats.drops);
        h.finish()
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        self.lifecycle.verify_invariants()?;
        self.rx_queue.verify_invariants()?;
        self.tx_queue.verify_invariants()?;
        if self.rx_count > Q || self.tx_count > Q {
            return Err(Errno::Eoverflow);
        }
        if self.rx_head >= Q || self.rx_tail >= Q || self.tx_head >= Q || self.tx_tail >= Q {
            return Err(Errno::Erange);
        }
        Ok(())
    }
}
