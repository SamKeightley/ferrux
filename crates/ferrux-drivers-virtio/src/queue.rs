// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, bounded VirtIO split-virtqueue state machine with DMA and cycle validation.

use ferrux_types::{DeterministicHasher, Errno};

use crate::device::{DmaAddr, DmaWindow};

/// VirtIO descriptor flag: buffer continues via the `next` field.
pub const VIRTIO_DESC_F_NEXT: u16 = 1;
/// VirtIO descriptor flag: buffer is device-write-only (otherwise device-read-only).
pub const VIRTIO_DESC_F_WRITE: u16 = 2;
/// VirtIO descriptor flag: buffer holds a table of indirect descriptors.
pub const VIRTIO_DESC_F_INDIRECT: u16 = 4;
/// Bitmask of all recognized VirtIO descriptor flags.
pub const VIRTIO_DESC_F_MASK: u16 =
    VIRTIO_DESC_F_NEXT | VIRTIO_DESC_F_WRITE | VIRTIO_DESC_F_INDIRECT;

/// Safe descriptor mirroring a VirtIO split-virtqueue entry (`struct vring_desc`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct VringDesc {
    pub addr: DmaAddr,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

impl VringDesc {
    /// Validates descriptor invariants against `queue_size` and optional `dma_window`.
    pub const fn validate(
        &self,
        queue_size: u16,
        dma_window: Option<DmaWindow>,
    ) -> Result<(), Errno> {
        if self.len == 0 {
            return Err(Errno::Einval);
        }
        if self.addr.checked_add(self.len as u64).is_none() {
            return Err(Errno::Eoverflow);
        }
        if let Some(window) = dma_window
            && let Err(e) = window.validate_range(self.addr, self.len as u64)
        {
            return Err(e);
        }
        if (self.flags & !VIRTIO_DESC_F_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let has_next = (self.flags & VIRTIO_DESC_F_NEXT) != 0;
        let has_indirect = (self.flags & VIRTIO_DESC_F_INDIRECT) != 0;
        if has_next && has_indirect {
            return Err(Errno::Einval);
        }
        if has_indirect && (self.len & 0xF) != 0 {
            return Err(Errno::Einval);
        }
        if has_next && self.next >= queue_size {
            return Err(Errno::Erange);
        }
        Ok(())
    }

    #[must_use]
    pub const fn is_write(&self) -> bool {
        (self.flags & VIRTIO_DESC_F_WRITE) != 0
    }

    #[must_use]
    pub const fn has_next(&self) -> bool {
        (self.flags & VIRTIO_DESC_F_NEXT) != 0
    }
}

/// Element placed by the device into the split-virtqueue used ring (`struct vring_used_elem`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct VringUsedElem {
    pub id: u32,
    pub len: u32,
}

/// Summary produced when validating a VirtIO descriptor chain.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct ChainSummary {
    pub segments: usize,
    pub readable_bytes: u64,
    pub writable_bytes: u64,
}

/// Deterministic, bounded split-virtqueue (`desc`, `avail`, `used` rings).
#[derive(Debug, Clone)]
pub struct Virtqueue<const Q: usize> {
    descs: [VringDesc; Q],
    desc_allocated: [bool; Q],
    desc_in_flight: [bool; Q],
    avail_flags: u16,
    avail_idx: u16,
    last_avail_idx: u16,
    avail_ring: [u16; Q],
    used_flags: u16,
    used_idx: u16,
    last_used_idx: u16,
    used_ring: [VringUsedElem; Q],
    in_flight_count: usize,
}

impl<const Q: usize> Virtqueue<Q> {
    /// Creates an empty split virtqueue. `Q` must be a non-zero power of two fitting in `u16`.
    pub fn new() -> Result<Self, Errno> {
        if Q == 0 || !Q.is_power_of_two() || u16::try_from(Q).is_err() {
            return Err(Errno::Einval);
        }
        Ok(Self {
            descs: [const {
                VringDesc {
                    addr: DmaAddr(0),
                    len: 0,
                    flags: 0,
                    next: 0,
                }
            }; Q],
            desc_allocated: [false; Q],
            desc_in_flight: [false; Q],
            avail_flags: 0,
            avail_idx: 0,
            last_avail_idx: 0,
            avail_ring: [0u16; Q],
            used_flags: 0,
            used_idx: 0,
            last_used_idx: 0,
            used_ring: [const { VringUsedElem { id: 0, len: 0 } }; Q],
            in_flight_count: 0,
        })
    }

    #[must_use]
    pub const fn queue_size(&self) -> usize {
        Q
    }

    #[must_use]
    pub const fn avail_idx(&self) -> u16 {
        self.avail_idx
    }

    #[must_use]
    pub const fn used_idx(&self) -> u16 {
        self.used_idx
    }

    #[must_use]
    pub const fn in_flight_count(&self) -> usize {
        self.in_flight_count
    }

    #[must_use]
    pub const fn available_pending(&self) -> u16 {
        self.avail_idx.wrapping_sub(self.last_avail_idx)
    }

    #[must_use]
    pub const fn used_pending(&self) -> u16 {
        self.used_idx.wrapping_sub(self.last_used_idx)
    }

    #[must_use]
    pub fn ring_slot(idx: u16) -> usize {
        let mask = Q.wrapping_sub(1);
        usize::from(idx) & mask
    }

    fn queue_size_u16() -> Result<u16, Errno> {
        u16::try_from(Q).map_err(|_| Errno::Einval)
    }

    /// Programs descriptor slot `idx` after validating bounds and DMA window.
    pub fn set_desc(
        &mut self,
        idx: u16,
        desc: VringDesc,
        dma_window: Option<DmaWindow>,
    ) -> Result<(), Errno> {
        let qsize = Self::queue_size_u16()?;
        if idx >= qsize {
            return Err(Errno::Erange);
        }
        desc.validate(qsize, dma_window)?;
        let slot_idx = usize::from(idx);
        let in_flight = self
            .desc_in_flight
            .get(slot_idx)
            .copied()
            .ok_or(Errno::Erange)?;
        if in_flight {
            return Err(Errno::Ebusy);
        }
        let slot = self.descs.get_mut(slot_idx).ok_or(Errno::Erange)?;
        *slot = desc;
        let alloc = self.desc_allocated.get_mut(slot_idx).ok_or(Errno::Erange)?;
        *alloc = true;
        Ok(())
    }

    /// Reads descriptor at `idx` if allocated.
    #[must_use]
    pub fn get_desc(&self, idx: u16) -> Option<VringDesc> {
        let slot_idx = usize::from(idx);
        let alloc = self.desc_allocated.get(slot_idx).copied()?;
        if !alloc {
            return None;
        }
        self.descs.get(slot_idx).copied()
    }

    /// Walks and validates a descriptor chain starting at `head`.
    ///
    /// Enforces:
    /// - `head < Q` and every descriptor is allocated and valid
    /// - acyclic chain (`segments <= Q`)
    /// - device-read-only descriptors strictly precede device-write-only descriptors
    pub fn validate_chain(
        &self,
        head: u16,
        dma_window: Option<DmaWindow>,
    ) -> Result<ChainSummary, Errno> {
        let qsize = Self::queue_size_u16()?;
        let mut visited = [false; Q];
        let mut cur = head;
        let mut seen_write = false;
        let mut summary = ChainSummary::default();

        for _ in 0..Q {
            if cur >= qsize {
                return Err(Errno::Erange);
            }
            let slot_idx = usize::from(cur);
            let already_visited = visited.get(slot_idx).copied().ok_or(Errno::Erange)?;
            if already_visited {
                return Err(Errno::Einval);
            }
            let allocated = self
                .desc_allocated
                .get(slot_idx)
                .copied()
                .ok_or(Errno::Erange)?;
            if !allocated {
                return Err(Errno::Enoent);
            }
            let desc = self.descs.get(slot_idx).copied().ok_or(Errno::Erange)?;
            desc.validate(qsize, dma_window)?;

            if desc.is_write() {
                seen_write = true;
                summary.writable_bytes = summary
                    .writable_bytes
                    .checked_add(u64::from(desc.len))
                    .ok_or(Errno::Eoverflow)?;
            } else {
                if seen_write {
                    return Err(Errno::Einval);
                }
                summary.readable_bytes = summary
                    .readable_bytes
                    .checked_add(u64::from(desc.len))
                    .ok_or(Errno::Eoverflow)?;
            }

            if let Some(v) = visited.get_mut(slot_idx) {
                *v = true;
            }
            summary.segments = summary.segments.saturating_add(1);

            if desc.has_next() {
                cur = desc.next;
            } else {
                return Ok(summary);
            }
        }
        Err(Errno::Einval)
    }

    fn set_chain_in_flight(&mut self, head: u16, value: bool) -> Result<(), Errno> {
        // Pass 1: verify every descriptor in the chain can transition cleanly without partial mutation.
        let mut cur = head;
        let mut terminated = false;
        for _ in 0..Q {
            let slot_idx = usize::from(cur);
            let flag = self
                .desc_in_flight
                .get(slot_idx)
                .copied()
                .ok_or(Errno::Erange)?;
            if flag == value {
                return Err(Errno::Ebusy);
            }
            let desc = self.descs.get(slot_idx).copied().ok_or(Errno::Erange)?;
            if desc.has_next() {
                cur = desc.next;
            } else {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return Err(Errno::Einval);
        }
        // Pass 2: commit all transitions atomically.
        cur = head;
        for _ in 0..Q {
            let slot_idx = usize::from(cur);
            let flag = self.desc_in_flight.get_mut(slot_idx).ok_or(Errno::Erange)?;
            *flag = value;
            if value {
                self.in_flight_count = self.in_flight_count.saturating_add(1);
            } else {
                self.in_flight_count = self.in_flight_count.saturating_sub(1);
            }
            let desc = self.descs.get(slot_idx).copied().ok_or(Errno::Erange)?;
            if desc.has_next() {
                cur = desc.next;
            } else {
                return Ok(());
            }
        }
        Err(Errno::Einval)
    }

    /// Driver-side: validates `head` chain and publishes it onto the available ring.
    pub fn push_avail(&mut self, head: u16, dma_window: Option<DmaWindow>) -> Result<u16, Errno> {
        let qsize = Self::queue_size_u16()?;
        if self.available_pending() >= qsize {
            return Err(Errno::Eagain);
        }
        let _summary = self.validate_chain(head, dma_window)?;
        self.set_chain_in_flight(head, true)?;

        let ring_idx = Self::ring_slot(self.avail_idx);
        let slot = self.avail_ring.get_mut(ring_idx).ok_or(Errno::Erange)?;
        *slot = head;
        let published = self.avail_idx;
        self.avail_idx = self.avail_idx.wrapping_add(1);
        Ok(published)
    }

    /// Device-side: consumes the next available descriptor chain head index.
    pub fn pop_avail(&mut self) -> Option<u16> {
        if self.available_pending() == 0 {
            return None;
        }
        let ring_idx = Self::ring_slot(self.last_avail_idx);
        let head = self.avail_ring.get(ring_idx).copied()?;
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        Some(head)
    }

    /// Device-side: completes an in-flight chain and publishes `VringUsedElem` to the used ring.
    pub fn push_used(&mut self, head: u16, bytes_written: u32) -> Result<u16, Errno> {
        let qsize = Self::queue_size_u16()?;
        if head >= qsize {
            return Err(Errno::Erange);
        }
        if self.used_pending() >= qsize {
            return Err(Errno::Eagain);
        }
        let summary = self.validate_chain(head, None)?;
        if u64::from(bytes_written) > summary.writable_bytes {
            return Err(Errno::Eoverflow);
        }
        let head_in_flight = self
            .desc_in_flight
            .get(usize::from(head))
            .copied()
            .ok_or(Errno::Erange)?;
        if !head_in_flight {
            return Err(Errno::Enoent);
        }

        self.set_chain_in_flight(head, false)?;
        let ring_idx = Self::ring_slot(self.used_idx);
        let slot = self.used_ring.get_mut(ring_idx).ok_or(Errno::Erange)?;
        *slot = VringUsedElem {
            id: u32::from(head),
            len: bytes_written,
        };
        let published = self.used_idx;
        self.used_idx = self.used_idx.wrapping_add(1);
        Ok(published)
    }

    /// Driver-side: consumes the next completed element from the used ring.
    pub fn pop_used(&mut self) -> Option<VringUsedElem> {
        if self.used_pending() == 0 {
            return None;
        }
        let ring_idx = Self::ring_slot(self.last_used_idx);
        let elem = self.used_ring.get(ring_idx).copied()?;
        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        Some(elem)
    }

    /// Resets all descriptors, rings, and indices to the initial empty state.
    pub fn reset(&mut self) {
        self.descs = [const {
            VringDesc {
                addr: DmaAddr(0),
                len: 0,
                flags: 0,
                next: 0,
            }
        }; Q];
        self.desc_allocated = [false; Q];
        self.desc_in_flight = [false; Q];
        self.avail_flags = 0;
        self.avail_idx = 0;
        self.last_avail_idx = 0;
        self.avail_ring = [0u16; Q];
        self.used_flags = 0;
        self.used_idx = 0;
        self.last_used_idx = 0;
        self.used_ring = [const { VringUsedElem { id: 0, len: 0 } }; Q];
        self.in_flight_count = 0;
    }

    /// Verifies all structural invariants of the split virtqueue.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let qsize = Self::queue_size_u16()?;
        if Q == 0 || !Q.is_power_of_two() {
            return Err(Errno::Einval);
        }
        if self.available_pending() > qsize || self.used_pending() > qsize {
            return Err(Errno::Eoverflow);
        }
        let mut counted_in_flight = 0usize;
        for idx in 0..Q {
            let in_flight = self.desc_in_flight.get(idx).copied().ok_or(Errno::Erange)?;
            let alloc = self.desc_allocated.get(idx).copied().ok_or(Errno::Erange)?;
            if in_flight {
                if !alloc {
                    return Err(Errno::Einval);
                }
                counted_in_flight = counted_in_flight.saturating_add(1);
            }
            if alloc {
                let desc = self.descs.get(idx).copied().ok_or(Errno::Erange)?;
                desc.validate(qsize, None)?;
            }
        }
        if counted_in_flight != self.in_flight_count {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes a deterministic FNV-1a 64-bit digest of the virtqueue state.
    #[must_use]
    pub fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        self.write_digest(&mut h);
        h.finish()
    }

    pub(crate) fn write_digest(&self, h: &mut DeterministicHasher) {
        h.write_u32(u32::from(self.avail_flags));
        h.write_u32(u32::from(self.avail_idx));
        h.write_u32(u32::from(self.last_avail_idx));
        h.write_u32(u32::from(self.used_flags));
        h.write_u32(u32::from(self.used_idx));
        h.write_u32(u32::from(self.last_used_idx));
        h.write_u64(u64::try_from(self.in_flight_count).unwrap_or(0));
        for &slot in &self.avail_ring {
            h.write_u32(u32::from(slot));
        }
        for elem in &self.used_ring {
            h.write_u32(elem.id);
            h.write_u32(elem.len);
        }
        for idx in 0..Q {
            if let (Some(&alloc), Some(&in_flight), Some(desc)) = (
                self.desc_allocated.get(idx),
                self.desc_in_flight.get(idx),
                self.descs.get(idx),
            ) {
                h.write_bytes(&[u8::from(alloc), u8::from(in_flight)]);
                if alloc {
                    h.write_u64(desc.addr.0);
                    h.write_u32(desc.len);
                    h.write_u32(u32::from(desc.flags));
                    h.write_u32(u32::from(desc.next));
                }
            }
        }
    }
}
