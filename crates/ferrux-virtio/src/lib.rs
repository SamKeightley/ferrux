#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation VirtIO split virtqueue ring model.
//!
//! Provides little-endian wire codecs for 16-byte `VirtqDesc` and 8-byte
//! `VirtqUsedElem`, a fixed-capacity `SplitVirtqueue<const QSIZE: usize>` with
//! cycle- and bounds-checked descriptor chain walks, available/used ring
//! wraparound accounting, and a deterministic FNV-1a `hash_state()` helper.

use ferrux_types::{DeterministicHasher, Errno};

// VirtIO descriptor flag bits (VirtIO 1.2 spec Section 2.7.5).
pub const VRING_DESC_F_NEXT: u16 = 1 << 0;
pub const VRING_DESC_F_WRITE: u16 = 1 << 1;
pub const VRING_DESC_F_INDIRECT: u16 = 1 << 2;

/// Wire size of a VirtIO split virtqueue descriptor in bytes.
pub const VIRTQ_DESC_LEN: usize = 16;

/// Wire size of a VirtIO used ring element in bytes.
pub const VIRTQ_USED_ELEM_LEN: usize = 8;

/// 16-byte little-endian split virtqueue descriptor (`struct virtq_desc`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct VirtqDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

impl VirtqDesc {
    /// Returns `true` if `VRING_DESC_F_NEXT` is set.
    #[must_use]
    pub const fn has_next(self) -> bool {
        (self.flags & VRING_DESC_F_NEXT) != 0
    }

    /// Returns `true` if `VRING_DESC_F_WRITE` is set (device-writable buffer).
    #[must_use]
    pub const fn is_write(self) -> bool {
        (self.flags & VRING_DESC_F_WRITE) != 0
    }

    /// Returns `true` if `VRING_DESC_F_INDIRECT` is set.
    #[must_use]
    pub const fn is_indirect(self) -> bool {
        (self.flags & VRING_DESC_F_INDIRECT) != 0
    }

    /// Encodes into a 16-byte little-endian wire buffer.
    #[must_use]
    pub const fn encode(self) -> [u8; VIRTQ_DESC_LEN] {
        let a = self.addr.to_le_bytes();
        let l = self.len.to_le_bytes();
        let f = self.flags.to_le_bytes();
        let n = self.next.to_le_bytes();
        [
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], l[0], l[1], l[2], l[3], f[0], f[1],
            n[0], n[1],
        ]
    }

    /// Decodes a 16-byte little-endian descriptor, returning `Errno::Einval` if
    /// `buf` is shorter than 16 bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        let a_bytes: [u8; 8] = buf
            .get(0..8)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let l_bytes: [u8; 4] = buf
            .get(8..12)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let f_bytes: [u8; 2] = buf
            .get(12..14)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let n_bytes: [u8; 2] = buf
            .get(14..16)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        Ok(Self {
            addr: u64::from_le_bytes(a_bytes),
            len: u32::from_le_bytes(l_bytes),
            flags: u16::from_le_bytes(f_bytes),
            next: u16::from_le_bytes(n_bytes),
        })
    }

    fn write_hash(self, h: &mut DeterministicHasher) {
        h.write_u64(self.addr);
        h.write_u32(self.len);
        h.write_u32(u32::from(self.flags));
        h.write_u32(u32::from(self.next));
    }
}

/// 8-byte little-endian used ring element (`struct virtq_used_elem`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct VirtqUsedElem {
    pub id: u32,
    pub len: u32,
}

impl VirtqUsedElem {
    /// Encodes into an 8-byte little-endian wire buffer.
    #[must_use]
    pub const fn encode(self) -> [u8; VIRTQ_USED_ELEM_LEN] {
        let i = self.id.to_le_bytes();
        let l = self.len.to_le_bytes();
        [i[0], i[1], i[2], i[3], l[0], l[1], l[2], l[3]]
    }

    /// Decodes an 8-byte little-endian used ring element, returning `Errno::Einval`
    /// if `buf` is shorter than 8 bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        let i_bytes: [u8; 4] = buf
            .get(0..4)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let l_bytes: [u8; 4] = buf
            .get(4..8)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        Ok(Self {
            id: u32::from_le_bytes(i_bytes),
            len: u32::from_le_bytes(l_bytes),
        })
    }

    fn write_hash(self, h: &mut DeterministicHasher) {
        h.write_u32(self.id);
        h.write_u32(self.len);
    }
}

/// Deterministic, fixed-capacity VirtIO split virtqueue.
#[derive(Debug)]
pub struct SplitVirtqueue<const QSIZE: usize = 64> {
    descs: [VirtqDesc; QSIZE],
    avail_ring: [u16; QSIZE],
    avail_idx: u16,
    last_avail_idx: u16,
    used_ring: [VirtqUsedElem; QSIZE],
    used_idx: u16,
    last_used_idx: u16,
}

impl<const QSIZE: usize> Default for SplitVirtqueue<QSIZE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const QSIZE: usize> SplitVirtqueue<QSIZE> {
    /// Creates an empty split virtqueue with zeroed descriptor, available, and
    /// used rings.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            descs: [const {
                VirtqDesc {
                    addr: 0,
                    len: 0,
                    flags: 0,
                    next: 0,
                }
            }; QSIZE],
            avail_ring: [0u16; QSIZE],
            avail_idx: 0,
            last_avail_idx: 0,
            used_ring: [const { VirtqUsedElem { id: 0, len: 0 } }; QSIZE],
            used_idx: 0,
            last_used_idx: 0,
        }
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        QSIZE
    }

    /// Number of unconsumed entries in the available ring.
    #[must_use]
    pub const fn avail_pending(&self) -> usize {
        self.avail_idx.wrapping_sub(self.last_avail_idx) as usize
    }

    /// Number of unconsumed entries in the used ring.
    #[must_use]
    pub const fn used_pending(&self) -> usize {
        self.used_idx.wrapping_sub(self.last_used_idx) as usize
    }

    /// Returns `true` when no entries are waiting in the available ring.
    #[must_use]
    pub const fn is_avail_empty(&self) -> bool {
        self.avail_pending() == 0
    }

    /// Returns `true` when no completions are waiting in the used ring.
    #[must_use]
    pub const fn is_used_empty(&self) -> bool {
        self.used_pending() == 0
    }

    /// Resets all descriptors, rings, and indices to the initial empty state.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    fn slot_index(idx: u16) -> Result<usize, Errno> {
        if QSIZE == 0 {
            return Err(Errno::Einval);
        }
        usize::from(idx).checked_rem(QSIZE).ok_or(Errno::Einval)
    }

    /// Writes a descriptor entry at `index` (`0..QSIZE`).
    pub fn set_desc(&mut self, index: u16, desc: VirtqDesc) -> Result<(), Errno> {
        let slot = self.descs.get_mut(usize::from(index)).ok_or(Errno::Einval)?;
        *slot = desc;
        Ok(())
    }

    /// Reads the descriptor entry at `index` (`0..QSIZE`).
    pub fn get_desc(&self, index: u16) -> Result<VirtqDesc, Errno> {
        self.descs.get(usize::from(index)).copied().ok_or(Errno::Einval)
    }

    /// Validates a descriptor chain starting at `head`, rejecting out-of-bounds
    /// indices and cycles with `Errno::Einval`.
    ///
    /// Returns `(desc_count, total_byte_len)`.
    pub fn validate_chain(&self, head: u16) -> Result<(usize, u64), Errno> {
        if QSIZE == 0 {
            return Err(Errno::Einval);
        }
        let mut visited = [false; QSIZE];
        let mut cur = head;
        let mut count = 0usize;
        let mut total_bytes = 0u64;

        loop {
            let idx = usize::from(cur);
            let seen = visited.get_mut(idx).ok_or(Errno::Einval)?;
            if *seen {
                return Err(Errno::Einval);
            }
            *seen = true;

            let desc = self.descs.get(idx).copied().ok_or(Errno::Einval)?;
            count = count.saturating_add(1);
            total_bytes = total_bytes
                .checked_add(u64::from(desc.len))
                .ok_or(Errno::Einval)?;

            if !desc.has_next() {
                break;
            }
            cur = desc.next;
        }
        Ok((count, total_bytes))
    }

    /// Publishes a descriptor chain head into the available ring.
    ///
    /// Validates the chain first (rejecting out-of-bounds/cycles with
    /// `Errno::Einval`) and returns `Errno::Enospc` if the ring is full.
    pub fn push_avail(&mut self, head: u16) -> Result<(), Errno> {
        self.validate_chain(head)?;
        if self.avail_pending() >= QSIZE {
            return Err(Errno::Enospc);
        }
        let slot_idx = Self::slot_index(self.avail_idx)?;
        let slot = self.avail_ring.get_mut(slot_idx).ok_or(Errno::Einval)?;
        *slot = head;
        self.avail_idx = self.avail_idx.wrapping_add(1);
        Ok(())
    }

    /// Pops the next available descriptor chain head for device processing.
    ///
    /// Returns `Errno::Eagain` when no entries are available.
    pub fn pop_avail(&mut self) -> Result<u16, Errno> {
        if self.avail_pending() == 0 {
            return Err(Errno::Eagain);
        }
        let slot_idx = Self::slot_index(self.last_avail_idx)?;
        let head = self.avail_ring.get(slot_idx).copied().ok_or(Errno::Einval)?;
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        Ok(head)
    }

    /// Records a completed buffer in the used ring.
    ///
    /// Returns `Errno::Einval` if `elem.id` is out of bounds, or `Errno::Enospc`
    /// if the used ring is full.
    pub fn push_used(&mut self, elem: VirtqUsedElem) -> Result<(), Errno> {
        let id = usize::try_from(elem.id).map_err(|_| Errno::Einval)?;
        if id >= QSIZE {
            return Err(Errno::Einval);
        }
        if self.used_pending() >= QSIZE {
            return Err(Errno::Enospc);
        }
        let slot_idx = Self::slot_index(self.used_idx)?;
        let slot = self.used_ring.get_mut(slot_idx).ok_or(Errno::Einval)?;
        *slot = elem;
        self.used_idx = self.used_idx.wrapping_add(1);
        Ok(())
    }

    /// Pops the next completed buffer from the used ring.
    ///
    /// Returns `Errno::Eagain` when no completions are pending.
    pub fn pop_used(&mut self) -> Result<VirtqUsedElem, Errno> {
        if self.used_pending() == 0 {
            return Err(Errno::Eagain);
        }
        let slot_idx = Self::slot_index(self.last_used_idx)?;
        let elem = self.used_ring.get(slot_idx).copied().ok_or(Errno::Einval)?;
        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        Ok(elem)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all descriptors, rings,
    /// and ring indices.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(u32::from(self.avail_idx));
        h.write_u32(u32::from(self.last_avail_idx));
        h.write_u32(u32::from(self.used_idx));
        h.write_u32(u32::from(self.last_used_idx));
        for &d in &self.descs {
            d.write_hash(&mut h);
        }
        for &a in &self.avail_ring {
            h.write_u32(u32::from(a));
        }
        for &u in &self.used_ring {
            u.write_hash(&mut h);
        }
        h.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_capacity_queue_rejects_operations() {
        let mut vq: SplitVirtqueue<0> = SplitVirtqueue::new();
        assert_eq!(vq.capacity(), 0);
        assert!(vq.is_avail_empty());
        assert!(vq.is_used_empty());
        assert_eq!(vq.validate_chain(0), Err(Errno::Einval));
        assert_eq!(vq.set_desc(0, VirtqDesc::default()), Err(Errno::Einval));
        assert_eq!(vq.get_desc(0), Err(Errno::Einval));
        assert_eq!(vq.push_avail(0), Err(Errno::Einval));
        assert_eq!(vq.pop_avail(), Err(Errno::Eagain));
        assert_eq!(vq.push_used(VirtqUsedElem::default()), Err(Errno::Einval));
        assert_eq!(vq.pop_used(), Err(Errno::Eagain));
    }

    #[test]
    fn reset_restores_initial_state_and_digest() {
        let mut vq: SplitVirtqueue<4> = SplitVirtqueue::new();
        let initial_hash = vq.hash_state();
        vq.set_desc(
            0,
            VirtqDesc {
                addr: 0x4000,
                len: 512,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        )
        .unwrap();
        vq.push_avail(0).unwrap();
        vq.push_used(VirtqUsedElem { id: 0, len: 512 }).unwrap();
        assert!(!vq.is_avail_empty());
        assert!(!vq.is_used_empty());
        assert_ne!(vq.hash_state(), initial_hash);

        vq.reset();
        assert!(vq.is_avail_empty());
        assert!(vq.is_used_empty());
        assert_eq!(vq.hash_state(), initial_hash);
    }

    #[test]
    fn desc_wire_layout_is_strictly_little_endian() {
        let desc = VirtqDesc {
            addr: 0x0102_0304_0506_0708,
            len: 0x1122_3344,
            flags: 0x0003,
            next: 0x0005,
        };
        let bytes = desc.encode();
        assert_eq!(
            bytes,
            [
                0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x44, 0x33, 0x22, 0x11, 0x03, 0x00,
                0x05, 0x00
            ]
        );
    }
}
