//! Deterministic, zero-allocation Linux VFIO IOMMU group/container and DMA
//! mapping table model.
//!
//! Enforces 4 KiB page alignment, non-zero sizes, checked address-range
//! arithmetic, non-overlapping IOVA mappings, attached group tracking,
//! permission-checked IOVA translation, and deterministic FNV-1a state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Required alignment and granularity for VFIO DMA mappings (4 KiB).
pub const VFIO_PAGE_SIZE: u64 = 4096;
/// Device is permitted to read from the mapped host memory.
pub const VFIO_DMA_MAP_FLAG_READ: u32 = 1 << 0;
/// Device is permitted to write to the mapped host memory.
pub const VFIO_DMA_MAP_FLAG_WRITE: u32 = 1 << 1;

const VALID_MAP_FLAGS: u32 = VFIO_DMA_MAP_FLAG_READ | VFIO_DMA_MAP_FLAG_WRITE;

/// Default maximum number of IOMMU groups attached to a [`VfioContainer`].
pub const VFIO_MAX_GROUPS: usize = 8;
/// Default maximum number of DMA mappings stored in a [`VfioContainer`].
pub const VFIO_MAX_MAPS: usize = 32;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
const fn is_page_aligned(addr: u64) -> bool {
    addr & (VFIO_PAGE_SIZE - 1) == 0
}

/// A page-aligned VFIO DMA mapping descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfioDmaMap {
    /// I/O virtual address (base of device-visible range).
    pub iova: u64,
    /// Host virtual address backing the mapping.
    pub vaddr: u64,
    /// Size of the mapping in bytes (non-zero, page-aligned).
    pub size: u64,
    /// Access flags (`READ` and/or `WRITE`).
    pub flags: u32,
}

impl VfioDmaMap {
    /// Device read permission flag.
    pub const READ: u32 = VFIO_DMA_MAP_FLAG_READ;
    /// Device write permission flag.
    pub const WRITE: u32 = VFIO_DMA_MAP_FLAG_WRITE;

    /// Constructs and validates a new DMA mapping descriptor.
    pub fn new(iova: u64, vaddr: u64, size: u64, flags: u32) -> Result<Self, Errno> {
        let map = Self {
            iova,
            vaddr,
            size,
            flags,
        };
        map.validate()?;
        Ok(map)
    }

    /// Validates page alignment, non-zero size, flag bits, and range overflow.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.size == 0
            || !is_page_aligned(self.iova)
            || !is_page_aligned(self.vaddr)
            || !is_page_aligned(self.size)
            || (self.flags & !VALID_MAP_FLAGS) != 0
        {
            return Err(Errno::Einval);
        }
        let _ = self.iova.checked_add(self.size).ok_or(Errno::Einval)?;
        let _ = self.vaddr.checked_add(self.size).ok_or(Errno::Einval)?;
        Ok(())
    }

    /// Returns the exclusive end IOVA (`iova + size`) with overflow checking.
    pub fn iova_end(&self) -> Result<u64, Errno> {
        self.iova.checked_add(self.size).ok_or(Errno::Einval)
    }

    /// Returns `true` if this mapping's IOVA range overlaps `other`.
    pub fn overlaps(&self, other: &Self) -> Result<bool, Errno> {
        let a_end = self.iova_end()?;
        let b_end = other.iova_end()?;
        Ok(self.iova < b_end && other.iova < a_end)
    }
}

/// Fixed-capacity VFIO container tracking attached IOMMU groups and DMA maps.
#[derive(Clone, Copy, Debug)]
pub struct VfioContainer<const G: usize = VFIO_MAX_GROUPS, const M: usize = VFIO_MAX_MAPS> {
    groups: [Option<u32>; G],
    maps: [Option<VfioDmaMap>; M],
}

impl<const G: usize, const M: usize> Default for VfioContainer<G, M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const G: usize, const M: usize> VfioContainer<G, M> {
    /// Creates an empty VFIO container with no attached groups or DMA mappings.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            groups: [None; G],
            maps: [None; M],
        }
    }

    /// Attaches an IOMMU group ID to this container.
    ///
    /// Returns `Errno::Eexist` if `group_id` is already attached or
    /// `Errno::Enospc` if the group table is full.
    pub fn attach_group(&mut self, group_id: u32) -> Result<(), Errno> {
        if self.groups.iter().flatten().any(|&g| g == group_id) {
            return Err(Errno::Eexist);
        }
        let slot = self
            .groups
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        *slot = Some(group_id);
        Ok(())
    }

    /// Detaches an attached IOMMU group ID.
    ///
    /// Returns `Errno::Enoent` if `group_id` is not attached.
    pub fn detach_group(&mut self, group_id: u32) -> Result<(), Errno> {
        let slot = self
            .groups
            .iter_mut()
            .find(|s| **s == Some(group_id))
            .ok_or(Errno::Enoent)?;
        *slot = None;
        Ok(())
    }

    /// Returns `true` if `group_id` is currently attached.
    #[must_use]
    pub fn has_group(&self, group_id: u32) -> bool {
        self.groups.iter().flatten().any(|&g| g == group_id)
    }

    /// Returns the number of attached groups.
    #[must_use]
    pub fn group_count(&self) -> usize {
        self.groups.iter().filter(|s| s.is_some()).count()
    }

    /// Inserts a validated, non-overlapping DMA mapping into the container.
    ///
    /// Returns `Errno::Einval` if `map` is invalid, `Errno::Ebusy` if it
    /// overlaps an existing mapping, or `Errno::Enospc` if the map table is full.
    pub fn map_dma(&mut self, map: VfioDmaMap) -> Result<(), Errno> {
        map.validate()?;
        for existing in self.maps.iter().flatten() {
            if map.overlaps(existing)? {
                return Err(Errno::Ebusy);
            }
        }
        let slot = self
            .maps
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        *slot = Some(map);
        Ok(())
    }

    /// Removes the DMA mapping matching exact `(iova, size)`.
    ///
    /// Returns `Errno::Enoent` if no matching mapping exists.
    pub fn unmap_dma(&mut self, iova: u64, size: u64) -> Result<VfioDmaMap, Errno> {
        let slot = self
            .maps
            .iter_mut()
            .find(|s| s.is_some_and(|m| m.iova == iova && m.size == size))
            .ok_or(Errno::Enoent)?;
        slot.take().ok_or(Errno::Enoent)
    }

    /// Returns the number of active DMA mappings.
    #[must_use]
    pub fn map_count(&self) -> usize {
        self.maps.iter().filter(|s| s.is_some()).count()
    }

    /// Translates an IOVA range `[iova, iova + size)` into the backing host
    /// virtual address, verifying required access flags (`READ` and/or `WRITE`).
    ///
    /// Errors:
    /// - `Errno::Einval`: `size == 0`, unknown `req_flags`, or range overflow.
    /// - `Errno::Efault`: range is unmapped or extends past a mapping boundary.
    /// - `Errno::Eacces`: mapping lacks one or more requested `req_flags`.
    pub fn translate_iova(&self, iova: u64, size: u64, req_flags: u32) -> Result<u64, Errno> {
        if size == 0 || (req_flags & !VALID_MAP_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        let req_end = iova.checked_add(size).ok_or(Errno::Einval)?;
        for map in self.maps.iter().flatten() {
            let map_end = map.iova_end()?;
            if iova >= map.iova && req_end <= map_end {
                if (map.flags & req_flags) != req_flags {
                    return Err(Errno::Eacces);
                }
                let offset = iova.checked_sub(map.iova).ok_or(Errno::Efault)?;
                return map.vaddr.checked_add(offset).ok_or(Errno::Efault);
            }
        }
        Err(Errno::Efault)
    }

    /// Deterministic 64-bit FNV-1a hash of the container's groups and DMA maps.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        for slot in &self.groups {
            match slot {
                Some(g) => {
                    h = fnv1a_update(h, &[1]);
                    h = fnv1a_update(h, &g.to_le_bytes());
                }
                None => {
                    h = fnv1a_update(h, &[0]);
                }
            }
        }
        for slot in &self.maps {
            match slot {
                Some(m) => {
                    h = fnv1a_update(h, &[1]);
                    h = fnv1a_update(h, &m.iova.to_le_bytes());
                    h = fnv1a_update(h, &m.vaddr.to_le_bytes());
                    h = fnv1a_update(h, &m.size.to_le_bytes());
                    h = fnv1a_update(h, &m.flags.to_le_bytes());
                }
                None => {
                    h = fnv1a_update(h, &[0]);
                }
            }
        }
        h
    }
}
