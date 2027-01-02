#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, fixed-capacity IOMMU domain and IOVA translation table.
//!
//! Provides isolated DMA translation domains, device attach/detach tracking,
//! page-aligned `map`/`unmap` with overlap and overflow rejection, permission-
//! checked `translate` with a bounded fault log, and a deterministic FNV-1a
//! `hash_state()` helper.

use ferrux_types::{DeterministicHasher, Errno, PAGE_MASK};

/// Unique identifier for an IOMMU translation domain.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainId(pub u32);

/// Opaque device identifier (e.g., PCI requester ID / BDF).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(pub u32);

/// I/O Virtual Address (device-visible DMA address).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Iova(pub u64);

/// Host physical address.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhysAddr(pub u64);

/// Access kind requested during DMA translation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum IommuAccess {
    Read,
    Write,
    Exec,
}

impl IommuAccess {
    const fn tag(self) -> u32 {
        match self {
            Self::Read => 1,
            Self::Write => 2,
            Self::Exec => 3,
        }
    }
}

/// Permission bitmask for an IOMMU page-aligned mapping.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct IommuPerms(u8);

impl IommuPerms {
    pub const NONE: Self = Self(0);
    pub const READ: u8 = 1 << 0;
    pub const WRITE: u8 = 1 << 1;
    pub const EXEC: u8 = 1 << 2;
    pub const ALL: u8 = Self::READ | Self::WRITE | Self::EXEC;

    /// Validates raw permission bits, rejecting unknown bits with `Errno::Einval`.
    pub const fn from_raw(raw: u8) -> Result<Self, Errno> {
        if (raw & !Self::ALL) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    /// Returns the raw bit representation.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Returns `true` if the mapping allows `access`.
    #[must_use]
    pub const fn allows(self, access: IommuAccess) -> bool {
        let bit = match access {
            IommuAccess::Read => Self::READ,
            IommuAccess::Write => Self::WRITE,
            IommuAccess::Exec => Self::EXEC,
        };
        (self.0 & bit) != 0
    }
}

/// Reason a DMA translation request faulted.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum FaultReason {
    UnattachedDevice,
    Unmapped,
    PermissionDenied,
}

impl FaultReason {
    const fn tag(self) -> u32 {
        match self {
            Self::UnattachedDevice => 1,
            Self::Unmapped => 2,
            Self::PermissionDenied => 3,
        }
    }
}

/// Bounded fault-log record emitted on failed `translate` calls.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FaultRecord {
    pub seq: u64,
    pub dev_id: DeviceId,
    pub domain_id: Option<DomainId>,
    pub iova: Iova,
    pub access: IommuAccess,
    pub reason: FaultReason,
}

impl FaultRecord {
    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u64(self.seq);
        h.write_u32(self.dev_id.0);
        match self.domain_id {
            None => h.write_u32(0),
            Some(d) => {
                h.write_u32(1);
                h.write_u32(d.0);
            }
        }
        h.write_u64(self.iova.0);
        h.write_u32(self.access.tag());
        h.write_u32(self.reason.tag());
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct Mapping {
    iova: u64,
    paddr: u64,
    size: u64,
    perms: IommuPerms,
}

impl Mapping {
    fn overlaps(&self, other_iova: u64, other_size: u64) -> bool {
        let Some(self_end) = self.iova.checked_add(self.size) else {
            return true;
        };
        let Some(other_end) = other_iova.checked_add(other_size) else {
            return true;
        };
        self.iova < other_end && other_iova < self_end
    }

    fn paddr_overlaps(&self, other_paddr: u64, other_size: u64) -> bool {
        let Some(self_end) = self.paddr.checked_add(self.size) else {
            return true;
        };
        let Some(other_end) = other_paddr.checked_add(other_size) else {
            return true;
        };
        self.paddr < other_end && other_paddr < self_end
    }

    fn contains(&self, addr: u64) -> bool {
        match self.iova.checked_add(self.size) {
            Some(end) => addr >= self.iova && addr < end,
            None => false,
        }
    }

    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u64(self.iova);
        h.write_u64(self.paddr);
        h.write_u64(self.size);
        h.write_u32(u32::from(self.perms.raw()));
    }
}

#[derive(Debug)]
struct Domain<const MAX_MAPS: usize> {
    id: DomainId,
    mappings: [Option<Mapping>; MAX_MAPS],
    map_len: usize,
}

impl<const MAX_MAPS: usize> Domain<MAX_MAPS> {
    const fn new(id: DomainId) -> Self {
        Self {
            id,
            mappings: [const { None }; MAX_MAPS],
            map_len: 0,
        }
    }

    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u32(self.id.0);
        h.write_u64(u64::try_from(self.map_len).unwrap_or(u64::MAX));

        // Canonical ascending IOVA order for insertion-order independence.
        let mut last_iova: Option<u64> = None;
        loop {
            let mut next_map: Option<&Mapping> = None;
            for m in self.mappings.iter().flatten() {
                let after = match last_iova {
                    None => true,
                    Some(prev) => m.iova > prev,
                };
                if after {
                    let take = match next_map {
                        None => true,
                        Some(best) => m.iova < best.iova,
                    };
                    if take {
                        next_map = Some(m);
                    }
                }
            }
            let Some(m) = next_map else {
                break;
            };
            m.write_hash(h);
            last_iova = Some(m.iova);
        }
    }
}

const fn validate_range(iova: Iova, paddr: PhysAddr, size: u64) -> Result<(), Errno> {
    if size == 0 {
        return Err(Errno::Einval);
    }
    if (iova.0 & PAGE_MASK) != 0 || (paddr.0 & PAGE_MASK) != 0 || (size & PAGE_MASK) != 0 {
        return Err(Errno::Einval);
    }
    if iova.0.checked_add(size).is_none() || paddr.0.checked_add(size).is_none() {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// Deterministic, fixed-capacity IOMMU controller managing isolated domains,
/// device bindings, page-aligned IOVA mappings, and a bounded fault log.
#[derive(Debug)]
pub struct Iommu<
    const MAX_DOMAINS: usize = 8,
    const MAX_MAPS: usize = 32,
    const MAX_DEVS: usize = 16,
    const MAX_FAULTS: usize = 32,
> {
    domains: [Option<Domain<MAX_MAPS>>; MAX_DOMAINS],
    devices: [Option<(DeviceId, DomainId)>; MAX_DEVS],
    faults: [Option<FaultRecord>; MAX_FAULTS],
    fault_len: usize,
    next_domain_id: u32,
    next_fault_seq: u64,
}

impl<
    const MAX_DOMAINS: usize,
    const MAX_MAPS: usize,
    const MAX_DEVS: usize,
    const MAX_FAULTS: usize,
> Default for Iommu<MAX_DOMAINS, MAX_MAPS, MAX_DEVS, MAX_FAULTS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<
    const MAX_DOMAINS: usize,
    const MAX_MAPS: usize,
    const MAX_DEVS: usize,
    const MAX_FAULTS: usize,
> Iommu<MAX_DOMAINS, MAX_MAPS, MAX_DEVS, MAX_FAULTS>
{
    /// Creates an empty fixed-capacity IOMMU state machine.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            domains: [const { None }; MAX_DOMAINS],
            devices: [const { None }; MAX_DEVS],
            faults: [const { None }; MAX_FAULTS],
            fault_len: 0,
            next_domain_id: 1,
            next_fault_seq: 1,
        }
    }

    fn find_domain_index(&self, domain_id: DomainId) -> Option<usize> {
        self.domains
            .iter()
            .position(|slot| matches!(slot, Some(d) if d.id == domain_id))
    }

    fn find_device_index(&self, dev_id: DeviceId) -> Option<usize> {
        self.devices
            .iter()
            .position(|slot| matches!(slot, Some((d, _)) if *d == dev_id))
    }

    fn record_fault(
        &mut self,
        dev_id: DeviceId,
        domain_id: Option<DomainId>,
        iova: Iova,
        access: IommuAccess,
        reason: FaultReason,
    ) {
        let seq = self.next_fault_seq;
        self.next_fault_seq = self.next_fault_seq.saturating_add(1);
        if let Some(slot) = self.faults.get_mut(self.fault_len) {
            *slot = Some(FaultRecord {
                seq,
                dev_id,
                domain_id,
                iova,
                access,
                reason,
            });
            self.fault_len = self.fault_len.saturating_add(1);
        }
    }

    /// Allocates a new isolated IOMMU translation domain.
    pub fn create_domain(&mut self) -> Result<DomainId, Errno> {
        let free_idx = self
            .domains
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Enospc)?;
        let id = DomainId(self.next_domain_id);
        self.next_domain_id = self.next_domain_id.checked_add(1).ok_or(Errno::Eoverflow)?;
        if let Some(slot) = self.domains.get_mut(free_idx) {
            *slot = Some(Domain::new(id));
        }
        Ok(id)
    }

    /// Attaches `dev_id` to `domain_id`.
    pub fn attach_device(&mut self, domain_id: DomainId, dev_id: DeviceId) -> Result<(), Errno> {
        if self.find_domain_index(domain_id).is_none() {
            return Err(Errno::Enoent);
        }
        if self.find_device_index(dev_id).is_some() {
            return Err(Errno::Ebusy);
        }
        let free_idx = self
            .devices
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Enospc)?;
        if let Some(slot) = self.devices.get_mut(free_idx) {
            *slot = Some((dev_id, domain_id));
        }
        Ok(())
    }

    /// Detaches `dev_id` from its current domain and returns that domain ID.
    pub fn detach_device(&mut self, dev_id: DeviceId) -> Result<DomainId, Errno> {
        let idx = self.find_device_index(dev_id).ok_or(Errno::Enoent)?;
        let domain_id = self
            .devices
            .get(idx)
            .and_then(|s| *s)
            .map(|(_, d)| d)
            .ok_or(Errno::Enoent)?;
        if let Some(slot) = self.devices.get_mut(idx) {
            *slot = None;
        }
        Ok(domain_id)
    }

    /// Returns the domain currently attached to `dev_id`, if any.
    #[must_use]
    pub fn device_domain(&self, dev_id: DeviceId) -> Option<DomainId> {
        let idx = self.find_device_index(dev_id)?;
        self.devices.get(idx).and_then(|s| *s).map(|(_, d)| d)
    }

    /// Maps a page-aligned IOVA range `[iova, iova + size)` to `[paddr, paddr + size)`.
    ///
    /// Rejects overlapping IOVAs within `domain_id` (`Errno::Eexist`) and cross-domain
    /// physical-address aliasing (`Errno::Ebusy`).
    pub fn map(
        &mut self,
        domain_id: DomainId,
        iova: Iova,
        paddr: PhysAddr,
        size: u64,
        perms: IommuPerms,
    ) -> Result<(), Errno> {
        validate_range(iova, paddr, size)?;
        let didx = self.find_domain_index(domain_id).ok_or(Errno::Enoent)?;

        // Reject cross-domain physical-address aliasing before mutating any domain.
        for other in self.domains.iter().flatten() {
            if other.id != domain_id
                && other
                    .mappings
                    .iter()
                    .flatten()
                    .any(|m| m.paddr_overlaps(paddr.0, size))
            {
                return Err(Errno::Ebusy);
            }
        }

        let domain = self
            .domains
            .get_mut(didx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;

        if domain
            .mappings
            .iter()
            .flatten()
            .any(|m| m.overlaps(iova.0, size))
        {
            return Err(Errno::Eexist);
        }

        let free_idx = domain
            .mappings
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Enospc)?;
        if let Some(slot) = domain.mappings.get_mut(free_idx) {
            *slot = Some(Mapping {
                iova: iova.0,
                paddr: paddr.0,
                size,
                perms,
            });
            domain.map_len = domain.map_len.saturating_add(1);
        }
        Ok(())
    }

    /// Unmaps an exact previously mapped range `(iova, size)` from `domain_id`.
    pub fn unmap(&mut self, domain_id: DomainId, iova: Iova, size: u64) -> Result<(), Errno> {
        validate_range(iova, PhysAddr(0), size)?;
        let didx = self.find_domain_index(domain_id).ok_or(Errno::Enoent)?;
        let domain = self
            .domains
            .get_mut(didx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;

        let midx = domain
            .mappings
            .iter()
            .position(|slot| matches!(slot, Some(m) if m.iova == iova.0 && m.size == size))
            .ok_or(Errno::Enoent)?;
        if let Some(slot) = domain.mappings.get_mut(midx) {
            *slot = None;
            domain.map_len = domain.map_len.saturating_sub(1);
        }
        Ok(())
    }

    /// Translates a DMA access from `dev_id` at `iova` into a host `PhysAddr`,
    /// recording a bounded fault log entry on any failure.
    pub fn translate(
        &mut self,
        dev_id: DeviceId,
        iova: Iova,
        access: IommuAccess,
    ) -> Result<PhysAddr, Errno> {
        let Some(domain_id) = self.device_domain(dev_id) else {
            self.record_fault(dev_id, None, iova, access, FaultReason::UnattachedDevice);
            return Err(Errno::Enoent);
        };
        let Some(didx) = self.find_domain_index(domain_id) else {
            self.record_fault(
                dev_id,
                Some(domain_id),
                iova,
                access,
                FaultReason::UnattachedDevice,
            );
            return Err(Errno::Enoent);
        };
        let lookup = self
            .domains
            .get(didx)
            .and_then(Option::as_ref)
            .and_then(|d| d.mappings.iter().flatten().find(|m| m.contains(iova.0)))
            .copied();

        let Some(mapping) = lookup else {
            self.record_fault(dev_id, Some(domain_id), iova, access, FaultReason::Unmapped);
            return Err(Errno::Efault);
        };
        if !mapping.perms.allows(access) {
            self.record_fault(
                dev_id,
                Some(domain_id),
                iova,
                access,
                FaultReason::PermissionDenied,
            );
            return Err(Errno::Eacces);
        }
        let off = iova.0.checked_sub(mapping.iova).ok_or(Errno::Efault)?;
        let paddr = mapping.paddr.checked_add(off).ok_or(Errno::Efault)?;
        Ok(PhysAddr(paddr))
    }

    /// Translates and validates every page covering `[iova, iova + len)` for `dev_id`
    /// under `access`, returning the starting host `PhysAddr` if the entire range is mapped
    /// and permitted. Records a fault for the first failing page on error.
    pub fn translate_range(
        &mut self,
        dev_id: DeviceId,
        iova: Iova,
        len: u64,
        access: IommuAccess,
    ) -> Result<PhysAddr, Errno> {
        if len == 0 {
            return Err(Errno::Einval);
        }
        let end = iova.0.checked_add(len).ok_or(Errno::Eoverflow)?;
        let Some(domain_id) = self.device_domain(dev_id) else {
            self.record_fault(dev_id, None, iova, access, FaultReason::UnattachedDevice);
            return Err(Errno::Enoent);
        };
        let Some(didx) = self.find_domain_index(domain_id) else {
            self.record_fault(
                dev_id,
                Some(domain_id),
                iova,
                access,
                FaultReason::UnattachedDevice,
            );
            return Err(Errno::Enoent);
        };

        let mut cursor = iova.0;
        let mut first_pa: Option<PhysAddr> = None;
        while cursor < end {
            let lookup = self
                .domains
                .get(didx)
                .and_then(Option::as_ref)
                .and_then(|d| d.mappings.iter().flatten().find(|m| m.contains(cursor)))
                .copied();
            let Some(mapping) = lookup else {
                self.record_fault(
                    dev_id,
                    Some(domain_id),
                    Iova(cursor),
                    access,
                    FaultReason::Unmapped,
                );
                return Err(Errno::Efault);
            };
            if !mapping.perms.allows(access) {
                self.record_fault(
                    dev_id,
                    Some(domain_id),
                    Iova(cursor),
                    access,
                    FaultReason::PermissionDenied,
                );
                return Err(Errno::Eacces);
            }
            if first_pa.is_none() {
                let off = cursor.checked_sub(mapping.iova).ok_or(Errno::Efault)?;
                let paddr = mapping.paddr.checked_add(off).ok_or(Errno::Efault)?;
                first_pa = Some(PhysAddr(paddr));
            }
            let map_end = mapping
                .iova
                .checked_add(mapping.size)
                .ok_or(Errno::Efault)?;
            if map_end <= cursor {
                return Err(Errno::Efault);
            }
            cursor = map_end;
        }
        first_pa.ok_or(Errno::Efault)
    }

    /// Number of fault entries recorded in the fault log.
    #[must_use]
    pub const fn fault_count(&self) -> usize {
        self.fault_len
    }

    /// Returns the recorded fault at `index`, if present.
    #[must_use]
    pub fn fault_entry(&self, index: usize) -> Option<FaultRecord> {
        self.faults.get(index).and_then(|e| *e)
    }

    /// Clears the bounded fault log.
    pub fn clear_faults(&mut self) {
        self.faults = [const { None }; MAX_FAULTS];
        self.fault_len = 0;
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all domains, mappings,
    /// device bindings, and recorded faults.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.next_domain_id);
        h.write_u64(self.next_fault_seq);

        // Domains in ascending DomainId order.
        let mut last_dom: Option<u32> = None;
        loop {
            let mut next_dom: Option<&Domain<MAX_MAPS>> = None;
            for d in self.domains.iter().flatten() {
                let after = match last_dom {
                    None => true,
                    Some(prev) => d.id.0 > prev,
                };
                if after {
                    let take = match next_dom {
                        None => true,
                        Some(best) => d.id.0 < best.id.0,
                    };
                    if take {
                        next_dom = Some(d);
                    }
                }
            }
            let Some(d) = next_dom else {
                break;
            };
            d.write_hash(&mut h);
            last_dom = Some(d.id.0);
        }

        // Devices in ascending DeviceId order.
        let mut last_dev: Option<u32> = None;
        loop {
            let mut next_dev: Option<(DeviceId, DomainId)> = None;
            for &(dev, dom) in self.devices.iter().flatten() {
                let after = match last_dev {
                    None => true,
                    Some(prev) => dev.0 > prev,
                };
                if after {
                    let take = match next_dev {
                        None => true,
                        Some((best_dev, _)) => dev.0 < best_dev.0,
                    };
                    if take {
                        next_dev = Some((dev, dom));
                    }
                }
            }
            let Some((dev, dom)) = next_dev else {
                break;
            };
            h.write_u32(dev.0);
            h.write_u32(dom.0);
            last_dev = Some(dev.0);
        }

        // Fault log in chronological order.
        h.write_u64(u64::try_from(self.fault_len).unwrap_or(u64::MAX));
        for f in self.faults.iter().flatten() {
            f.write_hash(&mut h);
        }

        h.finish()
    }
}
