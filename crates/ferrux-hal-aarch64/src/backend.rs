//! Deterministic Ring-B AArch64 mock backend implementing [`PageTableContract`].

use crate::gicv3::Gicv3State;
use crate::mmu::{MAX_PA_48, MAX_TTBR0_VA_48, PAGE_MASK_4K, PageDescriptor};
use crate::pl011::Pl011Mock;
use crate::sysreg::{EsrEl1, MairEl1, SpsrEl1, TcrEl1, Ttbr0El1, VbarEl1};
use ferrux_hal_tcb::{PageTableContract, PhysAddr};
use ferrux_types::{DeterministicHasher, Errno, Pid, ProtFlags, VirtAddr};

/// Single active page mapping entry inside [`Aarch64MockBackend`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MappingEntry {
    pub pid: Pid,
    pub va: VirtAddr,
    pub pa: PhysAddr,
    pub desc: PageDescriptor,
}

/// Deterministic Ring-B AArch64 mock backend holding system registers, a bounded 4 KiB
/// translation table map, GICv3 state, and PL011 UART state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aarch64MockBackend<const MAX_MAPPINGS: usize = 64> {
    pub ttbr0: Ttbr0El1,
    pub tcr: TcrEl1,
    pub mair: MairEl1,
    pub vbar: VbarEl1,
    pub spsr: SpsrEl1,
    pub last_esr: EsrEl1,
    pub gic: Gicv3State,
    pub uart: Pl011Mock,
    mappings: [Option<MappingEntry>; MAX_MAPPINGS],
    mapping_count: usize,
    tlb_flushes: u64,
    last_flush: Option<(Pid, VirtAddr, u64)>,
}

impl<const MAX_MAPPINGS: usize> Default for Aarch64MockBackend<MAX_MAPPINGS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_MAPPINGS: usize> Aarch64MockBackend<MAX_MAPPINGS> {
    /// Creates a deterministic default mock backend configured for 4 KiB granule, 48-bit VA/PA.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ttbr0: Ttbr0El1::from_raw(0),
            tcr: TcrEl1::new_4k_48bit(),
            mair: MairEl1::default_kernel(),
            vbar: VbarEl1::from_raw(0),
            spsr: SpsrEl1::default_el1h_masked(),
            last_esr: EsrEl1::from_raw(0),
            gic: Gicv3State::new(),
            uart: Pl011Mock::new(),
            mappings: [None; MAX_MAPPINGS],
            mapping_count: 0,
            tlb_flushes: 0,
            last_flush: None,
        }
    }

    /// Looks up the active [`PageDescriptor`] for `(pid, va)`.
    #[must_use]
    pub fn lookup(&self, pid: Pid, va: VirtAddr) -> Option<PageDescriptor> {
        for slot in &self.mappings {
            if let Some(entry) = slot
                && entry.pid == pid
                && entry.va == va
            {
                return Some(entry.desc);
            }
        }
        None
    }

    /// Number of active mapped pages.
    #[must_use]
    pub const fn mapping_count(&self) -> usize {
        self.mapping_count
    }

    /// Total number of completed TLB range invalidations.
    #[must_use]
    pub const fn tlb_flushes(&self) -> u64 {
        self.tlb_flushes
    }

    /// Most recent flushed `(pid, start, len)` range, if any.
    #[must_use]
    pub const fn last_flush(&self) -> Option<(Pid, VirtAddr, u64)> {
        self.last_flush
    }

    /// Verifies all register, descriptor, duplicate-mapping, GICv3, and PL011 invariants.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.ttbr0.verify_invariants()?;
        self.tcr.verify_invariants()?;
        self.vbar.verify_invariants()?;
        self.spsr.verify_invariants()?;
        self.gic.verify_invariants()?;
        self.uart.verify_invariants()?;

        let mut count = 0usize;
        for (i, slot) in self.mappings.iter().enumerate() {
            if let Some(entry) = slot {
                if !entry.va.is_page_aligned()
                    || entry.va.0 > MAX_TTBR0_VA_48
                    || !entry.pa.is_page_aligned()
                    || entry.pa.0 > MAX_PA_48
                {
                    return Err(Errno::Einval);
                }
                entry.desc.verify_invariants()?;
                if !entry.desc.is_valid_page() || entry.desc.output_pa() != entry.pa {
                    return Err(Errno::Einval);
                }
                // Check for duplicate (pid, va) in subsequent slots.
                if let Some(rest) = i
                    .checked_add(1)
                    .and_then(|start| self.mappings.get(start..))
                {
                    for other in rest.iter().flatten() {
                        if other.pid == entry.pid && other.va == entry.va {
                            return Err(Errno::Eexist);
                        }
                        if other.pa == entry.pa {
                            return Err(Errno::Ebusy);
                        }
                    }
                }
                count = count.saturating_add(1);
            }
        }
        if count != self.mapping_count {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes a canonical, platform-independent state digest into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.ttbr0.raw());
        hasher.write_u64(self.tcr.raw());
        hasher.write_u64(self.mair.raw());
        hasher.write_u64(self.vbar.raw());
        hasher.write_u64(self.spsr.raw());
        hasher.write_u64(self.last_esr.raw());
        self.gic.hash_state(hasher);
        self.uart.hash_state(hasher);
        hasher.write_u64(u64::try_from(self.mapping_count).unwrap_or(0));
        hasher.write_u64(self.tlb_flushes);
        for slot in &self.mappings {
            if let Some(entry) = slot {
                hasher.write_bytes(&[1]);
                hasher.write_u32(entry.pid.0);
                hasher.write_u64(entry.va.0);
                hasher.write_u64(entry.pa.0);
                hasher.write_u64(entry.desc.raw());
            } else {
                hasher.write_bytes(&[0]);
            }
        }
    }
}

impl<const MAX_MAPPINGS: usize> PageTableContract for Aarch64MockBackend<MAX_MAPPINGS> {
    fn map_page(
        &mut self,
        pid: Pid,
        va: VirtAddr,
        pa: PhysAddr,
        prot: ferrux_abi::ProtFlags,
    ) -> Result<(), Errno> {
        let prot = ProtFlags {
            read: prot.read,
            write: prot.write,
            exec: prot.exec,
        };
        if !va.is_page_aligned()
            || !pa.is_page_aligned()
            || va.0 > MAX_TTBR0_VA_48
            || pa.0 > MAX_PA_48
        {
            return Err(Errno::Einval);
        }
        // Build L3 descriptor with MAIR slot 3 (Normal WB R/W-Allocate), user EL0, non-global.
        // Rejects W^X combinations automatically.
        let desc = PageDescriptor::new_from_prot(pa, prot, 3, true, false)?;
        if !desc.is_valid_page() {
            return Err(Errno::Einval);
        }

        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.mappings.iter().enumerate() {
            match slot {
                Some(entry) if entry.pid == pid && entry.va == va => {
                    return Err(Errno::Eexist);
                }
                Some(entry) if entry.pa == pa => {
                    return Err(Errno::Ebusy);
                }
                None if free_idx.is_none() => {
                    free_idx = Some(idx);
                }
                _ => {}
            }
        }

        let target = free_idx.ok_or(Errno::Enomem)?;
        let slot = self.mappings.get_mut(target).ok_or(Errno::Enomem)?;
        *slot = Some(MappingEntry { pid, va, pa, desc });
        self.mapping_count = self.mapping_count.saturating_add(1);
        Ok(())
    }

    fn unmap_page(&mut self, pid: Pid, va: VirtAddr) -> Result<PhysAddr, Errno> {
        if !va.is_page_aligned() || va.0 > MAX_TTBR0_VA_48 {
            return Err(Errno::Einval);
        }
        for slot in &mut self.mappings {
            if let Some(entry) = slot
                && entry.pid == pid
                && entry.va == va
            {
                let pa = entry.pa;
                *slot = None;
                self.mapping_count = self.mapping_count.saturating_sub(1);
                return Ok(pa);
            }
        }
        Err(Errno::Enoent)
    }

    fn flush_tlb_range(&mut self, pid: Pid, start: VirtAddr, len: u64) -> Result<(), Errno> {
        if !start.is_page_aligned() || len == 0 || (len & PAGE_MASK_4K) != 0 {
            return Err(Errno::Einval);
        }
        if start.checked_add(len).is_none() {
            return Err(Errno::Eoverflow);
        }
        self.tlb_flushes = self.tlb_flushes.saturating_add(1);
        self.last_flush = Some((pid, start, len));
        Ok(())
    }
}
