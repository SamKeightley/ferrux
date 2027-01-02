//! GICv3 distributor/redistributor MMIO layouts and deterministic mock state.

use ferrux_hal_tcb::{IoMemRegion, PhysAddr};
use ferrux_types::{DeterministicHasher, Errno};

/// GICv3 Distributor (`GICD`) register offsets and control bit masks.
pub mod gicd {
    pub const CTLR: u64 = 0x0000;
    pub const TYPER: u64 = 0x0004;
    pub const IIDR: u64 = 0x0008;
    pub const IGROUPR0: u64 = 0x0080;
    pub const ISENABLER0: u64 = 0x0100;
    pub const ICENABLER0: u64 = 0x0180;
    pub const ISPENDR0: u64 = 0x0200;
    pub const ICPENDR0: u64 = 0x0280;
    pub const IPRIORITYR0: u64 = 0x0400;
    pub const ICFGR0: u64 = 0x0C00;
    pub const IROUTER0: u64 = 0x6000;
    /// Standard minimum GICD aperture size (64 KiB).
    pub const MIN_SIZE: u64 = 0x1_0000;

    pub const CTLR_ENABLE_GRP0: u32 = 1 << 0;
    pub const CTLR_ENABLE_GRP1_NS: u32 = 1 << 1;
    pub const CTLR_ENABLE_GRP1_S: u32 = 1 << 2;
    pub const CTLR_ARE_S: u32 = 1 << 4;
    pub const CTLR_ARE_NS: u32 = 1 << 4;
    pub const CTLR_DS: u32 = 1 << 6;
    pub const CTLR_RWP: u32 = 1 << 31;
}

/// GICv3 Redistributor (`GICR`) register offsets and control bit masks.
pub mod gicr {
    pub const CTLR: u64 = 0x0000;
    pub const IIDR: u64 = 0x0004;
    pub const TYPER: u64 = 0x0008;
    pub const WAKER: u64 = 0x0014;
    /// Offset of the `SGI_base` frame within a Redistributor frame.
    pub const SGI_BASE_OFFSET: u64 = 0x1_0000;
    pub const IGROUPR0: u64 = SGI_BASE_OFFSET + 0x0080;
    pub const ISENABLER0: u64 = SGI_BASE_OFFSET + 0x0100;
    pub const ICENABLER0: u64 = SGI_BASE_OFFSET + 0x0180;
    pub const ISPENDR0: u64 = SGI_BASE_OFFSET + 0x0200;
    pub const ICPENDR0: u64 = SGI_BASE_OFFSET + 0x0280;
    pub const IPRIORITYR0: u64 = SGI_BASE_OFFSET + 0x0400;
    pub const ICFGR0: u64 = SGI_BASE_OFFSET + 0x0C00;
    pub const ICFGR1: u64 = SGI_BASE_OFFSET + 0x0C04;
    /// Per-PE Redistributor stride (128 KiB: `RD_base` + `SGI_base`).
    pub const STRIDE: u64 = 0x2_0000;

    pub const WAKER_PROCESSOR_SLEEP: u32 = 1 << 1;
    pub const WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;
}

/// Validated GICv3 Distributor MMIO layout descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct GicdLayout {
    region: IoMemRegion,
}

impl GicdLayout {
    /// Validates a GICv3 Distributor MMIO aperture (page-aligned, at least 64 KiB).
    pub const fn new(base: PhysAddr, len: u64) -> Result<Self, Errno> {
        if len < gicd::MIN_SIZE {
            return Err(Errno::Einval);
        }
        match IoMemRegion::new(base, len) {
            Ok(region) => {
                if !region.is_page_aligned() {
                    return Err(Errno::Einval);
                }
                Ok(Self { region })
            }
            Err(e) => Err(e),
        }
    }

    /// Underlying validated [`IoMemRegion`].
    #[must_use]
    pub const fn region(self) -> IoMemRegion {
        self.region
    }

    /// Returns the validated physical address for a 32-bit GICD register at `offset`.
    pub const fn reg32_addr(self, offset: u64) -> Result<PhysAddr, Errno> {
        if (offset & 0x3) != 0 {
            return Err(Errno::Einval);
        }
        self.region.checked_offset(offset, 4)
    }

    /// Returns the validated physical address for a 64-bit GICD register at `offset`.
    pub const fn reg64_addr(self, offset: u64) -> Result<PhysAddr, Errno> {
        if (offset & 0x7) != 0 {
            return Err(Errno::Einval);
        }
        self.region.checked_offset(offset, 8)
    }
}

/// Validated GICv3 Redistributor MMIO layout descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct GicrLayout {
    region: IoMemRegion,
}

impl GicrLayout {
    /// Validates a GICv3 Redistributor MMIO aperture (page-aligned, at least one 128 KiB PE frame).
    pub const fn new(base: PhysAddr, len: u64) -> Result<Self, Errno> {
        if len < gicr::STRIDE {
            return Err(Errno::Einval);
        }
        match IoMemRegion::new(base, len) {
            Ok(region) => {
                if !region.is_page_aligned() {
                    return Err(Errno::Einval);
                }
                Ok(Self { region })
            }
            Err(e) => Err(e),
        }
    }

    /// Underlying validated [`IoMemRegion`].
    #[must_use]
    pub const fn region(self) -> IoMemRegion {
        self.region
    }

    /// Returns the validated physical address for a 32-bit GICR register on `pe_index`.
    pub const fn pe_reg32_addr(self, pe_index: u32, offset: u64) -> Result<PhysAddr, Errno> {
        if (offset & 0x3) != 0 || offset >= gicr::STRIDE {
            return Err(Errno::Einval);
        }
        let base_off = match (pe_index as u64).checked_mul(gicr::STRIDE) {
            Some(v) => v,
            None => return Err(Errno::Eoverflow),
        };
        let full_off = match base_off.checked_add(offset) {
            Some(v) => v,
            None => return Err(Errno::Eoverflow),
        };
        self.region.checked_offset(full_off, 4)
    }
}

/// Deterministic mock GICv3 register state covering the first 32 IRQs (SGIs/PPIs).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Gicv3State {
    gicd_ctlr: u32,
    gicd_igroupr0: u32,
    gicd_isenabler0: u32,
    gicd_ispendr0: u32,
    gicr_waker: u32,
    gicr_igroupr0: u32,
    gicr_isenabler0: u32,
    gicr_ispendr0: u32,
}

impl Default for Gicv3State {
    fn default() -> Self {
        Self::new()
    }
}

impl Gicv3State {
    /// Creates a reset GICv3 state (affinity routing non-secure enabled, processor asleep).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            gicd_ctlr: gicd::CTLR_ARE_NS,
            gicd_igroupr0: 0xFFFF_FFFF,
            gicd_isenabler0: 0,
            gicd_ispendr0: 0,
            gicr_waker: gicr::WAKER_PROCESSOR_SLEEP | gicr::WAKER_CHILDREN_ASLEEP,
            gicr_igroupr0: 0xFFFF_FFFF,
            gicr_isenabler0: 0,
            gicr_ispendr0: 0,
        }
    }

    /// Reads a modeled 32-bit `GICD` register.
    pub const fn read_gicd(&self, offset: u64) -> Result<u32, Errno> {
        match offset {
            gicd::CTLR => Ok(self.gicd_ctlr),
            gicd::IGROUPR0 => Ok(self.gicd_igroupr0),
            gicd::ISENABLER0 | gicd::ICENABLER0 => Ok(self.gicd_isenabler0),
            gicd::ISPENDR0 | gicd::ICPENDR0 => Ok(self.gicd_ispendr0),
            _ => Err(Errno::Einval),
        }
    }

    /// Writes a modeled 32-bit `GICD` register (honoring write-1-to-set/clear semantics).
    pub fn write_gicd(&mut self, offset: u64, value: u32) -> Result<(), Errno> {
        match offset {
            gicd::CTLR => {
                // RWP is read-only; preserve hardware-controlled bit 31 as 0.
                self.gicd_ctlr = value & !gicd::CTLR_RWP;
            }
            gicd::IGROUPR0 => self.gicd_igroupr0 = value,
            gicd::ISENABLER0 => self.gicd_isenabler0 |= value,
            gicd::ICENABLER0 => self.gicd_isenabler0 &= !value,
            gicd::ISPENDR0 => self.gicd_ispendr0 |= value,
            gicd::ICPENDR0 => self.gicd_ispendr0 &= !value,
            _ => return Err(Errno::Einval),
        }
        Ok(())
    }

    /// Reads a modeled 32-bit `GICR` register.
    pub const fn read_gicr(&self, offset: u64) -> Result<u32, Errno> {
        match offset {
            gicr::WAKER => Ok(self.gicr_waker),
            gicr::IGROUPR0 => Ok(self.gicr_igroupr0),
            gicr::ISENABLER0 | gicr::ICENABLER0 => Ok(self.gicr_isenabler0),
            gicr::ISPENDR0 | gicr::ICPENDR0 => Ok(self.gicr_ispendr0),
            _ => Err(Errno::Einval),
        }
    }

    /// Writes a modeled 32-bit `GICR` register (clearing `ProcessorSleep` clears `ChildrenAsleep`).
    pub fn write_gicr(&mut self, offset: u64, value: u32) -> Result<(), Errno> {
        match offset {
            gicr::WAKER => {
                if (value & gicr::WAKER_PROCESSOR_SLEEP) == 0 {
                    self.gicr_waker = 0;
                } else {
                    self.gicr_waker = gicr::WAKER_PROCESSOR_SLEEP | gicr::WAKER_CHILDREN_ASLEEP;
                }
            }
            gicr::IGROUPR0 => self.gicr_igroupr0 = value,
            gicr::ISENABLER0 => self.gicr_isenabler0 |= value,
            gicr::ICENABLER0 => self.gicr_isenabler0 &= !value,
            gicr::ISPENDR0 => self.gicr_ispendr0 |= value,
            gicr::ICPENDR0 => self.gicr_ispendr0 &= !value,
            _ => return Err(Errno::Einval),
        }
        Ok(())
    }

    /// Verifies that `RWP` is clear and `WAKER` sleep bits are consistent.
    pub const fn verify_invariants(&self) -> Result<(), Errno> {
        if (self.gicd_ctlr & gicd::CTLR_RWP) != 0 {
            return Err(Errno::Ebusy);
        }
        let ps = (self.gicr_waker & gicr::WAKER_PROCESSOR_SLEEP) != 0;
        let ca = (self.gicr_waker & gicr::WAKER_CHILDREN_ASLEEP) != 0;
        if ps != ca {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds GICv3 state deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.gicd_ctlr);
        hasher.write_u32(self.gicd_igroupr0);
        hasher.write_u32(self.gicd_isenabler0);
        hasher.write_u32(self.gicd_ispendr0);
        hasher.write_u32(self.gicr_waker);
        hasher.write_u32(self.gicr_igroupr0);
        hasher.write_u32(self.gicr_isenabler0);
        hasher.write_u32(self.gicr_ispendr0);
    }
}
