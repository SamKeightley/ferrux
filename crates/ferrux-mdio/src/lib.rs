// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation Ethernet MDIO bus and IEEE 802.3 Clause 22
//! PHY register model for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - Standard Clause 22 register constants: [`MII_BMCR`], [`MII_BMSR`],
//!   [`MII_PHYSID1`], [`MII_PHYSID2`], [`MII_ADVERTISE`], and [`MII_LPA`].
//! - [`PhyState`] with read-only register protection, `BMSR` link-status
//!   latch-low semantics, and self-clearing `BMCR_RESET` soft reset.
//! - [`MdioBus`] enforcing 5-bit PHY/register addressing (`0..=31`, `EINVAL`),
//!   missing-PHY `ENODEV`, and deterministic `hash_state`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum number of PHY addresses on a Clause 22 MDIO bus (5-bit address space).
pub const MDIO_MAX_PHYS: usize = 32;
/// Maximum number of registers per Clause 22 PHY (5-bit register space).
pub const MDIO_MAX_REGS: usize = 32;

/// Basic Mode Control Register (`BMCR`).
pub const MII_BMCR: u8 = 0x00;
/// Basic Mode Status Register (`BMSR`).
pub const MII_BMSR: u8 = 0x01;
/// PHY Identifier 1 (`PHYSID1`).
pub const MII_PHYSID1: u8 = 0x02;
/// PHY Identifier 2 (`PHYSID2`).
pub const MII_PHYSID2: u8 = 0x03;
/// Auto-Negotiation Advertisement Register (`ADVERTISE`).
pub const MII_ADVERTISE: u8 = 0x04;
/// Auto-Negotiation Link Partner Ability Register (`LPA`).
pub const MII_LPA: u8 = 0x05;

/// `BMCR` soft-reset bit (self-clearing).
pub const BMCR_RESET: u16 = 0x8000;
/// `BMCR` auto-negotiation enable bit.
pub const BMCR_ANENABLE: u16 = 0x1000;
/// `BMSR` link status bit (latch-low).
pub const BMSR_LSTATUS: u16 = 0x0004;
/// `BMSR` auto-negotiation complete bit.
pub const BMSR_ANEGCOMPLETE: u16 = 0x0020;

const fn validate_5bit(addr: u8) -> Result<usize, Errno> {
    if (addr as usize) >= MDIO_MAX_PHYS {
        Err(Errno::Einval)
    } else {
        Ok(addr as usize)
    }
}

/// Simulated IEEE 802.3 Clause 22 PHY register file.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PhyState {
    regs: [u16; MDIO_MAX_REGS],
    id1: u16,
    id2: u16,
    link_up: bool,
    link_latched_low: bool,
}

impl PhyState {
    /// Creates a new PHY with the given `PHYSID1` / `PHYSID2` identifiers.
    #[must_use]
    pub const fn new(id1: u16, id2: u16) -> Self {
        let regs = [
            BMCR_ANENABLE, // 0: BMCR
            0,             // 1: BMSR
            id1,           // 2: PHYSID1
            id2,           // 3: PHYSID2
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        Self {
            regs,
            id1,
            id2,
            link_up: false,
            link_latched_low: true,
        }
    }

    /// Updates the live link state, latching `BMSR_LSTATUS` low on link drop.
    pub const fn set_link(&mut self, up: bool) {
        if !up {
            self.link_latched_low = true;
        }
        self.link_up = up;
    }

    /// Returns the live (non-latched) link state.
    #[must_use]
    pub const fn link_up(&self) -> bool {
        self.link_up
    }

    /// Performs a Clause 22 soft reset, preserving read-only PHY IDs and live link state.
    pub fn soft_reset(&mut self) {
        self.regs.fill(0);
        if let Some(bmcr) = self.regs.get_mut(MII_BMCR as usize) {
            *bmcr = BMCR_ANENABLE;
        }
        if let Some(id1) = self.regs.get_mut(MII_PHYSID1 as usize) {
            *id1 = self.id1;
        }
        if let Some(id2) = self.regs.get_mut(MII_PHYSID2 as usize) {
            *id2 = self.id2;
        }
        self.link_latched_low = !self.link_up;
    }

    fn read_reg(&mut self, reg: u8) -> u16 {
        let idx = reg as usize;
        if reg == MII_BMSR {
            let base = self.regs.get(idx).copied().unwrap_or(0) & !BMSR_LSTATUS;
            let report_up = self.link_up && !self.link_latched_low;
            // Reading BMSR clears the latch-low flag if link is currently up.
            self.link_latched_low = !self.link_up;
            return if report_up { base | BMSR_LSTATUS } else { base };
        }
        self.regs.get(idx).copied().unwrap_or(0)
    }

    fn write_reg(&mut self, reg: u8, val: u16) {
        // Read-only Clause 22 status/ID registers ignore writes.
        if matches!(reg, MII_BMSR | MII_PHYSID1 | MII_PHYSID2 | MII_LPA) {
            return;
        }
        if reg == MII_BMCR && (val & BMCR_RESET) != 0 {
            self.soft_reset();
            return;
        }
        if let Some(slot) = self.regs.get_mut(reg as usize) {
            *slot = val;
        }
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.id1));
        hasher.write_u32(u32::from(self.id2));
        hasher.write_bytes(&[u8::from(self.link_up), u8::from(self.link_latched_low)]);
        for &reg in &self.regs {
            hasher.write_u32(u32::from(reg));
        }
    }
}

/// Deterministic, fixed-capacity Clause 22 MDIO bus managing up to 32 PHYs.
#[derive(Debug)]
pub struct MdioBus {
    phys: [Option<PhyState>; MDIO_MAX_PHYS],
}

impl Default for MdioBus {
    fn default() -> Self {
        Self::new()
    }
}

impl MdioBus {
    /// Creates an empty MDIO bus with no PHYs registered.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phys: [const { None }; MDIO_MAX_PHYS],
        }
    }

    /// Registers a PHY at 5-bit address `addr` (`0..=31`).
    pub fn register_phy(&mut self, addr: u8, phy: PhyState) -> Result<(), Errno> {
        let idx = validate_5bit(addr)?;
        let slot = self.phys.get_mut(idx).ok_or(Errno::Einval)?;
        if slot.is_some() {
            return Err(Errno::Eexist);
        }
        *slot = Some(phy);
        Ok(())
    }

    /// Removes and returns the PHY at 5-bit address `addr`.
    pub fn unregister_phy(&mut self, addr: u8) -> Result<PhyState, Errno> {
        let idx = validate_5bit(addr)?;
        let slot = self.phys.get_mut(idx).ok_or(Errno::Einval)?;
        slot.take().ok_or(Errno::Enodev)
    }

    /// Updates the live link state for the PHY at `addr`.
    pub fn set_phy_link(&mut self, addr: u8, up: bool) -> Result<(), Errno> {
        let idx = validate_5bit(addr)?;
        let phy = self
            .phys
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enodev)?;
        phy.set_link(up);
        Ok(())
    }

    /// Reads register `reg_addr` (`0..=31`) from PHY `phy_addr` (`0..=31`).
    pub fn read(&mut self, phy_addr: u8, reg_addr: u8) -> Result<u16, Errno> {
        let p_idx = validate_5bit(phy_addr)?;
        let _r_idx = validate_5bit(reg_addr)?;
        let phy = self
            .phys
            .get_mut(p_idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enodev)?;
        Ok(phy.read_reg(reg_addr))
    }

    /// Writes `val` to register `reg_addr` (`0..=31`) on PHY `phy_addr` (`0..=31`).
    pub fn write(&mut self, phy_addr: u8, reg_addr: u8, val: u16) -> Result<(), Errno> {
        let p_idx = validate_5bit(phy_addr)?;
        let _r_idx = validate_5bit(reg_addr)?;
        let phy = self
            .phys
            .get_mut(p_idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enodev)?;
        phy.write_reg(reg_addr, val);
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest over all 32 PHY slots.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        for slot in &self.phys {
            match slot {
                Some(phy) => {
                    hasher.write_bytes(&[1]);
                    phy.hash_into(&mut hasher);
                }
                None => hasher.write_bytes(&[0]),
            }
        }
        hasher.finish()
    }
}
