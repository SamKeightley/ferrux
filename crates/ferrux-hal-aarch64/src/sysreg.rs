//! AArch64 EL1 system register value builders (`TTBR0`, `TCR`, `MAIR`, `VBAR`, `ESR`, `SPSR`).

use crate::mmu::{MAX_PA_48, Shareability};
use ferrux_hal_tcb::PhysAddr;
use ferrux_types::{Errno, VirtAddr};

// ---------------------------------------------------------------------------
// TTBR0_EL1 and ASID
// ---------------------------------------------------------------------------

/// `TTBR0_EL1` bit 0: Common not Private (`CnP`).
pub const TTBR_CNP: u64 = 1 << 0;
/// `TTBR0_EL1` bits `47:1`: Base physical address mask (`BADDR`).
pub const TTBR_BADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
/// `TTBR0_EL1` bit shift for `ASID` (`48`).
pub const TTBR_ASID_SHIFT: u32 = 48;
/// `TTBR0_EL1` 16-bit `ASID` field mask (bits `63:48`).
pub const TTBR_ASID_MASK: u64 = 0xFFFF_0000_0000_0000;

/// Address Space Identifier (`ASID`, up to 16 bits in ARMv8-A).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Asid(pub u16);

impl Asid {
    /// Maximum value for 8-bit ASID configurations.
    pub const MAX_8BIT: u16 = 0x00FF;
    /// Maximum value for 16-bit ASID configurations.
    pub const MAX_16BIT: u16 = 0xFFFF;

    /// Wraps a raw 16-bit ASID value.
    #[must_use]
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the raw 16-bit ASID value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }
}

/// Typed builder and decoder for AArch64 `TTBR0_EL1`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct Ttbr0El1(u64);

impl Ttbr0El1 {
    /// Constructs a `TTBR0_EL1` value from a 4 KiB-aligned root table `baddr`, `asid`, and `CnP`.
    pub const fn new(baddr: PhysAddr, asid: Asid, cnp: bool) -> Result<Self, Errno> {
        if !baddr.is_page_aligned() || baddr.0 > MAX_PA_48 {
            return Err(Errno::Einval);
        }
        let mut raw = (baddr.0 & TTBR_BADDR_MASK) | ((asid.0 as u64) << TTBR_ASID_SHIFT);
        if cnp {
            raw |= TTBR_CNP;
        }
        Ok(Self(raw))
    }

    /// Wraps a raw 64-bit `TTBR0_EL1` register value.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit register value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Extracts the 4 KiB-aligned root translation table base physical address.
    #[must_use]
    pub const fn baddr(self) -> PhysAddr {
        PhysAddr(self.0 & TTBR_BADDR_MASK)
    }

    /// Extracts the 16-bit `ASID`.
    #[must_use]
    pub const fn asid(self) -> Asid {
        Asid(((self.0 & TTBR_ASID_MASK) >> TTBR_ASID_SHIFT) as u16)
    }

    /// Returns `true` if the `CnP` (Common not Private) bit is set.
    #[must_use]
    pub const fn cnp(self) -> bool {
        (self.0 & TTBR_CNP) != 0
    }

    /// Verifies that `BADDR` is 4 KiB-aligned (no reserved bits `11:1` set).
    pub const fn verify_invariants(self) -> Result<(), Errno> {
        if (self.0 & 0x0FFE) != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// TCR_EL1 (Translation Control Register)
// ---------------------------------------------------------------------------

pub const TCR_T0SZ_MASK: u64 = 0x3F;
pub const TCR_EPD0: u64 = 1 << 7;
pub const TCR_IRGN0_SHIFT: u32 = 8;
pub const TCR_ORGN0_SHIFT: u32 = 10;
pub const TCR_SH0_SHIFT: u32 = 12;
pub const TCR_TG0_SHIFT: u32 = 14;
pub const TCR_TG0_MASK: u64 = 0x3 << TCR_TG0_SHIFT;
pub const TCR_T1SZ_SHIFT: u32 = 16;
pub const TCR_T1SZ_MASK: u64 = 0x3F << TCR_T1SZ_SHIFT;
pub const TCR_A1: u64 = 1 << 22;
pub const TCR_EPD1: u64 = 1 << 23;
pub const TCR_IRGN1_SHIFT: u32 = 24;
pub const TCR_ORGN1_SHIFT: u32 = 26;
pub const TCR_SH1_SHIFT: u32 = 28;
pub const TCR_TG1_SHIFT: u32 = 30;
pub const TCR_TG1_MASK: u64 = 0x3 << TCR_TG1_SHIFT;
pub const TCR_IPS_SHIFT: u32 = 32;
pub const TCR_IPS_MASK: u64 = 0x7 << TCR_IPS_SHIFT;
/// `AS` bit 36: `0` = 8-bit ASID, `1` = 16-bit ASID.
pub const TCR_AS_16BIT: u64 = 1 << 36;
pub const TCR_TBI0: u64 = 1 << 37;
pub const TCR_TBI1: u64 = 1 << 38;

/// `TG0` / `TG1` granule size encodings in `TCR_EL1`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum GranuleSize {
    Kb4,
    Kb16,
    Kb64,
}

impl GranuleSize {
    const fn tg0_bits(self) -> u64 {
        match self {
            Self::Kb4 => 0b00,
            Self::Kb64 => 0b01,
            Self::Kb16 => 0b10,
        }
    }

    const fn tg1_bits(self) -> u64 {
        match self {
            Self::Kb16 => 0b01,
            Self::Kb4 => 0b10,
            Self::Kb64 => 0b11,
        }
    }

    const fn from_tg0(bits: u64) -> Option<Self> {
        match bits & 0x3 {
            0b00 => Some(Self::Kb4),
            0b01 => Some(Self::Kb64),
            0b10 => Some(Self::Kb16),
            _ => None,
        }
    }

    const fn from_tg1(bits: u64) -> Option<Self> {
        match bits & 0x3 {
            0b01 => Some(Self::Kb16),
            0b10 => Some(Self::Kb4),
            0b11 => Some(Self::Kb64),
            _ => None,
        }
    }
}

/// Intermediate Physical Address Size (`IPS`) encodings in `TCR_EL1`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum IpsSize {
    Bits32 = 0,
    Bits36 = 1,
    Bits40 = 2,
    Bits42 = 3,
    Bits44 = 4,
    Bits48 = 5,
}

impl IpsSize {
    const fn from_bits(bits: u64) -> Option<Self> {
        match bits & 0x7 {
            0 => Some(Self::Bits32),
            1 => Some(Self::Bits36),
            2 => Some(Self::Bits40),
            3 => Some(Self::Bits42),
            4 => Some(Self::Bits44),
            5 => Some(Self::Bits48),
            _ => None,
        }
    }
}

/// Typed builder and decoder for AArch64 `TCR_EL1`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct TcrEl1(u64);

impl TcrEl1 {
    /// Standard 4 KiB granule, 48-bit VA (`T0SZ=T1SZ=16`), 48-bit IPA/PA, 16-bit ASID,
    /// inner-shareable write-back cacheable page-table walks.
    #[must_use]
    pub const fn new_4k_48bit() -> Self {
        let mut raw = 16u64; // T0SZ = 16 => 48-bit VA
        raw |= 1u64 << TCR_IRGN0_SHIFT; // WB RA WA
        raw |= 1u64 << TCR_ORGN0_SHIFT; // WB RA WA
        raw |= (Shareability::InnerShareable as u64) << TCR_SH0_SHIFT;
        raw |= GranuleSize::Kb4.tg0_bits() << TCR_TG0_SHIFT;
        raw |= 16u64 << TCR_T1SZ_SHIFT; // T1SZ = 16 => 48-bit VA
        raw |= 1u64 << TCR_IRGN1_SHIFT;
        raw |= 1u64 << TCR_ORGN1_SHIFT;
        raw |= (Shareability::InnerShareable as u64) << TCR_SH1_SHIFT;
        raw |= GranuleSize::Kb4.tg1_bits() << TCR_TG1_SHIFT;
        raw |= (IpsSize::Bits48 as u64) << TCR_IPS_SHIFT;
        raw |= TCR_AS_16BIT;
        Self(raw)
    }

    /// Wraps a raw 64-bit `TCR_EL1` value.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit register value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Extracts `T0SZ`.
    #[must_use]
    pub const fn t0sz(self) -> u8 {
        (self.0 & TCR_T0SZ_MASK) as u8
    }

    /// Extracts `T1SZ`.
    #[must_use]
    pub const fn t1sz(self) -> u8 {
        ((self.0 & TCR_T1SZ_MASK) >> TCR_T1SZ_SHIFT) as u8
    }

    /// Extracts `TG0`.
    #[must_use]
    pub const fn tg0(self) -> Option<GranuleSize> {
        GranuleSize::from_tg0((self.0 & TCR_TG0_MASK) >> TCR_TG0_SHIFT)
    }

    /// Extracts `TG1`.
    #[must_use]
    pub const fn tg1(self) -> Option<GranuleSize> {
        GranuleSize::from_tg1((self.0 & TCR_TG1_MASK) >> TCR_TG1_SHIFT)
    }

    /// Extracts `IPS`.
    #[must_use]
    pub const fn ips(self) -> Option<IpsSize> {
        IpsSize::from_bits((self.0 & TCR_IPS_MASK) >> TCR_IPS_SHIFT)
    }

    /// Returns `true` if 16-bit ASIDs are enabled (`TCR_EL1.AS == 1`).
    #[must_use]
    pub const fn asid_16bit(self) -> bool {
        (self.0 & TCR_AS_16BIT) != 0
    }

    /// Verifies valid `TG0`, `TG1`, `IPS`, and architectural `T0SZ`/`T1SZ` bounds (`16..=39`).
    pub const fn verify_invariants(self) -> Result<(), Errno> {
        if self.tg0().is_none() || self.tg1().is_none() || self.ips().is_none() {
            return Err(Errno::Einval);
        }
        let t0 = self.t0sz();
        let t1 = self.t1sz();
        if t0 < 16 || t0 > 39 || t1 < 16 || t1 > 39 {
            return Err(Errno::Erange);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// MAIR_EL1 (Memory Attribute Indirection Register)
// ---------------------------------------------------------------------------

/// Standard `MAIR_EL1` byte attribute encodings.
pub mod mair_attr {
    /// Device-nGnRnE (strongly ordered MMIO).
    pub const DEVICE_NGNRNE: u8 = 0x00;
    /// Device-nGnRE (gather-disabled, reorder-disabled, early write ack).
    pub const DEVICE_NGNRE: u8 = 0x04;
    /// Normal Memory, Outer/Inner Non-Cacheable.
    pub const NORMAL_NC: u8 = 0x44;
    /// Normal Memory, Outer/Inner Write-Through Read-Allocate.
    pub const NORMAL_WT: u8 = 0xBB;
    /// Normal Memory, Outer/Inner Write-Back Read/Write-Allocate.
    pub const NORMAL_WB_RWA: u8 = 0xFF;
}

/// Typed builder and decoder for AArch64 `MAIR_EL1` (8 one-byte attribute slots).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct MairEl1(u64);

impl MairEl1 {
    /// Packs 8 attribute bytes into `MAIR_EL1`.
    #[must_use]
    pub const fn new(attrs: [u8; 8]) -> Self {
        Self(u64::from_le_bytes(attrs))
    }

    /// Standard kernel attribute table:
    /// - slot 0: Device-nGnRnE (`0x00`)
    /// - slot 1: Device-nGnRE (`0x04`)
    /// - slot 2: Normal Non-Cacheable (`0x44`)
    /// - slot 3: Normal Write-Back R/W-Allocate (`0xFF`)
    /// - slot 4: Normal Write-Through (`0xBB`)
    /// - slots 5..7: `0x00`
    #[must_use]
    pub const fn default_kernel() -> Self {
        Self::new([
            mair_attr::DEVICE_NGNRNE,
            mair_attr::DEVICE_NGNRE,
            mair_attr::NORMAL_NC,
            mair_attr::NORMAL_WB_RWA,
            mair_attr::NORMAL_WT,
            0,
            0,
            0,
        ])
    }

    /// Wraps a raw 64-bit `MAIR_EL1` value.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit register value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns the attribute byte for `index` (`0..=7`).
    pub const fn attr_at(self, index: u8) -> Result<u8, Errno> {
        if index >= 8 {
            return Err(Errno::Einval);
        }
        let shift = (index as u32) * 8;
        Ok(((self.0 >> shift) & 0xFF) as u8)
    }

    /// Returns a copy with slot `index` (`0..=7`) replaced by `attr`.
    pub const fn with_attr(self, index: u8, attr: u8) -> Result<Self, Errno> {
        if index >= 8 {
            return Err(Errno::Einval);
        }
        let shift = (index as u32) * 8;
        let mask = 0xFFu64 << shift;
        Ok(Self((self.0 & !mask) | ((attr as u64) << shift)))
    }
}

// ---------------------------------------------------------------------------
// Exception registers: VBAR_EL1, ESR_EL1, SPSR_EL1
// ---------------------------------------------------------------------------

/// `VBAR_EL1` alignment mask: bits `10:0` must be zero (2 KiB alignment).
pub const VBAR_ALIGN_MASK: u64 = 0x7FF;
/// Number of exception vector slots in an AArch64 vector table (`4 groups * 4 types`).
pub const VBAR_VECTOR_COUNT: usize = 16;
/// Byte stride between adjacent AArch64 exception vector entries (`128` bytes).
pub const VBAR_VECTOR_STRIDE: u64 = 0x80;

/// Typed wrapper for `VBAR_EL1` (Vector Base Address Register).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct VbarEl1(u64);

impl VbarEl1 {
    /// Constructs a 2 KiB-aligned `VBAR_EL1`.
    pub const fn new(base: u64) -> Result<Self, Errno> {
        if (base & VBAR_ALIGN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(base))
    }

    /// Wraps a raw 64-bit `VBAR_EL1` value.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit register value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Computes the virtual address of vector table entry `slot` (`0..16`).
    pub const fn vector_addr(self, slot: u8) -> Result<VirtAddr, Errno> {
        if (slot as usize) >= VBAR_VECTOR_COUNT {
            return Err(Errno::Erange);
        }
        match self.0.checked_add((slot as u64) * VBAR_VECTOR_STRIDE) {
            Some(addr) => Ok(VirtAddr(addr)),
            None => Err(Errno::Eoverflow),
        }
    }

    /// Verifies 2 KiB alignment.
    pub const fn verify_invariants(self) -> Result<(), Errno> {
        if (self.0 & VBAR_ALIGN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// `ESR_EL1` field masks and common Exception Class (`EC`) constants.
pub const ESR_ISS_MASK: u64 = 0x01FF_FFFF;
pub const ESR_IL_BIT: u64 = 1 << 25;
pub const ESR_EC_SHIFT: u32 = 26;
pub const ESR_EC_MASK: u64 = 0x3F << ESR_EC_SHIFT;
pub const ESR_ISS2_SHIFT: u32 = 32;
pub const ESR_ISS2_MASK: u64 = 0x1F << ESR_ISS2_SHIFT;
/// Data Abort ISS bit 6: `WnR` (Write not Read).
pub const ESR_DA_WNR: u64 = 1 << 6;
/// Data Abort ISS bits `5:0`: `DFSC` (Data Fault Status Code).
pub const ESR_DA_DFSC_MASK: u64 = 0x3F;

pub const ESR_EC_UNKNOWN: u8 = 0x00;
pub const ESR_EC_WFI_WFE: u8 = 0x01;
pub const ESR_EC_SVC_AARCH64: u8 = 0x15;
pub const ESR_EC_INST_ABORT_LOWER_EL: u8 = 0x20;
pub const ESR_EC_INST_ABORT_SAME_EL: u8 = 0x21;
pub const ESR_EC_PC_ALIGNMENT: u8 = 0x22;
pub const ESR_EC_DATA_ABORT_LOWER_EL: u8 = 0x24;
pub const ESR_EC_DATA_ABORT_SAME_EL: u8 = 0x25;
pub const ESR_EC_SP_ALIGNMENT: u8 = 0x26;
pub const ESR_EC_BRK_AARCH64: u8 = 0x3C;

/// Typed decoder/builder for `ESR_EL1` (Exception Syndrome Register).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct EsrEl1(u64);

impl EsrEl1 {
    /// Builds an `ESR_EL1` value from exception class, instruction length flag, and ISS.
    #[must_use]
    pub const fn new(ec: u8, il_32bit: bool, iss: u32) -> Self {
        let mut raw = (((ec & 0x3F) as u64) << ESR_EC_SHIFT) | ((iss as u64) & ESR_ISS_MASK);
        if il_32bit {
            raw |= ESR_IL_BIT;
        }
        Self(raw)
    }

    /// Wraps a raw 64-bit `ESR_EL1` value.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Extracts the 6-bit Exception Class (`EC`).
    #[must_use]
    pub const fn exception_class(self) -> u8 {
        ((self.0 & ESR_EC_MASK) >> ESR_EC_SHIFT) as u8
    }

    /// Returns `true` when `IL == 1` (32-bit trapped instruction).
    #[must_use]
    pub const fn instruction_length_32(self) -> bool {
        (self.0 & ESR_IL_BIT) != 0
    }

    /// Extracts the 25-bit Instruction Specific Syndrome (`ISS`).
    #[must_use]
    pub const fn iss(self) -> u32 {
        (self.0 & ESR_ISS_MASK) as u32
    }

    /// Extracts the 5-bit `ISS2` field (bits `36:32`).
    #[must_use]
    pub const fn iss2(self) -> u8 {
        ((self.0 & ESR_ISS2_MASK) >> ESR_ISS2_SHIFT) as u8
    }

    /// Returns `true` if the exception was an AArch64 `SVC` call.
    #[must_use]
    pub const fn is_svc(self) -> bool {
        self.exception_class() == ESR_EC_SVC_AARCH64
    }

    /// Returns `true` if the exception was a Data Abort (lower or same EL).
    #[must_use]
    pub const fn is_data_abort(self) -> bool {
        let ec = self.exception_class();
        ec == ESR_EC_DATA_ABORT_LOWER_EL || ec == ESR_EC_DATA_ABORT_SAME_EL
    }

    /// Returns `true` if the exception was an Instruction Abort (lower or same EL).
    #[must_use]
    pub const fn is_inst_abort(self) -> bool {
        let ec = self.exception_class();
        ec == ESR_EC_INST_ABORT_LOWER_EL || ec == ESR_EC_INST_ABORT_SAME_EL
    }

    /// For a Data Abort, returns `true` if the faulting access was a write (`WnR == 1`).
    #[must_use]
    pub const fn data_abort_is_write(self) -> bool {
        self.is_data_abort() && (self.0 & ESR_DA_WNR) != 0
    }

    /// For a Data Abort, returns the 6-bit Data Fault Status Code (`DFSC`).
    #[must_use]
    pub const fn data_abort_dfsc(self) -> Option<u8> {
        if self.is_data_abort() {
            Some((self.0 & ESR_DA_DFSC_MASK) as u8)
        } else {
            None
        }
    }
}

/// `SPSR_EL1` bit masks (Saved Program Status Register).
pub const SPSR_MODE_MASK: u64 = 0x0F;
pub const SPSR_M_AARCH32: u64 = 1 << 4;
pub const SPSR_F: u64 = 1 << 6;
pub const SPSR_I: u64 = 1 << 7;
pub const SPSR_A: u64 = 1 << 8;
pub const SPSR_D: u64 = 1 << 9;
pub const SPSR_DAIF_MASK: u64 = SPSR_D | SPSR_A | SPSR_I | SPSR_F;
pub const SPSR_IL: u64 = 1 << 20;
pub const SPSR_SS: u64 = 1 << 21;
pub const SPSR_V: u64 = 1 << 28;
pub const SPSR_C: u64 = 1 << 29;
pub const SPSR_Z: u64 = 1 << 30;
pub const SPSR_N: u64 = 1 << 31;
pub const SPSR_NZCV_MASK: u64 = SPSR_N | SPSR_Z | SPSR_C | SPSR_V;

/// AArch64 `M[3:0]` exception level + stack pointer mode encodings.
pub const SPSR_MODE_EL0T: u64 = 0x00;
pub const SPSR_MODE_EL1T: u64 = 0x04;
pub const SPSR_MODE_EL1H: u64 = 0x05;

/// Typed decoder/builder for `SPSR_EL1`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct SpsrEl1(u64);

impl SpsrEl1 {
    /// Unprivileged AArch64 `EL0t` with all interrupts unmasked.
    #[must_use]
    pub const fn default_el0t() -> Self {
        Self(SPSR_MODE_EL0T)
    }

    /// Privileged AArch64 `EL1h` with `DAIF` masked.
    #[must_use]
    pub const fn default_el1h_masked() -> Self {
        Self(SPSR_MODE_EL1H | SPSR_DAIF_MASK)
    }

    /// Wraps a raw 64-bit `SPSR_EL1` value.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns `M[3:0]`.
    #[must_use]
    pub const fn mode(self) -> u64 {
        self.0 & SPSR_MODE_MASK
    }

    /// Returns `true` when `M[4] == 0` (AArch64 execution state).
    #[must_use]
    pub const fn is_aarch64(self) -> bool {
        (self.0 & SPSR_M_AARCH32) == 0
    }

    /// Returns the `DAIF` mask bits.
    #[must_use]
    pub const fn daif(self) -> u64 {
        self.0 & SPSR_DAIF_MASK
    }

    /// Returns the `NZCV` condition flags.
    #[must_use]
    pub const fn nzcv(self) -> u64 {
        self.0 & SPSR_NZCV_MASK
    }

    /// Verifies that the mode is a valid AArch64 Ring-0/Ring-3 entry (`EL0t`, `EL1t`, `EL1h`).
    pub const fn verify_invariants(self) -> Result<(), Errno> {
        if !self.is_aarch64() {
            return Err(Errno::Einval);
        }
        match self.mode() {
            SPSR_MODE_EL0T | SPSR_MODE_EL1T | SPSR_MODE_EL1H => Ok(()),
            _ => Err(Errno::Einval),
        }
    }
}
