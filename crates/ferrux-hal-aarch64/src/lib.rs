#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Ring-B AArch64 hardware layout builders and deterministic mock backend.
//!
//! All types in this crate are pure `#![no_std]`, `#![forbid(unsafe_code)]`, and zero-allocation
//! value builders for ARMv8-A (4 KiB translation granule) paging descriptors, system registers,
//! GICv3 distributor/redistributor MMIO layouts, PL011 UART MMIO layouts, and a deterministic
//! mock [`PageTableContract`] backend for host/simulation verification.

use ferrux_hal_tcb::{IoMemRegion, PageTableContract, PhysAddr};
use ferrux_types::{DeterministicHasher, Errno, PAGE_MASK, PAGE_SIZE, Pid, ProtFlags, VirtAddr};

// ---------------------------------------------------------------------------
// Architectural constants (ARMv8-A, 4 KiB granule, 48-bit VA/PA)
// ---------------------------------------------------------------------------

/// 4 KiB translation granule size in bytes.
pub const PAGE_SIZE_4K: u64 = PAGE_SIZE;
/// Bitmask for offsets within a 4 KiB page (`0xFFF`).
pub const PAGE_MASK_4K: u64 = PAGE_MASK;
/// Bit shift for a 4 KiB page (`12`).
pub const PAGE_SHIFT_4K: u32 = 12;
/// Maximum 48-bit page-aligned physical output address mask (bits `47:12`).
pub const OA_MASK_4K: u64 = 0x0000_FFFF_FFFF_F000;
/// Maximum 48-bit physical address (inclusive).
pub const MAX_PA_48: u64 = 0x0000_FFFF_FFFF_FFFF;
/// Maximum 48-bit lower-half (`TTBR0_EL1`) virtual address (inclusive).
pub const MAX_TTBR0_VA_48: u64 = 0x0000_FFFF_FFFF_FFFF;
/// 9-bit translation table index mask (`511`).
pub const VA_LEVEL_INDEX_MASK: u64 = 0x1FF;

// ---------------------------------------------------------------------------
// VMSAv8-64 Stage 1 translation descriptors (4 KiB granule)
// ---------------------------------------------------------------------------

/// Descriptor bit 0: entry is valid.
pub const DESC_VALID: u64 = 1 << 0;
/// Descriptor bit 1: table descriptor (L0-L2) or page descriptor (L3).
pub const DESC_TABLE_OR_PAGE: u64 = 1 << 1;
/// Lower attribute bits `4:2`: `AttrIndx` into `MAIR_EL1`.
pub const DESC_ATTR_IDX_SHIFT: u32 = 2;
pub const DESC_ATTR_IDX_MASK: u64 = 0x7 << DESC_ATTR_IDX_SHIFT;
/// Lower attribute bits `7:6`: `AP[2:1]` access permissions.
pub const DESC_AP_SHIFT: u32 = 6;
pub const DESC_AP_MASK: u64 = 0x3 << DESC_AP_SHIFT;
/// Lower attribute bits `9:8`: `SH[1:0]` shareability field.
pub const DESC_SH_SHIFT: u32 = 8;
pub const DESC_SH_MASK: u64 = 0x3 << DESC_SH_SHIFT;
/// Lower attribute bit 10: Access Flag (`AF`).
pub const DESC_AF: u64 = 1 << 10;
/// Lower attribute bit 11: Not Global (`nG`, ASID-tagged in TLB).
pub const DESC_NG: u64 = 1 << 11;
/// Upper attribute bit 51: Dirty Bit Modifier (`DBM`).
pub const DESC_DBM: u64 = 1 << 51;
/// Upper attribute bit 52: Contiguous hint (`Cont`).
pub const DESC_CONTIGUOUS: u64 = 1 << 52;
/// Upper attribute bit 53: Privileged Execute-Never (`PXN`).
pub const DESC_PXN: u64 = 1 << 53;
/// Upper attribute bit 54: Unprivileged Execute-Never (`UXN` / `XN`).
pub const DESC_UXN: u64 = 1 << 54;
/// Bitmask of all bits recognized by [`PageDescriptor`].
pub const PAGE_DESC_KNOWN_MASK: u64 = DESC_VALID
    | DESC_TABLE_OR_PAGE
    | DESC_ATTR_IDX_MASK
    | DESC_AP_MASK
    | DESC_SH_MASK
    | DESC_AF
    | DESC_NG
    | OA_MASK_4K
    | DESC_DBM
    | DESC_CONTIGUOUS
    | DESC_PXN
    | DESC_UXN;
/// Bitmask of all bits recognized by [`TableDescriptor`].
pub const TABLE_DESC_KNOWN_MASK: u64 = DESC_VALID | DESC_TABLE_OR_PAGE | OA_MASK_4K;

/// AArch64 Stage 1 data access permission encoding (`AP[2:1]`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum AccessPermission {
    /// `0b00`: Read/Write at EL1, no access at EL0.
    El1Rw = 0,
    /// `0b01`: Read/Write at EL1 and EL0.
    El1El0Rw = 1,
    /// `0b10`: Read-Only at EL1, no access at EL0.
    El1Ro = 2,
    /// `0b11`: Read-Only at EL1 and EL0.
    El1El0Ro = 3,
}

impl AccessPermission {
    /// Decodes `AP[2:1]` from a raw 2-bit value.
    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        match bits & 0x3 {
            0 => Self::El1Rw,
            1 => Self::El1El0Rw,
            2 => Self::El1Ro,
            _ => Self::El1El0Ro,
        }
    }
}

/// AArch64 Stage 1 shareability encoding (`SH[1:0]`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum Shareability {
    /// `0b00`: Non-shareable.
    NonShareable = 0,
    /// `0b10`: Outer shareable.
    OuterShareable = 2,
    /// `0b11`: Inner shareable.
    InnerShareable = 3,
}

impl Shareability {
    /// Decodes `SH[1:0]` from a raw 2-bit value (`0b01` is reserved and returns `None`).
    #[must_use]
    pub const fn from_bits(bits: u64) -> Option<Self> {
        match bits & 0x3 {
            0 => Some(Self::NonShareable),
            2 => Some(Self::OuterShareable),
            3 => Some(Self::InnerShareable),
            _ => None,
        }
    }
}

/// 4-level VMSAv8-64 translation table level (4 KiB granule, 48-bit VA).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PageTableLevel {
    L0 = 0,
    L1 = 1,
    L2 = 2,
    L3 = 3,
}

impl PageTableLevel {
    /// Returns the bit shift for indexing a table at this level.
    #[must_use]
    pub const fn va_shift(self) -> u32 {
        match self {
            Self::L0 => 39,
            Self::L1 => 30,
            Self::L2 => 21,
            Self::L3 => 12,
        }
    }

    /// Extracts the 9-bit table entry index (`0..512`) for `va` at this level.
    #[must_use]
    pub const fn va_index(self, va: VirtAddr) -> u16 {
        ((va.0 >> self.va_shift()) & VA_LEVEL_INDEX_MASK) as u16
    }
}

/// Next-level table descriptor (L0, L1, or L2, 4 KiB granule).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct TableDescriptor(u64);

impl TableDescriptor {
    /// Creates an invalid (zero) table descriptor.
    #[must_use]
    pub const fn invalid() -> Self {
        Self(0)
    }

    /// Constructs a valid table descriptor pointing to a 4 KiB-aligned next-level table.
    pub const fn new(next_table_pa: PhysAddr) -> Result<Self, Errno> {
        if !next_table_pa.is_page_aligned() || next_table_pa.0 > MAX_PA_48 {
            return Err(Errno::Einval);
        }
        Ok(Self(
            (next_table_pa.0 & OA_MASK_4K) | DESC_TABLE_OR_PAGE | DESC_VALID,
        ))
    }

    /// Wraps a raw 64-bit descriptor value.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit descriptor value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns `true` when both the valid bit and table bit are set.
    #[must_use]
    pub const fn is_valid_table(self) -> bool {
        (self.0 & (DESC_VALID | DESC_TABLE_OR_PAGE)) == (DESC_VALID | DESC_TABLE_OR_PAGE)
    }

    /// Extracts the next-level table physical address.
    #[must_use]
    pub const fn next_table_pa(self) -> PhysAddr {
        PhysAddr(self.0 & OA_MASK_4K)
    }

    /// Verifies that the descriptor has no unknown bits and (when valid) is a well-formed table.
    pub const fn verify_invariants(self) -> Result<(), Errno> {
        if self.0 == 0 {
            return Ok(());
        }
        if (self.0 & !TABLE_DESC_KNOWN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if !self.is_valid_table() {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Level-3 4 KiB page descriptor (VMSAv8-64 Stage 1).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct PageDescriptor(u64);

impl PageDescriptor {
    /// Creates an invalid (unmapped) page descriptor.
    #[must_use]
    pub const fn invalid() -> Self {
        Self(0)
    }

    /// Builds a valid L3 4 KiB page descriptor from explicit architectural fields.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        pa: PhysAddr,
        ap: AccessPermission,
        sh: Shareability,
        attr_index: u8,
        pxn: bool,
        uxn: bool,
        ng: bool,
        af: bool,
    ) -> Result<Self, Errno> {
        if !pa.is_page_aligned() || pa.0 > MAX_PA_48 || attr_index >= 8 {
            return Err(Errno::Einval);
        }
        if matches!(ap, AccessPermission::El1El0Rw | AccessPermission::El1El0Ro) && !pxn {
            return Err(Errno::Eperm);
        }
        let mut raw = (pa.0 & OA_MASK_4K) | DESC_TABLE_OR_PAGE | DESC_VALID;
        raw |= (attr_index as u64) << DESC_ATTR_IDX_SHIFT;
        raw |= (ap as u64) << DESC_AP_SHIFT;
        raw |= (sh as u64) << DESC_SH_SHIFT;
        if af {
            raw |= DESC_AF;
        }
        if ng {
            raw |= DESC_NG;
        }
        if pxn {
            raw |= DESC_PXN;
        }
        if uxn {
            raw |= DESC_UXN;
        }
        Ok(Self(raw))
    }

    /// Builds a valid L3 4 KiB page descriptor from Linux-style [`ProtFlags`], enforcing W^X.
    ///
    /// Returns [`PageDescriptor::invalid`] for `PROT_NONE` (no read, write, or exec) so
    /// inaccessible pages are never exposed as `El1El0Ro`.
    pub const fn new_from_prot(
        pa: PhysAddr,
        prot: ProtFlags,
        attr_index: u8,
        user: bool,
        global: bool,
    ) -> Result<Self, Errno> {
        if !pa.is_page_aligned() || pa.0 > MAX_PA_48 || attr_index >= 8 {
            return Err(Errno::Einval);
        }
        if prot.is_wx() || (prot.write && !prot.read) {
            return Err(Errno::Einval);
        }
        if !prot.read && !prot.write && !prot.exec {
            return Ok(Self::invalid());
        }
        let ap = match (user, prot.write) {
            (true, true) => AccessPermission::El1El0Rw,
            (true, false) => AccessPermission::El1El0Ro,
            (false, true) => AccessPermission::El1Rw,
            (false, false) => AccessPermission::El1Ro,
        };
        let uxn = !(user && prot.exec);
        let pxn = user || !prot.exec;
        Self::new(
            pa,
            ap,
            Shareability::InnerShareable,
            attr_index,
            pxn,
            uxn,
            !global,
            true,
        )
    }

    /// Wraps a raw 64-bit descriptor value.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit descriptor value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns `true` when bit 0 (valid) is set.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        (self.0 & DESC_VALID) != 0
    }

    /// Returns `true` when both valid and L3 page bits (`0b11`) are set.
    #[must_use]
    pub const fn is_valid_page(self) -> bool {
        (self.0 & (DESC_VALID | DESC_TABLE_OR_PAGE)) == (DESC_VALID | DESC_TABLE_OR_PAGE)
    }

    /// Extracts the 4 KiB-aligned output physical address.
    #[must_use]
    pub const fn output_pa(self) -> PhysAddr {
        PhysAddr(self.0 & OA_MASK_4K)
    }

    /// Extracts `AttrIndx` (`0..=7`) into `MAIR_EL1`.
    #[must_use]
    pub const fn attr_index(self) -> u8 {
        ((self.0 & DESC_ATTR_IDX_MASK) >> DESC_ATTR_IDX_SHIFT) as u8
    }

    /// Extracts `AP[2:1]`.
    #[must_use]
    pub const fn access_permission(self) -> AccessPermission {
        AccessPermission::from_bits((self.0 & DESC_AP_MASK) >> DESC_AP_SHIFT)
    }

    /// Extracts `SH[1:0]`, returning `None` for the reserved `0b01` encoding.
    #[must_use]
    pub const fn shareability(self) -> Option<Shareability> {
        Shareability::from_bits((self.0 & DESC_SH_MASK) >> DESC_SH_SHIFT)
    }

    /// Returns `true` if the Access Flag (`AF`) is set.
    #[must_use]
    pub const fn is_accessed(self) -> bool {
        (self.0 & DESC_AF) != 0
    }

    /// Returns `true` if the Not-Global (`nG`) bit is set.
    #[must_use]
    pub const fn is_non_global(self) -> bool {
        (self.0 & DESC_NG) != 0
    }

    /// Returns `true` if Privileged Execute-Never (`PXN`) is set.
    #[must_use]
    pub const fn is_pxn(self) -> bool {
        (self.0 & DESC_PXN) != 0
    }

    /// Returns `true` if Unprivileged Execute-Never (`UXN`) is set.
    #[must_use]
    pub const fn is_uxn(self) -> bool {
        (self.0 & DESC_UXN) != 0
    }

    /// Projects this descriptor's permissions back into [`ProtFlags`].
    #[must_use]
    pub const fn to_prot_flags(self, user: bool) -> ProtFlags {
        if !self.is_valid_page() {
            return ProtFlags {
                read: false,
                write: false,
                exec: false,
            };
        }
        let ap = self.access_permission();
        let (read, write) = if user {
            match ap {
                AccessPermission::El1El0Rw => (true, true),
                AccessPermission::El1El0Ro => (true, false),
                AccessPermission::El1Rw | AccessPermission::El1Ro => (false, false),
            }
        } else {
            match ap {
                AccessPermission::El1Rw | AccessPermission::El1El0Rw => (true, true),
                AccessPermission::El1Ro | AccessPermission::El1El0Ro => (true, false),
            }
        };
        let exec = if user { !self.is_uxn() } else { !self.is_pxn() };
        ProtFlags { read, write, exec }
    }

    /// Verifies structural invariants: valid L3 encoding, valid shareability, and W^X safety.
    pub const fn verify_invariants(self) -> Result<(), Errno> {
        if self.0 == 0 {
            return Ok(());
        }
        if (self.0 & !PAGE_DESC_KNOWN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if !self.is_valid_page() {
            return Err(Errno::Einval);
        }
        if self.shareability().is_none() {
            return Err(Errno::Einval);
        }
        let ap = self.access_permission();
        let user_missing_pxn =
            matches!(ap, AccessPermission::El1El0Rw | AccessPermission::El1El0Ro) && !self.is_pxn();
        let user_wx = matches!(ap, AccessPermission::El1El0Rw) && !self.is_uxn();
        let kern_wx = matches!(ap, AccessPermission::El1Rw) && !self.is_pxn();
        if user_missing_pxn || user_wx || kern_wx {
            return Err(Errno::Eperm);
        }
        Ok(())
    }
}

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

// ---------------------------------------------------------------------------
// GICv3 register layouts and deterministic mock state
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// PL011 UART register layout and deterministic mock FIFO
// ---------------------------------------------------------------------------

/// ARM PrimeCell PL011 UART register offsets and bit masks.
pub mod pl011 {
    pub const DR: u64 = 0x00;
    pub const RSR_ECR: u64 = 0x04;
    pub const FR: u64 = 0x18;
    pub const IBRD: u64 = 0x24;
    pub const FBRD: u64 = 0x28;
    pub const LCR_H: u64 = 0x2C;
    pub const CR: u64 = 0x30;
    pub const IFLS: u64 = 0x34;
    pub const IMSC: u64 = 0x38;
    pub const RIS: u64 = 0x3C;
    pub const MIS: u64 = 0x40;
    pub const ICR: u64 = 0x44;
    pub const DMACR: u64 = 0x48;
    /// Standard PL011 MMIO aperture size (4 KiB).
    pub const MIN_SIZE: u64 = 0x1000;

    pub const FR_BUSY: u32 = 1 << 3;
    pub const FR_RXFE: u32 = 1 << 4;
    pub const FR_TXFF: u32 = 1 << 5;
    pub const FR_RXFF: u32 = 1 << 6;
    pub const FR_TXFE: u32 = 1 << 7;

    pub const LCR_H_FEN: u32 = 1 << 4;
    pub const LCR_H_WLEN_8: u32 = 0b11 << 5;

    pub const CR_UARTEN: u32 = 1 << 0;
    pub const CR_TXE: u32 = 1 << 8;
    pub const CR_RXE: u32 = 1 << 9;

    pub const IMSC_RXIM: u32 = 1 << 4;
    pub const IMSC_TXIM: u32 = 1 << 5;
}

/// Validated PL011 UART MMIO layout descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Pl011Layout {
    region: IoMemRegion,
}

impl Pl011Layout {
    /// Validates a page-aligned PL011 MMIO aperture (at least 4 KiB).
    pub const fn new(base: PhysAddr, len: u64) -> Result<Self, Errno> {
        if len < pl011::MIN_SIZE {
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

    /// Returns the validated physical address for a 32-bit PL011 register at `offset`.
    pub const fn reg32_addr(self, offset: u64) -> Result<PhysAddr, Errno> {
        if (offset & 0x3) != 0 {
            return Err(Errno::Einval);
        }
        self.region.checked_offset(offset, 4)
    }
}

/// Fixed-capacity deterministic ring buffer for [`Pl011Mock`] (zero allocation, zero panics).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
struct ByteFifo<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> ByteFifo<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            head: 0,
            len: 0,
        }
    }

    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    const fn is_full(&self) -> bool {
        self.len >= N
    }

    fn push(&mut self, byte: u8) -> Result<(), Errno> {
        if N == 0 || self.is_full() {
            return Err(Errno::Eagain);
        }
        let tail = self.head.checked_add(self.len).ok_or(Errno::Eoverflow)?;
        let idx = tail.checked_rem(N).ok_or(Errno::Einval)?;
        let slot = self.buf.get_mut(idx).ok_or(Errno::Erange)?;
        *slot = byte;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    fn pop(&mut self) -> Option<u8> {
        if N == 0 || self.is_empty() {
            return None;
        }
        let byte = *self.buf.get(self.head)?;
        let next = self.head.checked_add(1)?;
        self.head = next.checked_rem(N)?;
        self.len = self.len.saturating_sub(1);
        Some(byte)
    }

    const fn verify_invariants(&self) -> Result<(), Errno> {
        if N == 0 || self.head >= N || self.len > N {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    fn hash_state(&self, hasher: &mut DeterministicHasher) {
        let len_u64 = u64::try_from(self.len).unwrap_or(0);
        hasher.write_u64(len_u64);
        let mut i = 0usize;
        while i < self.len {
            if let Some(pos) = self.head.checked_add(i).and_then(|v| v.checked_rem(N))
                && let Some(&b) = self.buf.get(pos)
            {
                hasher.write_bytes(&[b]);
            }
            i = i.saturating_add(1);
        }
    }
}

/// Deterministic PL011 UART mock with 64-byte TX and RX FIFOs.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Pl011Mock {
    cr: u32,
    lcr_h: u32,
    imsc: u32,
    ris: u32,
    rx: ByteFifo<64>,
    tx: ByteFifo<64>,
}

impl Default for Pl011Mock {
    fn default() -> Self {
        Self::new()
    }
}

impl Pl011Mock {
    /// Creates an enabled 8N1 PL011 mock UART with empty FIFOs.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cr: pl011::CR_UARTEN | pl011::CR_TXE | pl011::CR_RXE,
            lcr_h: pl011::LCR_H_WLEN_8 | pl011::LCR_H_FEN,
            imsc: 0,
            ris: pl011::IMSC_TXIM,
            rx: ByteFifo::new(),
            tx: ByteFifo::new(),
        }
    }

    /// Computes the live `FR` (Flag Register) bits from FIFO occupancy.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        let mut fr = 0u32;
        if self.rx.is_empty() {
            fr |= pl011::FR_RXFE;
        }
        if self.rx.is_full() {
            fr |= pl011::FR_RXFF;
        }
        if self.tx.is_empty() {
            fr |= pl011::FR_TXFE;
        }
        if self.tx.is_full() {
            fr |= pl011::FR_TXFF;
        }
        fr
    }

    /// Writes a byte into the TX FIFO (requires `UARTEN` and `TXE`).
    pub fn write_byte(&mut self, byte: u8) -> Result<(), Errno> {
        if (self.cr & (pl011::CR_UARTEN | pl011::CR_TXE)) != (pl011::CR_UARTEN | pl011::CR_TXE) {
            return Err(Errno::Enodev);
        }
        self.tx.push(byte)?;
        self.ris &= !pl011::IMSC_TXIM;
        Ok(())
    }

    /// Reads a byte from the RX FIFO (requires `UARTEN` and `RXE`).
    pub fn read_byte(&mut self) -> Result<u8, Errno> {
        if (self.cr & (pl011::CR_UARTEN | pl011::CR_RXE)) != (pl011::CR_UARTEN | pl011::CR_RXE) {
            return Err(Errno::Enodev);
        }
        let b = self.rx.pop().ok_or(Errno::Eagain)?;
        if self.rx.is_empty() {
            self.ris &= !pl011::IMSC_RXIM;
        }
        Ok(b)
    }

    /// Host-side helper to inject an incoming byte into the RX FIFO.
    pub fn push_rx_byte(&mut self, byte: u8) -> Result<(), Errno> {
        self.rx.push(byte)?;
        self.ris |= pl011::IMSC_RXIM;
        Ok(())
    }

    /// Host-side helper to drain the next transmitted byte from the TX FIFO.
    pub fn pop_tx_byte(&mut self) -> Option<u8> {
        let b = self.tx.pop();
        if self.tx.is_empty() {
            self.ris |= pl011::IMSC_TXIM;
        }
        b
    }

    /// Returns `MIS` (Masked Interrupt Status = `RIS & IMSC`).
    #[must_use]
    pub const fn mis(&self) -> u32 {
        self.ris & self.imsc
    }

    /// Updates `CR`.
    pub fn set_cr(&mut self, cr: u32) {
        self.cr = cr;
    }

    /// Updates `LCR_H`.
    pub fn set_lcr_h(&mut self, lcr_h: u32) {
        self.lcr_h = lcr_h;
    }

    /// Updates `IMSC`.
    pub fn set_imsc(&mut self, imsc: u32) {
        self.imsc = imsc;
    }

    /// Clears raw interrupt status bits indicated by `icr`.
    pub fn write_icr(&mut self, icr: u32) {
        self.ris &= !icr;
    }

    /// Verifies FIFO bounds invariants.
    pub const fn verify_invariants(&self) -> Result<(), Errno> {
        if let Err(e) = self.rx.verify_invariants() {
            return Err(e);
        }
        self.tx.verify_invariants()
    }

    /// Feeds PL011 state deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.cr);
        hasher.write_u32(self.lcr_h);
        hasher.write_u32(self.imsc);
        hasher.write_u32(self.ris);
        self.rx.hash_state(hasher);
        self.tx.hash_state(hasher);
    }
}

// ---------------------------------------------------------------------------
// Deterministic Ring-B AArch64 mock backend (implements PageTableContract)
// ---------------------------------------------------------------------------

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
