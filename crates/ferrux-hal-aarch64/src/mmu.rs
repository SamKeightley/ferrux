//! VMSAv8-64 Stage 1 translation descriptors and 4 KiB granule constants.

use ferrux_hal_tcb::PhysAddr;
use ferrux_types::{Errno, PAGE_MASK, PAGE_SIZE, ProtFlags, VirtAddr};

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
