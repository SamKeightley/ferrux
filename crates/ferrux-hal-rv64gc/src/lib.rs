#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! RV64GC Ring-B hardware layout builders and deterministic mock backend.
//!
//! Provides pure `#![no_std]`, `#![forbid(unsafe_code)]` encodings for:
//! - Sv39 / Sv48 page-table entries (`SvPte`), `satp`, and 16-bit ASIDs.
//! - Supervisor CSRs (`sstatus`, `stvec`, `scause`, `sepc`).
//! - CLINT and PLIC MMIO register layouts validated via [`ferrux_hal_tcb::IoMemRegion`].
//! - A fixed-capacity deterministic [`MockRv64Backend`] implementing
//!   [`ferrux_hal_tcb::PageTableContract`], invariant verification, and state hashing.

use ferrux_abi::ProtFlags;
use ferrux_hal_tcb::{PageTableContract, PhysAddr};
use ferrux_types::{DeterministicHasher, Errno, PAGE_MASK, Pid, VirtAddr};

/// Sv39 / Sv48 paging structures, PTE encoding, `satp`, and ASIDs.
pub mod paging {
    use super::*;

    /// Log2 of the architectural 4 KiB base page size.
    pub const PAGE_SHIFT: u32 = 12;
    /// Bit offset of the PPN field inside a 64-bit Sv39/Sv48 PTE.
    pub const PTE_PPN_SHIFT: u32 = 10;
    /// 44-bit PPN mask located at bits `53:10` of a Sv39/Sv48 PTE.
    pub const PTE_PPN_MASK: u64 = 0x003f_ffff_ffff_fc00;
    /// Mask of the 9-bit VPN index used at every Sv39/Sv48 translation level.
    pub const VPN_INDEX_MASK: u64 = 0x1ff;

    /// Number of translation levels in Sv39 paging.
    pub const SV39_LEVELS: usize = 3;
    /// Number of translation levels in Sv48 paging.
    pub const SV48_LEVELS: usize = 4;

    /// PTE Valid bit.
    pub const PTE_V: u64 = 1 << 0;
    /// PTE Readable bit.
    pub const PTE_R: u64 = 1 << 1;
    /// PTE Writable bit.
    pub const PTE_W: u64 = 1 << 2;
    /// PTE Executable bit.
    pub const PTE_X: u64 = 1 << 3;
    /// PTE User-accessible bit.
    pub const PTE_U: u64 = 1 << 4;
    /// PTE Global mapping bit.
    pub const PTE_G: u64 = 1 << 5;
    /// PTE Accessed bit.
    pub const PTE_A: u64 = 1 << 6;
    /// PTE Dirty bit.
    pub const PTE_D: u64 = 1 << 7;
    /// Mask for software-reserved bits `9:8`.
    pub const PTE_RSW_MASK: u64 = 0b11 << 8;
    /// Reserved upper bits `63:54` (must be zero without Svpbmt/Svnapot).
    pub const PTE_RESERVED_MASK: u64 = 0xffc0_0000_0000_0000;

    /// Bit offset of the `MODE` field in `satp`.
    pub const SATP_MODE_SHIFT: u32 = 60;
    /// Bit offset of the `ASID` field in `satp`.
    pub const SATP_ASID_SHIFT: u32 = 44;
    /// Mask of the 16-bit `ASID` field in `satp`.
    pub const SATP_ASID_MASK: u64 = 0xffff;
    /// Mask of the 44-bit root `PPN` field in `satp`.
    pub const SATP_PPN_MASK: u64 = 0x0fff_ffff_ffff;

    /// RISC-V Supervisor address translation mode encoded in `satp.MODE`.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
    #[repr(u8)]
    pub enum PagingMode {
        /// No translation or protection.
        Bare = 0,
        /// 39-bit virtual addressing, 3-level page table.
        Sv39 = 8,
        /// 48-bit virtual addressing, 4-level page table.
        Sv48 = 9,
    }

    impl PagingMode {
        /// Decodes the `satp.MODE` 4-bit field.
        pub const fn from_raw(raw: u64) -> Result<Self, Errno> {
            match raw {
                0 => Ok(Self::Bare),
                8 => Ok(Self::Sv39),
                9 => Ok(Self::Sv48),
                _ => Err(Errno::Einval),
            }
        }

        /// Returns the numeric encoding for `satp.MODE`.
        #[must_use]
        pub const fn as_u64(self) -> u64 {
            self as u64
        }

        /// Returns the number of page-table levels for this mode.
        #[must_use]
        pub const fn levels(self) -> usize {
            match self {
                Self::Bare => 0,
                Self::Sv39 => SV39_LEVELS,
                Self::Sv48 => SV48_LEVELS,
            }
        }
    }

    /// 16-bit Address Space Identifier for `satp.ASID`.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct Asid(pub u16);

    /// Encoded RV64 `satp` control register value.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
    pub struct Satp(pub u64);

    impl Satp {
        /// Builds a `satp` value from mode, ASID, and 44-bit root PPN.
        pub const fn new(mode: PagingMode, asid: Asid, root_ppn: u64) -> Result<Self, Errno> {
            if (root_ppn & !SATP_PPN_MASK) != 0 {
                return Err(Errno::Erange);
            }
            let raw = (mode.as_u64() << SATP_MODE_SHIFT)
                | ((asid.0 as u64) << SATP_ASID_SHIFT)
                | root_ppn;
            Ok(Self(raw))
        }

        /// Builds a `satp` value from a page-aligned root table physical address.
        pub const fn from_root_pa(
            mode: PagingMode,
            asid: Asid,
            root_pa: PhysAddr,
        ) -> Result<Self, Errno> {
            if !root_pa.is_page_aligned() {
                return Err(Errno::Einval);
            }
            Self::new(mode, asid, root_pa.0 >> PAGE_SHIFT)
        }

        /// Returns the raw 64-bit `satp` register value.
        #[must_use]
        pub const fn raw(self) -> u64 {
            self.0
        }

        /// Decodes the `MODE` field.
        pub const fn mode(self) -> Result<PagingMode, Errno> {
            PagingMode::from_raw(self.0 >> SATP_MODE_SHIFT)
        }

        /// Extracts the 16-bit `ASID` field.
        #[must_use]
        pub const fn asid(self) -> Asid {
            Asid(((self.0 >> SATP_ASID_SHIFT) & SATP_ASID_MASK) as u16)
        }

        /// Extracts the 44-bit root page-table PPN.
        #[must_use]
        pub const fn root_ppn(self) -> u64 {
            self.0 & SATP_PPN_MASK
        }

        /// Returns the root page-table physical address.
        #[must_use]
        pub const fn root_phys_addr(self) -> PhysAddr {
            PhysAddr(self.root_ppn() << PAGE_SHIFT)
        }
    }

    /// Decoded permission and metadata bits for a Sv39/Sv48 PTE.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
    pub struct PteFlags {
        pub valid: bool,
        pub read: bool,
        pub write: bool,
        pub exec: bool,
        pub user: bool,
        pub global: bool,
        pub accessed: bool,
        pub dirty: bool,
        pub rsw: u8,
    }

    impl PteFlags {
        /// Builds leaf PTE flags from ABI [`ProtFlags`], enforcing non-W^X and valid RWX encoding.
        pub const fn from_prot(prot: ProtFlags, user: bool, global: bool) -> Result<Self, Errno> {
            if prot.write && prot.exec {
                return Err(Errno::Eperm);
            }
            if prot.write && !prot.read {
                return Err(Errno::Einval);
            }
            Ok(Self {
                valid: true,
                read: prot.read,
                write: prot.write,
                exec: prot.exec,
                user,
                global,
                accessed: true,
                dirty: prot.write,
                rsw: 0,
            })
        }

        /// Returns `true` when at least one of `R`, `W`, or `X` is set.
        #[must_use]
        pub const fn is_leaf(self) -> bool {
            self.read || self.write || self.exec
        }

        /// Returns `true` if both `W` and `X` are set (W^X violation).
        #[must_use]
        pub const fn is_wx(self) -> bool {
            self.write && self.exec
        }

        /// Encodes these flags into bits `9:0` of a PTE.
        #[must_use]
        pub const fn to_bits(self) -> u64 {
            let mut bits = 0u64;
            if self.valid {
                bits |= PTE_V;
            }
            if self.read {
                bits |= PTE_R;
            }
            if self.write {
                bits |= PTE_W;
            }
            if self.exec {
                bits |= PTE_X;
            }
            if self.user {
                bits |= PTE_U;
            }
            if self.global {
                bits |= PTE_G;
            }
            if self.accessed {
                bits |= PTE_A;
            }
            if self.dirty {
                bits |= PTE_D;
            }
            bits | (((self.rsw as u64) & 0b11) << 8)
        }

        /// Decodes bits `9:0` of a raw PTE.
        #[must_use]
        pub const fn from_bits(raw: u64) -> Self {
            Self {
                valid: (raw & PTE_V) != 0,
                read: (raw & PTE_R) != 0,
                write: (raw & PTE_W) != 0,
                exec: (raw & PTE_X) != 0,
                user: (raw & PTE_U) != 0,
                global: (raw & PTE_G) != 0,
                accessed: (raw & PTE_A) != 0,
                dirty: (raw & PTE_D) != 0,
                rsw: ((raw >> 8) & 0b11) as u8,
            }
        }
    }

    /// 64-bit Sv39 / Sv48 Page Table Entry.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
    pub struct SvPte(pub u64);

    impl SvPte {
        /// Returns an invalid (zeroed) PTE.
        #[must_use]
        pub const fn invalid() -> Self {
            Self(0)
        }

        /// Builds a validated leaf PTE pointing to physical frame `pa`.
        pub const fn leaf(pa: PhysAddr, flags: PteFlags) -> Result<Self, Errno> {
            if !pa.is_page_aligned() {
                return Err(Errno::Einval);
            }
            if !flags.valid || !flags.is_leaf() {
                return Err(Errno::Einval);
            }
            if flags.write && !flags.read {
                return Err(Errno::Einval);
            }
            if flags.is_wx() {
                return Err(Errno::Eperm);
            }
            let ppn = pa.0 >> PAGE_SHIFT;
            if (ppn & !SATP_PPN_MASK) != 0 {
                return Err(Errno::Erange);
            }
            Ok(Self((ppn << PTE_PPN_SHIFT) | flags.to_bits()))
        }

        /// Builds a non-leaf (branch) PTE pointing to the next-level page table at `next_pa`.
        pub const fn branch(next_pa: PhysAddr) -> Result<Self, Errno> {
            if !next_pa.is_page_aligned() {
                return Err(Errno::Einval);
            }
            let ppn = next_pa.0 >> PAGE_SHIFT;
            if (ppn & !SATP_PPN_MASK) != 0 {
                return Err(Errno::Erange);
            }
            Ok(Self((ppn << PTE_PPN_SHIFT) | PTE_V))
        }

        /// Returns the raw 64-bit PTE value.
        #[must_use]
        pub const fn raw(self) -> u64 {
            self.0
        }

        /// Returns `true` if `PTE_V` is set.
        #[must_use]
        pub const fn is_valid(self) -> bool {
            (self.0 & PTE_V) != 0
        }

        /// Returns `true` if valid and at least one of `R`/`W`/`X` is set.
        #[must_use]
        pub const fn is_leaf(self) -> bool {
            self.is_valid() && (self.0 & (PTE_R | PTE_W | PTE_X)) != 0
        }

        /// Returns `true` if valid and none of `R`/`W`/`X` is set.
        #[must_use]
        pub const fn is_branch(self) -> bool {
            self.is_valid() && (self.0 & (PTE_R | PTE_W | PTE_X)) == 0
        }

        /// Decodes the flag bits of this PTE.
        #[must_use]
        pub const fn flags(self) -> PteFlags {
            PteFlags::from_bits(self.0)
        }

        /// Extracts the physical address encoded in the PTE's 44-bit PPN field.
        #[must_use]
        pub const fn phys_addr(self) -> PhysAddr {
            PhysAddr(((self.0 & PTE_PPN_MASK) >> PTE_PPN_SHIFT) << PAGE_SHIFT)
        }

        /// Checks architectural invariants on this PTE.
        ///
        /// Rejects non-zero reserved bits, write-only leaves, W^X leaves, and non-leaf
        /// (branch) PTEs with `U`, `A`, or `D` bits set (RISC-V Sv39/Sv48 specification).
        pub const fn verify_invariants(self) -> Result<(), Errno> {
            if (self.0 & PTE_RESERVED_MASK) != 0 {
                return Err(Errno::Einval);
            }
            if !self.is_valid() {
                return Ok(());
            }
            if self.is_branch() && (self.0 & (PTE_U | PTE_A | PTE_D)) != 0 {
                return Err(Errno::Einval);
            }
            let flags = self.flags();
            if flags.write && !flags.read {
                return Err(Errno::Einval);
            }
            if flags.is_wx() {
                return Err(Errno::Eperm);
            }
            Ok(())
        }

        /// Verifies PTE invariants paired with its target virtual address `va`.
        ///
        /// Forbids `PTE_U = 1` on higher-half (kernel) virtual addresses.
        pub const fn verify_for_va(self, mode: PagingMode, va: VirtAddr) -> Result<(), Errno> {
            if !is_canonical_for_mode(mode, va) {
                return Err(Errno::Efault);
            }
            if let Err(e) = self.verify_invariants() {
                return Err(e);
            }
            if self.is_valid() && self.flags().user && is_higher_half_va(va) {
                return Err(Errno::Eperm);
            }
            Ok(())
        }
    }

    /// Returns `true` if `va` lies in the higher-half (kernel) virtual address range.
    #[must_use]
    pub const fn is_higher_half_va(va: VirtAddr) -> bool {
        (va.0 as i64) < 0
    }

    /// Checks whether `va` is a canonical sign-extended Sv39 virtual address.
    #[must_use]
    pub const fn is_canonical_sv39(va: VirtAddr) -> bool {
        let top = (va.0 as i64) >> 38;
        top == 0 || top == -1
    }

    /// Checks whether `va` is a canonical sign-extended Sv48 virtual address.
    #[must_use]
    pub const fn is_canonical_sv48(va: VirtAddr) -> bool {
        let top = (va.0 as i64) >> 47;
        top == 0 || top == -1
    }

    /// Checks whether `va` is canonical for the given [`PagingMode`].
    #[must_use]
    pub const fn is_canonical_for_mode(mode: PagingMode, va: VirtAddr) -> bool {
        match mode {
            PagingMode::Bare => true,
            PagingMode::Sv39 => is_canonical_sv39(va),
            PagingMode::Sv48 => is_canonical_sv48(va),
        }
    }

    /// Extracts the 9-bit VPN index at `level` (`0..=2` for Sv39, `0..=3` for Sv48).
    #[must_use]
    pub const fn vpn_index(mode: PagingMode, va: VirtAddr, level: usize) -> Option<u16> {
        if level >= mode.levels() {
            return None;
        }
        let level_u32 = level as u32;
        let shift = PAGE_SHIFT.saturating_add(level_u32.saturating_mul(9));
        Some(((va.0 >> shift) & VPN_INDEX_MASK) as u16)
    }
}

/// Supervisor CSR layouts: `sstatus`, `stvec`, `scause`, `sepc`.
pub mod csr {
    use super::*;

    /// Supervisor Interrupt Enable.
    pub const SSTATUS_SIE: u64 = 1 << 1;
    /// Supervisor Previous Interrupt Enable.
    pub const SSTATUS_SPIE: u64 = 1 << 5;
    /// User-mode Big-Endian bit.
    pub const SSTATUS_UBE: u64 = 1 << 6;
    /// Supervisor Previous Privilege (0 = U-mode, 1 = S-mode).
    pub const SSTATUS_SPP: u64 = 1 << 8;
    /// Vector extension state mask (`10:9`).
    pub const SSTATUS_VS_MASK: u64 = 0b11 << 9;
    /// Floating-point state mask (`14:13`).
    pub const SSTATUS_FS_MASK: u64 = 0b11 << 13;
    /// Additional user extension state mask (`16:15`).
    pub const SSTATUS_XS_MASK: u64 = 0b11 << 15;
    /// Permit Supervisor User Memory access.
    pub const SSTATUS_SUM: u64 = 1 << 18;
    /// Make eXecutable Readable.
    pub const SSTATUS_MXR: u64 = 1 << 19;
    /// User XLEN mask (`33:32`).
    pub const SSTATUS_UXL_MASK: u64 = 0b11 << 32;
    /// User XLEN = 64 bits encoding.
    pub const SSTATUS_UXL_64: u64 = 0b10 << 32;
    /// State Dirty summary bit.
    pub const SSTATUS_SD: u64 = 1 << 63;

    /// Bitmask of all recognized RV64 `sstatus` fields.
    pub const SSTATUS_KNOWN_MASK: u64 = SSTATUS_SIE
        | SSTATUS_SPIE
        | SSTATUS_UBE
        | SSTATUS_SPP
        | SSTATUS_VS_MASK
        | SSTATUS_FS_MASK
        | SSTATUS_XS_MASK
        | SSTATUS_SUM
        | SSTATUS_MXR
        | SSTATUS_UXL_MASK
        | SSTATUS_SD;

    /// Encoded `sstatus` supervisor status CSR.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
    pub struct Sstatus(pub u64);

    impl Sstatus {
        /// Builds a sanitized `sstatus` suitable for returning to 64-bit U-mode.
        #[must_use]
        pub const fn new_user_return(enable_interrupts: bool) -> Self {
            let mut raw = SSTATUS_UXL_64;
            if enable_interrupts {
                raw |= SSTATUS_SPIE;
            }
            Self(raw)
        }

        /// Validates `sstatus` fields: no reserved bits, `UXL == 64-bit`, and `SD` consistency.
        pub const fn validate(self) -> Result<(), Errno> {
            if (self.0 & !SSTATUS_KNOWN_MASK) != 0 {
                return Err(Errno::Einval);
            }
            if (self.0 & SSTATUS_UXL_MASK) != SSTATUS_UXL_64 {
                return Err(Errno::Einval);
            }
            let any_dirty = (self.0 & SSTATUS_VS_MASK) == SSTATUS_VS_MASK
                || (self.0 & SSTATUS_FS_MASK) == SSTATUS_FS_MASK
                || (self.0 & SSTATUS_XS_MASK) == SSTATUS_XS_MASK;
            if ((self.0 & SSTATUS_SD) != 0) != any_dirty {
                return Err(Errno::Einval);
            }
            Ok(())
        }

        /// Validates and executes an architectural `sret` transition (`SIE <- SPIE`, `SPIE <- 1`,
        /// `SPP <- 0`), forbidding `SUM = 1` when returning to U-mode.
        pub const fn sret_transition(self) -> Result<Self, Errno> {
            if let Err(e) = self.validate() {
                return Err(e);
            }
            if !self.spp_supervisor() && self.sum() {
                return Err(Errno::Eperm);
            }
            let mut next = self.0 & !(SSTATUS_SIE | SSTATUS_SPP);
            if self.spie() {
                next |= SSTATUS_SIE;
            }
            next |= SSTATUS_SPIE;
            Ok(Self(next))
        }

        /// Returns the raw 64-bit register value.
        #[must_use]
        pub const fn raw(self) -> u64 {
            self.0
        }

        /// Returns `true` if `SIE` is set.
        #[must_use]
        pub const fn sie(self) -> bool {
            (self.0 & SSTATUS_SIE) != 0
        }

        /// Returns `true` if `SPIE` is set.
        #[must_use]
        pub const fn spie(self) -> bool {
            (self.0 & SSTATUS_SPIE) != 0
        }

        /// Returns `true` if `SPP` indicates S-mode.
        #[must_use]
        pub const fn spp_supervisor(self) -> bool {
            (self.0 & SSTATUS_SPP) != 0
        }

        /// Returns `true` if `SUM` is set.
        #[must_use]
        pub const fn sum(self) -> bool {
            (self.0 & SSTATUS_SUM) != 0
        }

        /// Returns `true` if `MXR` is set.
        #[must_use]
        pub const fn mxr(self) -> bool {
            (self.0 & SSTATUS_MXR) != 0
        }

        /// Returns a copy with `SIE` updated.
        #[must_use]
        pub const fn with_sie(self, enabled: bool) -> Self {
            if enabled {
                Self(self.0 | SSTATUS_SIE)
            } else {
                Self(self.0 & !SSTATUS_SIE)
            }
        }

        /// Returns a copy with `SUM` updated.
        #[must_use]
        pub const fn with_sum(self, enabled: bool) -> Self {
            if enabled {
                Self(self.0 | SSTATUS_SUM)
            } else {
                Self(self.0 & !SSTATUS_SUM)
            }
        }
    }

    /// Mask for the 2-bit `stvec.MODE` field.
    pub const STVEC_MODE_MASK: u64 = 0b11;
    /// Mask for the 4-byte-aligned `stvec.BASE` field.
    pub const STVEC_BASE_MASK: u64 = !STVEC_MODE_MASK;

    /// Trap vector base address mode encoded in `stvec.MODE`.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
    #[repr(u8)]
    pub enum StvecMode {
        /// All traps jump directly to `BASE`.
        Direct = 0,
        /// Interrupts jump to `BASE + 4 * cause`.
        Vectored = 1,
    }

    /// Encoded `stvec` supervisor trap-vector CSR.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
    pub struct Stvec(pub u64);

    impl Stvec {
        /// Builds a validated `stvec` requiring a 4-byte-aligned base address.
        pub const fn new(base: u64, mode: StvecMode) -> Result<Self, Errno> {
            if (base & STVEC_MODE_MASK) != 0 {
                return Err(Errno::Einval);
            }
            Ok(Self(base | (mode as u64)))
        }

        /// Returns the raw 64-bit register value.
        #[must_use]
        pub const fn raw(self) -> u64 {
            self.0
        }

        /// Returns the trap vector base address.
        #[must_use]
        pub const fn base(self) -> u64 {
            self.0 & STVEC_BASE_MASK
        }

        /// Decodes `stvec.MODE`.
        pub const fn mode(self) -> Result<StvecMode, Errno> {
            match self.0 & STVEC_MODE_MASK {
                0 => Ok(StvecMode::Direct),
                1 => Ok(StvecMode::Vectored),
                _ => Err(Errno::Einval),
            }
        }
    }

    /// Interrupt flag bit (bit 63) in `scause`.
    pub const SCAUSE_INTERRUPT_BIT: u64 = 1 << 63;
    /// Exception/interrupt code mask (bits `62:0`) in `scause`.
    pub const SCAUSE_CODE_MASK: u64 = !SCAUSE_INTERRUPT_BIT;

    /// Decoded RV64 supervisor trap cause.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
    pub enum TrapCause {
        SupervisorSoftwareInterrupt,
        SupervisorTimerInterrupt,
        SupervisorExternalInterrupt,
        UnknownInterrupt(u64),
        InstructionAddressMisaligned,
        InstructionAccessFault,
        IllegalInstruction,
        Breakpoint,
        LoadAddressMisaligned,
        LoadAccessFault,
        StoreAddressMisaligned,
        StoreAccessFault,
        UserEnvCall,
        SupervisorEnvCall,
        InstructionPageFault,
        LoadPageFault,
        StorePageFault,
        UnknownException(u64),
    }

    /// Encoded `scause` supervisor trap-cause CSR.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
    pub struct Scause(pub u64);

    impl Scause {
        /// Encodes an interrupt cause.
        #[must_use]
        pub const fn encode_interrupt(code: u64) -> Self {
            Self(SCAUSE_INTERRUPT_BIT | (code & SCAUSE_CODE_MASK))
        }

        /// Encodes a synchronous exception cause.
        #[must_use]
        pub const fn encode_exception(code: u64) -> Self {
            Self(code & SCAUSE_CODE_MASK)
        }

        /// Returns the raw 64-bit register value.
        #[must_use]
        pub const fn raw(self) -> u64 {
            self.0
        }

        /// Returns `true` when the cause represents an asynchronous interrupt.
        #[must_use]
        pub const fn is_interrupt(self) -> bool {
            (self.0 & SCAUSE_INTERRUPT_BIT) != 0
        }

        /// Extracts the exception/interrupt code without the interrupt bit.
        #[must_use]
        pub const fn code(self) -> u64 {
            self.0 & SCAUSE_CODE_MASK
        }

        /// Decodes this `scause` value into a [`TrapCause`].
        #[must_use]
        pub const fn decode(self) -> TrapCause {
            let code = self.code();
            if self.is_interrupt() {
                match code {
                    1 => TrapCause::SupervisorSoftwareInterrupt,
                    5 => TrapCause::SupervisorTimerInterrupt,
                    9 => TrapCause::SupervisorExternalInterrupt,
                    other => TrapCause::UnknownInterrupt(other),
                }
            } else {
                match code {
                    0 => TrapCause::InstructionAddressMisaligned,
                    1 => TrapCause::InstructionAccessFault,
                    2 => TrapCause::IllegalInstruction,
                    3 => TrapCause::Breakpoint,
                    4 => TrapCause::LoadAddressMisaligned,
                    5 => TrapCause::LoadAccessFault,
                    6 => TrapCause::StoreAddressMisaligned,
                    7 => TrapCause::StoreAccessFault,
                    8 => TrapCause::UserEnvCall,
                    9 => TrapCause::SupervisorEnvCall,
                    12 => TrapCause::InstructionPageFault,
                    13 => TrapCause::LoadPageFault,
                    15 => TrapCause::StorePageFault,
                    other => TrapCause::UnknownException(other),
                }
            }
        }
    }

    /// Encoded `sepc` supervisor exception program counter CSR.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
    pub struct Sepc(pub u64);

    impl Sepc {
        /// Builds a validated `sepc` aligned to 2 bytes (RVC) or 4 bytes (base RV64I).
        pub const fn new(addr: u64, compressed: bool) -> Result<Self, Errno> {
            let align_mask = if compressed { 0b1 } else { 0b11 };
            if (addr & align_mask) != 0 {
                return Err(Errno::Einval);
            }
            Ok(Self(addr))
        }

        /// Returns the raw 64-bit register value.
        #[must_use]
        pub const fn raw(self) -> u64 {
            self.0
        }

        /// Returns `true` if `sepc` is 4-byte aligned.
        #[must_use]
        pub const fn is_aligned_4(self) -> bool {
            (self.0 & 0b11) == 0
        }
    }
}

/// CLINT and PLIC MMIO register layouts.
pub mod irq {
    use super::*;
    use ferrux_hal_tcb::IoMemRegion;

    /// Default QEMU `virt` CLINT base physical address.
    pub const CLINT_DEFAULT_BASE: u64 = 0x0200_0000;
    /// Size of the standard CLINT MMIO window.
    pub const CLINT_REGION_SIZE: u64 = 0x1_0000;
    /// Offset of `msip[0]` within CLINT.
    pub const CLINT_MSIP_BASE: u64 = 0x0000;
    /// Offset of `mtimecmp[0]` within CLINT.
    pub const CLINT_MTIMECMP_BASE: u64 = 0x4000;
    /// Offset of `mtime` within CLINT.
    pub const CLINT_MTIME_OFFSET: u64 = 0xbff8;
    /// Maximum number of harts supported by the standard CLINT MMIO map (`0..4095`).
    /// `hart_id >= 4095` would alias `mtimecmp` into `mtime` (`0xbff8`) or `msip` into `mtimecmp`.
    pub const CLINT_MAX_HARTS: u32 = 4095;

    /// Validated CLINT MMIO layout helper.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
    pub struct ClintLayout {
        region: IoMemRegion,
    }

    impl ClintLayout {
        /// Constructs a CLINT layout rooted at `base`.
        pub const fn new(base: PhysAddr) -> Result<Self, Errno> {
            match IoMemRegion::new(base, CLINT_REGION_SIZE) {
                Ok(region) => Ok(Self { region }),
                Err(e) => Err(e),
            }
        }

        /// Underlying validated [`IoMemRegion`].
        #[must_use]
        pub const fn region(&self) -> IoMemRegion {
            self.region
        }

        /// Physical address of `msip[hart_id]` (32-bit register).
        pub const fn msip_addr(&self, hart_id: u32) -> Result<PhysAddr, Errno> {
            if hart_id >= CLINT_MAX_HARTS {
                return Err(Errno::Erange);
            }
            let offset = match (hart_id as u64).checked_mul(4) {
                Some(v) => match CLINT_MSIP_BASE.checked_add(v) {
                    Some(off) => off,
                    None => return Err(Errno::Eoverflow),
                },
                None => return Err(Errno::Eoverflow),
            };
            self.region.checked_offset(offset, 4)
        }

        /// Physical address of `mtimecmp[hart_id]` (64-bit register).
        pub const fn mtimecmp_addr(&self, hart_id: u32) -> Result<PhysAddr, Errno> {
            if hart_id >= CLINT_MAX_HARTS {
                return Err(Errno::Erange);
            }
            let offset = match (hart_id as u64).checked_mul(8) {
                Some(v) => match CLINT_MTIMECMP_BASE.checked_add(v) {
                    Some(off) => off,
                    None => return Err(Errno::Eoverflow),
                },
                None => return Err(Errno::Eoverflow),
            };
            self.region.checked_offset(offset, 8)
        }

        /// Physical address of `mtime` (64-bit register).
        pub const fn mtime_addr(&self) -> Result<PhysAddr, Errno> {
            self.region.checked_offset(CLINT_MTIME_OFFSET, 8)
        }
    }

    /// Default QEMU `virt` PLIC base physical address.
    pub const PLIC_DEFAULT_BASE: u64 = 0x0c00_0000;
    /// Size of the standard PLIC MMIO window.
    pub const PLIC_REGION_SIZE: u64 = 0x0400_0000;
    /// Offset of interrupt source priority registers (`irq * 4`).
    pub const PLIC_PRIORITY_BASE: u64 = 0x0000_0000;
    /// Offset of interrupt pending bitmask words.
    pub const PLIC_PENDING_BASE: u64 = 0x0000_1000;
    /// Offset of per-context enable bitmask words.
    pub const PLIC_ENABLE_BASE: u64 = 0x0000_2000;
    /// Stride between consecutive contexts in the enable region.
    pub const PLIC_ENABLE_STRIDE: u64 = 0x80;
    /// Offset of per-context threshold and claim/complete registers.
    pub const PLIC_CONTEXT_BASE: u64 = 0x0020_0000;
    /// Stride between consecutive contexts in the control region.
    pub const PLIC_CONTEXT_STRIDE: u64 = 0x1000;
    /// Offset of priority threshold register within a context frame.
    pub const PLIC_THRESHOLD_OFFSET: u64 = 0x0;
    /// Offset of claim/complete register within a context frame.
    pub const PLIC_CLAIM_OFFSET: u64 = 0x4;
    /// Maximum architectural PLIC interrupt source ID.
    pub const PLIC_MAX_IRQ: u32 = 1023;

    /// Validated PLIC MMIO layout helper.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
    pub struct PlicLayout {
        region: IoMemRegion,
    }

    impl PlicLayout {
        /// Constructs a PLIC layout rooted at `base`.
        pub const fn new(base: PhysAddr) -> Result<Self, Errno> {
            match IoMemRegion::new(base, PLIC_REGION_SIZE) {
                Ok(region) => Ok(Self { region }),
                Err(e) => Err(e),
            }
        }

        /// Underlying validated [`IoMemRegion`].
        #[must_use]
        pub const fn region(&self) -> IoMemRegion {
            self.region
        }

        /// Physical address of the 32-bit priority register for `irq` (`1..=1023`).
        pub const fn priority_addr(&self, irq: u32) -> Result<PhysAddr, Errno> {
            if irq == 0 || irq > PLIC_MAX_IRQ {
                return Err(Errno::Erange);
            }
            let offset = match (irq as u64).checked_mul(4) {
                Some(v) => match PLIC_PRIORITY_BASE.checked_add(v) {
                    Some(off) => off,
                    None => return Err(Errno::Eoverflow),
                },
                None => return Err(Errno::Eoverflow),
            };
            self.region.checked_offset(offset, 4)
        }

        /// Physical address of the 32-bit pending word covering `irq`.
        pub const fn pending_word_addr(&self, irq: u32) -> Result<PhysAddr, Errno> {
            if irq == 0 || irq > PLIC_MAX_IRQ {
                return Err(Errno::Erange);
            }
            let word = (irq / 32) as u64;
            let offset = match word.checked_mul(4) {
                Some(v) => match PLIC_PENDING_BASE.checked_add(v) {
                    Some(off) => off,
                    None => return Err(Errno::Eoverflow),
                },
                None => return Err(Errno::Eoverflow),
            };
            self.region.checked_offset(offset, 4)
        }

        /// Physical address of the 32-bit enable word for `(context, irq)`.
        pub const fn enable_word_addr(&self, context: u32, irq: u32) -> Result<PhysAddr, Errno> {
            if irq == 0 || irq > PLIC_MAX_IRQ {
                return Err(Errno::Erange);
            }
            let ctx_off = match (context as u64).checked_mul(PLIC_ENABLE_STRIDE) {
                Some(v) => v,
                None => return Err(Errno::Eoverflow),
            };
            let word_off = match ((irq / 32) as u64).checked_mul(4) {
                Some(v) => v,
                None => return Err(Errno::Eoverflow),
            };
            let offset = match PLIC_ENABLE_BASE.checked_add(ctx_off) {
                Some(a) => match a.checked_add(word_off) {
                    Some(b) => b,
                    None => return Err(Errno::Eoverflow),
                },
                None => return Err(Errno::Eoverflow),
            };
            self.region.checked_offset(offset, 4)
        }

        /// Physical address of the priority threshold register for `context`.
        pub const fn threshold_addr(&self, context: u32) -> Result<PhysAddr, Errno> {
            let ctx_off = match (context as u64).checked_mul(PLIC_CONTEXT_STRIDE) {
                Some(v) => v,
                None => return Err(Errno::Eoverflow),
            };
            let offset = match PLIC_CONTEXT_BASE.checked_add(ctx_off) {
                Some(a) => match a.checked_add(PLIC_THRESHOLD_OFFSET) {
                    Some(b) => b,
                    None => return Err(Errno::Eoverflow),
                },
                None => return Err(Errno::Eoverflow),
            };
            self.region.checked_offset(offset, 4)
        }

        /// Physical address of the claim/complete register for `context`.
        pub const fn claim_complete_addr(&self, context: u32) -> Result<PhysAddr, Errno> {
            let ctx_off = match (context as u64).checked_mul(PLIC_CONTEXT_STRIDE) {
                Some(v) => v,
                None => return Err(Errno::Eoverflow),
            };
            let offset = match PLIC_CONTEXT_BASE.checked_add(ctx_off) {
                Some(a) => match a.checked_add(PLIC_CLAIM_OFFSET) {
                    Some(b) => b,
                    None => return Err(Errno::Eoverflow),
                },
                None => return Err(Errno::Eoverflow),
            };
            self.region.checked_offset(offset, 4)
        }
    }
}

use csr::{Scause, Sepc, Sstatus, Stvec};
use paging::{Asid, PagingMode, PteFlags, Satp, SvPte, is_canonical_for_mode, is_higher_half_va};

/// Single tracked page mapping inside [`MockRv64Backend`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PageMapping {
    pub pid: Pid,
    pub va: VirtAddr,
    pub pa: PhysAddr,
    pub pte: SvPte,
    pub prot: ProtFlags,
}

/// Deterministic, fixed-capacity RV64GC mock hardware backend.
///
/// Tracks `satp`, `sstatus`, `stvec`, `scause`, `sepc`, CLINT timer/IPI state,
/// a 64-source mock PLIC, TLB flush counts, and up to `N` page mappings without heap allocation.
#[derive(Debug, Clone)]
pub struct MockRv64Backend<const N: usize = 64> {
    mode: PagingMode,
    asid: Asid,
    satp: Satp,
    sstatus: Sstatus,
    stvec: Stvec,
    scause: Scause,
    sepc: Sepc,
    mtime: u64,
    mtimecmp: u64,
    msip: bool,
    pending_irqs: u64,
    enabled_irqs: u64,
    irq_priorities: [u32; 64],
    threshold: u32,
    tlb_flushes: u64,
    mappings: [Option<PageMapping>; N],
}

impl<const N: usize> MockRv64Backend<N> {
    /// Creates a new deterministic mock RV64GC backend rooted at `root_pa`.
    pub const fn new(mode: PagingMode, asid: Asid, root_pa: PhysAddr) -> Result<Self, Errno> {
        let satp = match Satp::from_root_pa(mode, asid, root_pa) {
            Ok(s) => s,
            Err(e) => return Err(e),
        };
        let mut irq_priorities = [1u32; 64];
        irq_priorities[0] = 0;
        Ok(Self {
            mode,
            asid,
            satp,
            sstatus: Sstatus::new_user_return(false),
            stvec: Stvec(0),
            scause: Scause(0),
            sepc: Sepc(0),
            mtime: 0,
            mtimecmp: u64::MAX,
            msip: false,
            pending_irqs: 0,
            enabled_irqs: 0,
            irq_priorities,
            threshold: 0,
            tlb_flushes: 0,
            mappings: [None; N],
        })
    }

    #[must_use]
    pub const fn mode(&self) -> PagingMode {
        self.mode
    }

    #[must_use]
    pub const fn asid(&self) -> Asid {
        self.asid
    }

    #[must_use]
    pub const fn satp(&self) -> Satp {
        self.satp
    }

    #[must_use]
    pub const fn sstatus(&self) -> Sstatus {
        self.sstatus
    }

    /// Updates `sstatus` after validating all architectural fields.
    pub fn set_sstatus(&mut self, sstatus: Sstatus) -> Result<(), Errno> {
        sstatus.validate()?;
        self.sstatus = sstatus;
        Ok(())
    }

    #[must_use]
    pub const fn stvec(&self) -> Stvec {
        self.stvec
    }

    pub fn set_stvec(&mut self, stvec: Stvec) {
        self.stvec = stvec;
    }

    #[must_use]
    pub const fn scause(&self) -> Scause {
        self.scause
    }

    pub fn set_scause(&mut self, scause: Scause) {
        self.scause = scause;
    }

    #[must_use]
    pub const fn sepc(&self) -> Sepc {
        self.sepc
    }

    pub fn set_sepc(&mut self, sepc: Sepc) {
        self.sepc = sepc;
    }

    #[must_use]
    pub const fn mtime(&self) -> u64 {
        self.mtime
    }

    pub fn set_mtime(&mut self, mtime: u64) {
        self.mtime = mtime;
    }

    #[must_use]
    pub const fn mtimecmp(&self) -> u64 {
        self.mtimecmp
    }

    pub fn set_mtimecmp(&mut self, mtimecmp: u64) {
        self.mtimecmp = mtimecmp;
    }

    /// Returns `true` when `mtime >= mtimecmp`.
    #[must_use]
    pub const fn timer_irq_pending(&self) -> bool {
        self.mtime >= self.mtimecmp
    }

    #[must_use]
    pub const fn msip(&self) -> bool {
        self.msip
    }

    pub fn set_msip(&mut self, pending: bool) {
        self.msip = pending;
    }

    /// Marks mock PLIC IRQ `1..=63` as pending.
    pub fn plic_raise_irq(&mut self, irq: u32) -> Result<(), Errno> {
        if irq == 0 || irq >= 64 {
            return Err(Errno::Erange);
        }
        self.pending_irqs |= 1u64 << irq;
        Ok(())
    }

    /// Enables or disables mock PLIC IRQ `1..=63`.
    pub fn plic_set_enabled(&mut self, irq: u32, enabled: bool) -> Result<(), Errno> {
        if irq == 0 || irq >= 64 {
            return Err(Errno::Erange);
        }
        let bit = 1u64 << irq;
        if enabled {
            self.enabled_irqs |= bit;
        } else {
            self.enabled_irqs &= !bit;
        }
        Ok(())
    }

    /// Sets the priority (`0` = disabled, `>= 1` = active) of mock PLIC IRQ `1..=63`.
    pub fn plic_set_priority(&mut self, irq: u32, priority: u32) -> Result<(), Errno> {
        if irq == 0 || irq >= 64 {
            return Err(Errno::Erange);
        }
        let slot = self
            .irq_priorities
            .get_mut(irq as usize)
            .ok_or(Errno::Erange)?;
        *slot = priority;
        Ok(())
    }

    /// Sets the mock PLIC priority threshold.
    pub fn plic_set_threshold(&mut self, threshold: u32) {
        self.threshold = threshold;
    }

    /// Claims the highest-priority enabled pending IRQ whose priority strictly exceeds
    /// the current threshold (breaking ties by lowest IRQ ID), clearing its pending bit.
    pub fn plic_claim(&mut self) -> Option<u32> {
        let deliverable = self.pending_irqs & self.enabled_irqs;
        if deliverable == 0 {
            return None;
        }
        let mut best_irq: Option<u32> = None;
        let mut best_prio: u32 = self.threshold;
        let mut irq: u32 = 1;
        while irq < 64 {
            if (deliverable & (1u64 << irq)) != 0 {
                let prio = self.irq_priorities.get(irq as usize).copied().unwrap_or(0);
                if prio > best_prio {
                    best_prio = prio;
                    best_irq = Some(irq);
                }
            }
            irq = irq.saturating_add(1);
        }
        let chosen = best_irq?;
        self.pending_irqs &= !(1u64 << chosen);
        Some(chosen)
    }

    /// Completes a previously claimed mock PLIC IRQ `1..=63`.
    pub fn plic_complete(&mut self, irq: u32) -> Result<(), Errno> {
        if irq == 0 || irq >= 64 {
            return Err(Errno::Erange);
        }
        Ok(())
    }

    /// Looks up a live mapping for `(pid, va)`.
    #[must_use]
    pub fn lookup(&self, pid: Pid, va: VirtAddr) -> Option<&PageMapping> {
        self.mappings
            .iter()
            .filter_map(|slot| slot.as_ref())
            .find(|m| m.pid == pid && m.va == va)
    }

    /// Returns the number of currently active page mappings.
    #[must_use]
    pub fn mapped_count(&self) -> usize {
        self.mappings.iter().filter(|s| s.is_some()).count()
    }

    /// Returns the cumulative number of [`PageTableContract::flush_tlb_range`] calls.
    #[must_use]
    pub const fn tlb_flushes(&self) -> u64 {
        self.tlb_flushes
    }

    /// Verifies structural and framekernel invariants across registers and page mappings.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.satp.mode()? != self.mode || self.satp.asid() != self.asid {
            return Err(Errno::Einval);
        }
        self.sstatus.validate()?;
        let _ = self.stvec.mode()?;

        for (i, slot_i) in self.mappings.iter().enumerate() {
            let Some(m) = slot_i else {
                continue;
            };
            if !m.va.is_page_aligned() || !m.pa.is_page_aligned() {
                return Err(Errno::Einval);
            }
            if !is_canonical_for_mode(self.mode, m.va) {
                return Err(Errno::Efault);
            }
            if m.prot.write && m.prot.exec {
                return Err(Errno::Eperm);
            }
            m.pte.verify_for_va(self.mode, m.va)?;
            if !m.pte.is_leaf() || m.pte.phys_addr() != m.pa {
                return Err(Errno::Einval);
            }
            for (j, slot_j) in self.mappings.iter().enumerate() {
                if j <= i {
                    continue;
                }
                let Some(other) = slot_j else {
                    continue;
                };
                if m.pid == other.pid && m.va == other.va {
                    return Err(Errno::Eexist);
                }
                if m.pa == other.pa {
                    return Err(Errno::Eexist);
                }
            }
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the entire mock backend state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(self.mode.as_u64());
        h.write_u32(u32::from(self.asid.0));
        h.write_u64(self.satp.raw());
        h.write_u64(self.sstatus.raw());
        h.write_u64(self.stvec.raw());
        h.write_u64(self.scause.raw());
        h.write_u64(self.sepc.raw());
        h.write_u64(self.mtime);
        h.write_u64(self.mtimecmp);
        h.write_u32(u32::from(self.msip));
        h.write_u64(self.pending_irqs);
        h.write_u64(self.enabled_irqs);
        for &prio in &self.irq_priorities {
            h.write_u32(prio);
        }
        h.write_u32(self.threshold);
        h.write_u64(self.tlb_flushes);
        for (idx, slot) in self.mappings.iter().enumerate() {
            if let Some(m) = slot {
                h.write_u64(idx as u64);
                h.write_u32(m.pid.0);
                h.write_u64(m.va.0);
                h.write_u64(m.pa.0);
                h.write_u64(m.pte.raw());
            }
        }
        h.finish()
    }
}

impl<const N: usize> PageTableContract for MockRv64Backend<N> {
    fn map_page(
        &mut self,
        pid: Pid,
        va: VirtAddr,
        pa: PhysAddr,
        prot: ProtFlags,
    ) -> Result<(), Errno> {
        if !va.is_page_aligned() || !pa.is_page_aligned() {
            return Err(Errno::Einval);
        }
        if !is_canonical_for_mode(self.mode, va) {
            return Err(Errno::Efault);
        }
        if is_higher_half_va(va) {
            return Err(Errno::Eperm);
        }
        let flags = PteFlags::from_prot(prot, true, false)?;
        let pte = SvPte::leaf(pa, flags)?;
        pte.verify_for_va(self.mode, va)?;

        for existing in self.mappings.iter().filter_map(|s| s.as_ref()) {
            if (existing.pid == pid && existing.va == va) || existing.pa == pa {
                return Err(Errno::Eexist);
            }
        }

        for slot in &mut self.mappings {
            if slot.is_none() {
                *slot = Some(PageMapping {
                    pid,
                    va,
                    pa,
                    pte,
                    prot,
                });
                return Ok(());
            }
        }
        Err(Errno::Enomem)
    }

    fn unmap_page(&mut self, pid: Pid, va: VirtAddr) -> Result<PhysAddr, Errno> {
        if !va.is_page_aligned() {
            return Err(Errno::Einval);
        }
        for slot in &mut self.mappings {
            if let Some(m) = slot.as_ref()
                && m.pid == pid
                && m.va == va
            {
                let pa = m.pa;
                *slot = None;
                return Ok(pa);
            }
        }
        Err(Errno::Enoent)
    }

    fn flush_tlb_range(&mut self, _pid: Pid, start: VirtAddr, len: u64) -> Result<(), Errno> {
        if !start.is_page_aligned() || len == 0 || (len & PAGE_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if start.checked_add(len).is_none() {
            return Err(Errno::Eoverflow);
        }
        self.tlb_flushes = self.tlb_flushes.saturating_add(1);
        Ok(())
    }
}
