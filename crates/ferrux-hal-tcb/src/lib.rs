#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_abi::{HardwareEffect, ProtFlags};
use ferrux_types::{Errno, PAGE_MASK, Pid, VirtAddr};

/// Standard VirtIO block sector size in bytes.
pub const BLOCK_SECTOR_SIZE: usize = 512;

/// VirtIO descriptor flag: buffer continues via the `next` field.
pub const VIRTIO_DESC_F_NEXT: u16 = 1;
/// VirtIO descriptor flag: buffer is device-write-only (otherwise device-read-only).
pub const VIRTIO_DESC_F_WRITE: u16 = 2;
/// VirtIO descriptor flag: buffer holds a table of indirect descriptors.
pub const VIRTIO_DESC_F_INDIRECT: u16 = 4;
/// Bitmask of all recognized VirtIO descriptor flags.
pub const VIRTIO_DESC_F_MASK: u16 =
    VIRTIO_DESC_F_NEXT | VIRTIO_DESC_F_WRITE | VIRTIO_DESC_F_INDIRECT;

/// Validated physical (or IOMMU-domain DMA) memory address.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PhysAddr(pub u64);

impl PhysAddr {
    /// Returns `true` when the address is aligned to [`ferrux_types::PAGE_SIZE`].
    #[must_use]
    pub const fn is_page_aligned(self) -> bool {
        (self.0 & PAGE_MASK) == 0
    }

    /// Checked addition returning `None` on overflow.
    #[must_use]
    pub const fn checked_add(self, offset: u64) -> Option<Self> {
        match self.0.checked_add(offset) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// Sanitized user-mode CPU register context (Invariant 2: privileged flags like `IF`/`IOPL` omitted).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserContext {
    pub rip: u64,
    pub rsp: u64,
    pub rax: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub r10: u64,
    pub r8: u64,
    pub r9: u64,
}

impl UserContext {
    /// Projects this `UserContext` into an arch-neutral [`ArchRegs`] view.
    #[must_use]
    pub const fn to_arch_regs(&self) -> ArchRegs {
        ArchRegs {
            ip: self.rip,
            sp: self.rsp,
            syscall_nr: self.rax,
            args: [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9],
            ret: self.rax,
        }
    }
}

/// Architecture-neutral sanitized register projection for Ring-A / Ring-B boundaries.
///
/// Omits privileged control registers (`CR3`, `RFLAGS.IF`, `IOPL`, `CS`/`SS`, `stvec`/`sstatus`)
/// so bare-metal backends (`x86_64`, `riscv64gc`, `aarch64`) can exchange trap and syscall state
/// without leaking architecture-specific register layouts into Ring-A kernel code.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct ArchRegs {
    /// User instruction pointer (`rip` on `x86_64`, `sepc` on `riscv64`).
    pub ip: u64,
    /// User stack pointer (`rsp` on `x86_64`, `sp` on `riscv64`).
    pub sp: u64,
    /// System call number register (`rax` on `x86_64`, `a7` on `riscv64`).
    pub syscall_nr: u64,
    /// Up to 6 system call argument registers per the platform ABI.
    pub args: [u64; 6],
    /// Return value register (`rax` on `x86_64`, `a0` on `riscv64`).
    pub ret: u64,
}

impl ArchRegs {
    /// Projects an immutable [`TrapFrameView`] snapshot into an arch-neutral `ArchRegs`.
    #[must_use]
    pub fn from_trap_frame<T: TrapFrameView + ?Sized>(frame: &T) -> Self {
        Self {
            ip: frame.ip(),
            sp: frame.sp(),
            syscall_nr: frame.syscall_nr(),
            args: [
                frame.arg(0).unwrap_or(0),
                frame.arg(1).unwrap_or(0),
                frame.arg(2).unwrap_or(0),
                frame.arg(3).unwrap_or(0),
                frame.arg(4).unwrap_or(0),
                frame.arg(5).unwrap_or(0),
            ],
            ret: 0,
        }
    }

    /// Projects a [`UserContext`] into an arch-neutral `ArchRegs`.
    #[must_use]
    pub const fn from_user_context(ctx: &UserContext) -> Self {
        ctx.to_arch_regs()
    }

    /// Converts this arch-neutral projection into a sanitized [`UserContext`].
    #[must_use]
    pub const fn to_user_context(&self) -> UserContext {
        UserContext {
            rip: self.ip,
            rsp: self.sp,
            rax: self.ret,
            rdi: self.args[0],
            rsi: self.args[1],
            rdx: self.args[2],
            r10: self.args[3],
            r8: self.args[4],
            r9: self.args[5],
        }
    }

    /// Returns the `index`-th syscall argument (`0..=5`), or `None` if out of bounds.
    #[must_use]
    pub fn arg(&self, index: usize) -> Option<u64> {
        self.args.get(index).copied()
    }

    /// Returns a copy with `ret` updated to the given syscall return value.
    #[must_use]
    pub const fn with_return_value(self, ret: u64) -> Self {
        Self { ret, ..self }
    }
}

/// Quarantined physical MMIO range: null page (`0x0000..0x1000`).
pub const QUARANTINE_NULL_START: u64 = 0x0000_0000;
/// Exclusive end of the quarantined null page.
pub const QUARANTINE_NULL_END: u64 = 0x0000_1000;
/// Quarantined physical MMIO range: I/O APIC (`0xFEC0_0000..0xFEC0_1000`).
pub const QUARANTINE_IOAPIC_START: u64 = 0xFEC0_0000;
/// Exclusive end of the quarantined I/O APIC MMIO window.
pub const QUARANTINE_IOAPIC_END: u64 = 0xFEC0_1000;
/// Quarantined physical MMIO range: Local APIC (`0xFEE0_0000..0xFEF0_0000`).
pub const QUARANTINE_LAPIC_START: u64 = 0xFEE0_0000;
/// Exclusive end of the quarantined Local APIC MMIO window.
pub const QUARANTINE_LAPIC_END: u64 = 0xFEF0_0000;

/// Returns `true` if `[start, end)` overlaps any quarantined hardware MMIO range
/// (null page, IOAPIC, or LAPIC).
#[must_use]
pub const fn overlaps_quarantined_mmio(start: u64, end: u64) -> bool {
    const fn overlaps_range(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
        a_start < b_end && b_start < a_end
    }
    overlaps_range(start, end, QUARANTINE_NULL_START, QUARANTINE_NULL_END)
        || overlaps_range(start, end, QUARANTINE_IOAPIC_START, QUARANTINE_IOAPIC_END)
        || overlaps_range(start, end, QUARANTINE_LAPIC_START, QUARANTINE_LAPIC_END)
}

/// Capability token granting Ring-B hardware substrate code access to quarantined
/// MMIO windows (null page, IOAPIC, LAPIC) and hardware frame scrubbing.
///
/// Ring-A kernel code and unprivileged device drivers must never construct or hold
/// this grant.
#[derive(Debug)]
pub struct RingBSubstrateGrant {
    _private: (),
}

impl RingBSubstrateGrant {
    /// Issues a Ring-B substrate capability grant.
    ///
    /// Must only be invoked by trusted Ring-B platform HAL / interrupt-controller code.
    #[must_use]
    pub const fn new_ring_b() -> Self {
        Self { _private: () }
    }
}

/// Explicit lifecycle state of an [`UntypedFrame`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum FrameState {
    /// Frame contents may contain stale data from a prior owner and must be zeroized
    /// before assignment to any user address space.
    Dirty,
    /// Frame has been scrubbed to all zeroes and is ready for exclusive assignment.
    Zeroed,
    /// Frame is exclusively assigned to `owner` and cannot be reused until released
    /// after TLB invalidation.
    Assigned(Pid),
}

/// Physical 4 KiB frame descriptor with an explicit lifecycle and zeroization contract.
///
/// Enforces:
/// - Page alignment, non-zero address, and disjointness from quarantined MMIO windows.
/// - Mandatory zeroization (`Dirty -> Zeroed`) before `assign_to_user` (`Zeroed -> Assigned(pid)`).
/// - Mandatory TLB shootdown verification on `release(tlb_flushed)` (`Assigned -> Dirty`),
///   requiring fresh zeroization prior to any subsequent reuse.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UntypedFrame {
    pa: PhysAddr,
    state: FrameState,
}

impl UntypedFrame {
    /// Wraps a validated 4 KiB physical frame in the [`FrameState::Dirty`] state.
    pub const fn new(pa: PhysAddr) -> Result<Self, Errno> {
        let page_size = PAGE_MASK.saturating_add(1);
        if !pa.is_page_aligned() || pa.0 == 0 {
            return Err(Errno::Einval);
        }
        let end = match pa.0.checked_add(page_size) {
            Some(e) => e,
            None => return Err(Errno::Eoverflow),
        };
        if overlaps_quarantined_mmio(pa.0, end) {
            return Err(Errno::Eperm);
        }
        Ok(Self {
            pa,
            state: FrameState::Dirty,
        })
    }

    /// Physical base address of this 4 KiB frame.
    #[must_use]
    pub const fn phys_addr(&self) -> PhysAddr {
        self.pa
    }

    /// Current lifecycle state of this frame.
    #[must_use]
    pub const fn state(&self) -> FrameState {
        self.state
    }

    /// Returns `true` when this frame is scrubbed and ready for assignment.
    #[must_use]
    pub const fn is_zeroed(&self) -> bool {
        matches!(self.state, FrameState::Zeroed)
    }

    /// Zeroizes a backing 4 KiB slice for this frame and transitions `Dirty -> Zeroed`.
    ///
    /// Returns [`Errno::Ebusy`] if currently assigned, or [`Errno::Einval`] if `backing.len()`
    /// does not equal one 4 KiB page.
    pub fn zeroize_with(&mut self, backing: &mut [u8]) -> Result<(), Errno> {
        if matches!(self.state, FrameState::Assigned(_)) {
            return Err(Errno::Ebusy);
        }
        let page_bytes = usize::try_from(PAGE_MASK.saturating_add(1)).map_err(|_| Errno::Einval)?;
        if backing.len() != page_bytes {
            return Err(Errno::Einval);
        }
        backing.fill(0);
        self.state = FrameState::Zeroed;
        Ok(())
    }

    /// Marks the frame as zeroed after Ring-B hardware/substrate scrubbing.
    pub const fn mark_zeroed(&mut self, _grant: &RingBSubstrateGrant) -> Result<(), Errno> {
        if matches!(self.state, FrameState::Assigned(_)) {
            return Err(Errno::Ebusy);
        }
        self.state = FrameState::Zeroed;
        Ok(())
    }

    /// Exclusively assigns a zeroed frame to `pid`, returning its physical address.
    ///
    /// Rejects unzeroed (`Dirty`) frames with [`Errno::Eperm`] and already-assigned
    /// frames with [`Errno::Ebusy`].
    pub const fn assign_to_user(&mut self, pid: Pid) -> Result<PhysAddr, Errno> {
        match self.state {
            FrameState::Zeroed => {
                self.state = FrameState::Assigned(pid);
                Ok(self.pa)
            }
            FrameState::Dirty => Err(Errno::Eperm),
            FrameState::Assigned(_) => Err(Errno::Ebusy),
        }
    }

    /// Releases an assigned frame back to [`FrameState::Dirty`], requiring confirmed TLB flush.
    ///
    /// Returns [`Errno::Einval`] if not assigned and [`Errno::Ebusy`] if `tlb_flushed` is `false`.
    pub const fn release(&mut self, tlb_flushed: bool) -> Result<(), Errno> {
        if !matches!(self.state, FrameState::Assigned(_)) {
            return Err(Errno::Einval);
        }
        if !tlb_flushed {
            return Err(Errno::Ebusy);
        }
        self.state = FrameState::Dirty;
        Ok(())
    }
}

/// Validated physical MMIO aperture descriptor for Ring-B device drivers.
///
/// # Verus & Safety Preconditions
/// - **Bounds & Non-Overflow:** `len` is strictly non-zero and `base + len` does not overflow `u64`.
/// - **Quarantine:** Unprivileged [`IoMemRegion::new`] rejects null-page, IOAPIC, and LAPIC windows;
///   only Ring-B code holding a [`RingBSubstrateGrant`] may construct them via
///   [`IoMemRegion::new_privileged`].
/// - **Exclusivity:** The backing aperture must be disjoint from usable RAM frames, kernel text,
///   page tables, and other devices' exclusive MMIO windows.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct IoMemRegion {
    base: PhysAddr,
    len: u64,
}

impl IoMemRegion {
    /// Constructs a validated MMIO region, rejecting zero length, address overflow, or
    /// quarantined ranges (null page, IOAPIC, LAPIC).
    pub const fn new(base: PhysAddr, len: u64) -> Result<Self, Errno> {
        if len == 0 {
            return Err(Errno::Einval);
        }
        let end = match base.checked_add(len) {
            Some(e) => e.0,
            None => return Err(Errno::Eoverflow),
        };
        if overlaps_quarantined_mmio(base.0, end) {
            return Err(Errno::Eperm);
        }
        Ok(Self { base, len })
    }

    /// Constructs a validated MMIO region using a Ring-B substrate grant, permitting
    /// quarantined hardware windows (LAPIC, IOAPIC, null page) while still enforcing
    /// non-zero length and overflow safety.
    pub const fn new_privileged(
        base: PhysAddr,
        len: u64,
        _grant: &RingBSubstrateGrant,
    ) -> Result<Self, Errno> {
        if len == 0 {
            return Err(Errno::Einval);
        }
        if base.checked_add(len).is_none() {
            return Err(Errno::Eoverflow);
        }
        Ok(Self { base, len })
    }

    /// Base physical address of the MMIO region.
    #[must_use]
    pub const fn base(&self) -> PhysAddr {
        self.base
    }

    /// Size of the MMIO region in bytes.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Always `false` since valid [`IoMemRegion`] instances require non-zero length.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Exclusive end physical address (`base + len`), guaranteed not to overflow.
    #[must_use]
    pub const fn end(&self) -> Option<PhysAddr> {
        self.base.checked_add(self.len)
    }

    /// Returns `true` when both `base` and `len` are aligned to [`ferrux_types::PAGE_SIZE`].
    #[must_use]
    pub const fn is_page_aligned(&self) -> bool {
        self.base.is_page_aligned() && (self.len & PAGE_MASK) == 0
    }

    /// Validates an access `[offset, offset + width)` within this region and returns its
    /// [`PhysAddr`].
    pub const fn checked_offset(&self, offset: u64, width: u64) -> Result<PhysAddr, Errno> {
        if width == 0 {
            return Err(Errno::Einval);
        }
        let end_offset = match offset.checked_add(width) {
            Some(v) => v,
            None => return Err(Errno::Eoverflow),
        };
        if end_offset > self.len {
            return Err(Errno::Erange);
        }
        match self.base.checked_add(offset) {
            Some(addr) => Ok(addr),
            None => Err(Errno::Eoverflow),
        }
    }

    /// Returns `true` when two MMIO regions overlap.
    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        let (Some(self_end), Some(other_end)) = (self.end(), other.end()) else {
            return false;
        };
        self.base.0 < other_end.0 && other.base.0 < self_end.0
    }
}

/// Validated x86-style I/O port range descriptor for Ring-B device drivers.
///
/// # Verus & Safety Preconditions
/// - **Bounds & Non-Overflow:** `len` is strictly non-zero and `base + len - 1` fits in `u16`
///   (allowing the top port `0xffff` to be included).
/// - **Privilege Isolation:** Port ranges are held exclusively by Ring-B drivers; Ring-A kernel
///   code never emits raw `in`/`out` instructions.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct IoPortRange {
    base: u16,
    len: u16,
}

impl IoPortRange {
    /// Constructs a validated I/O port range, rejecting zero length or `u16` overflow.
    pub const fn new(base: u16, len: u16) -> Result<Self, Errno> {
        if len == 0 {
            return Err(Errno::Einval);
        }
        if base.checked_add(len.saturating_sub(1)).is_none() {
            return Err(Errno::Eoverflow);
        }
        Ok(Self { base, len })
    }

    /// First I/O port in the range.
    #[must_use]
    pub const fn base(&self) -> u16 {
        self.base
    }

    /// Number of contiguous I/O ports in the range.
    #[must_use]
    pub const fn len(&self) -> u16 {
        self.len
    }

    /// Always `false` since valid [`IoPortRange`] instances require non-zero length.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Inclusive last I/O port in the range (`base + len - 1`).
    #[must_use]
    pub const fn end_inclusive(&self) -> Option<u16> {
        self.base.checked_add(self.len.saturating_sub(1))
    }

    /// Returns `true` if `port` lies within this range.
    #[must_use]
    pub const fn contains_port(&self, port: u16) -> bool {
        let Some(end) = self.end_inclusive() else {
            return false;
        };
        port >= self.base && port <= end
    }

    /// Returns `true` if `[base + offset, base + offset + width - 1]` fits within this range.
    #[must_use]
    pub const fn contains_range(&self, offset: u16, width: u16) -> bool {
        if width == 0 {
            return false;
        }
        let Some(end_offset) = offset.checked_add(width) else {
            return false;
        };
        end_offset <= self.len
    }

    /// Returns `true` when two port ranges overlap.
    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        let (Some(self_end), Some(other_end)) = (self.end_inclusive(), other.end_inclusive())
        else {
            return false;
        };
        self.base <= other_end && other.base <= self_end
    }
}

/// Direction of DMA data transfer relative to the device.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum DmaDirection {
    /// CPU writes buffer contents; device reads them.
    ToDevice,
    /// Device writes buffer contents; CPU reads them.
    FromDevice,
    /// Both CPU and device may read and write the buffer.
    Bidirectional,
}

/// Validated specification for a coherent DMA buffer allocation.
///
/// # Verus & Safety Preconditions
/// - **Non-Zero & Alignment:** `size` must be non-zero and `align` must be a non-zero power of two.
/// - **Overflow Safety:** Aligning `size` up to a multiple of `align` must not overflow `u64`.
/// - **IOMMU Isolation:** Realized DMA buffers must live strictly within the owning device's
///   IOMMU domain and never alias kernel text, page tables, or other domains.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DmaCoherentSpec {
    size: u64,
    align: u64,
    direction: DmaDirection,
}

impl DmaCoherentSpec {
    /// Constructs a validated coherent DMA allocation specification.
    pub const fn new(size: u64, align: u64, direction: DmaDirection) -> Result<Self, Errno> {
        if size == 0 || align == 0 || !align.is_power_of_two() {
            return Err(Errno::Einval);
        }
        let mask = align.saturating_sub(1);
        let padded = match size.checked_add(mask) {
            Some(v) => v & !mask,
            None => return Err(Errno::Eoverflow),
        };
        if padded == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            size,
            align,
            direction,
        })
    }

    /// Requested payload size in bytes.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Required power-of-two base alignment in bytes.
    #[must_use]
    pub const fn align(&self) -> u64 {
        self.align
    }

    /// Transfer direction relative to the device.
    #[must_use]
    pub const fn direction(&self) -> DmaDirection {
        self.direction
    }

    /// Size rounded up to the next multiple of `align`.
    #[must_use]
    pub const fn aligned_size(&self) -> Option<u64> {
        let mask = self.align.saturating_sub(1);
        match self.size.checked_add(mask) {
            Some(v) => Some(v & !mask),
            None => None,
        }
    }

    /// Returns `true` when `align` is at least [`ferrux_types::PAGE_SIZE`] and `size` is a
    /// multiple of [`ferrux_types::PAGE_SIZE`].
    #[must_use]
    pub const fn is_page_granularity(&self) -> bool {
        let page_size = PAGE_MASK.saturating_add(1);
        self.align >= page_size && (self.size & PAGE_MASK) == 0
    }
}

/// Safe Framekernel Hardware Substrate boundary.
///
/// In bare-metal Ring-0 builds (Phase 2), the platform implementation (`x86_64` / `riscv64gc`)
/// implements this trait inside a dedicated, Verus-verified TCB crate upholding the 7 Framekernel
/// Soundness Invariants while keeping 100% of `ferrux-*` kernel crates `#![forbid(unsafe_code)]`.
pub trait HardwareSubstrate {
    /// Applies a declarative `HardwareEffect` emitted by the deterministic Ring-A kernel core.
    fn apply_effect(&mut self, effect: &HardwareEffect) -> Result<(), Errno>;
}

/// Phase 2 Ring-B page-table manipulation contract (map / unmap / TLB flush).
///
/// # Verus & Safety Preconditions
/// - **Alignment:** `va`, `pa`, and flush `start`/`len` must be aligned to
///   [`ferrux_types::PAGE_SIZE`] (with `len > 0` and non-overflowing `start + len`).
/// - **Exclusivity:** A mapped physical frame `pa` must be exclusively owned (or ref-counted) by
///   the allocator and never mutably aliased across address spaces or active DMA mappings.
/// - **Privilege & W^X Isolation:** User mappings must never expose Ring-0 kernel text, page
///   tables, or MMIO apertures; implementations enforce architectural W^X policy as required.
/// - **TLB Coherence:** Unmapped physical frames must not be recycled until
///   [`Self::flush_tlb_range`] completes on every CPU core that cached `pid`'s translation.
pub trait PageTableContract {
    /// Maps a single [`ferrux_types::PAGE_SIZE`] virtual page `va` in `pid`'s address space to
    /// physical frame `pa` with permissions `prot`.
    fn map_page(
        &mut self,
        pid: Pid,
        va: VirtAddr,
        pa: PhysAddr,
        prot: ProtFlags,
    ) -> Result<(), Errno>;

    /// Unmaps the [`ferrux_types::PAGE_SIZE`] virtual page at `va` in `pid`'s address space,
    /// returning the backing [`PhysAddr`] for reclamation after TLB invalidation.
    fn unmap_page(&mut self, pid: Pid, va: VirtAddr) -> Result<PhysAddr, Errno>;

    /// Invalidates cached translations for `[start, start + len)` belonging to `pid`.
    fn flush_tlb_range(&mut self, pid: Pid, start: VirtAddr, len: u64) -> Result<(), Errno>;
}

/// Read-only snapshot of a trapped user-mode CPU register frame.
///
/// # Verus & Safety Preconditions
/// - **Immutability & Privilege Isolation:** Ring-A kernel code receives only an immutable view;
///   privileged control registers (`CR3`, `RFLAGS.IF`, `IOPL`, `CS`/`SS`, `stvec`/`sstatus`) are
///   excluded from this contract.
/// - **Sanitization:** Implementations must omit or scrub kernel scratch registers before exposing
///   the snapshot across the Ring-B boundary.
/// - **Exclusivity & Lifetime:** The underlying trap frame remains pinned and unmodified for the
///   duration of the borrow.
pub trait TrapFrameView {
    /// Trapped user instruction pointer (`rip` on `x86_64`, `sepc` on `riscv64`).
    fn ip(&self) -> u64;

    /// Trapped user stack pointer (`rsp` on `x86_64`, `sp` on `riscv64`).
    fn sp(&self) -> u64;

    /// System call number register (`rax` on `x86_64`, `a7` on `riscv64`).
    fn syscall_nr(&self) -> u64;

    /// Returns the `index`-th syscall argument (`0..=5`) per the platform ABI, or `None` if out
    /// of range.
    fn arg(&self, index: usize) -> Option<u64>;

    /// Projects this immutable snapshot into a sanitized [`UserContext`].
    fn to_user_context(&self) -> UserContext {
        UserContext {
            rip: self.ip(),
            rsp: self.sp(),
            rax: self.syscall_nr(),
            rdi: self.arg(0).unwrap_or(0),
            rsi: self.arg(1).unwrap_or(0),
            rdx: self.arg(2).unwrap_or(0),
            r10: self.arg(3).unwrap_or(0),
            r8: self.arg(4).unwrap_or(0),
            r9: self.arg(5).unwrap_or(0),
        }
    }

    /// Projects this immutable snapshot into an arch-neutral [`ArchRegs`] view.
    fn to_arch_regs(&self) -> ArchRegs {
        ArchRegs::from_trap_frame(self)
    }
}

/// Seeded deterministic / hardware entropy contract backing `sys_getrandom`.
///
/// # Verus & Safety Preconditions
/// - **Determinism (DST Mode):** Once seeded via [`Self::seed_deterministic`], repeated calls with
///   the same seed and output lengths must produce bit-identical bytes.
/// - **Hardware Readiness (Ring-B Mode):** Bare-metal entropy sources must pass health checks
///   before filling `dst`, returning `Err(Errno::Eagain)` if insufficient entropy is available.
/// - **Exclusivity & Zero-Leak:** Implementations must write only into the exclusively borrowed
///   `dst` slice and must not retain aliasing references or expose uninitialized memory on error.
pub trait EntropySource {
    /// Fills `dst` with entropy bytes, returning the number of bytes written.
    fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, Errno>;

    /// Seeds the entropy source deterministically for reproducible simulation testing.
    ///
    /// Production bare-metal hardware sources may return `Err(Errno::Enosys)` or mix the seed only
    /// when configured in deterministic test builds.
    fn seed_deterministic(&mut self, seed: u64) -> Result<(), Errno>;
}

/// Safe descriptor mirroring a single VirtIO split-virtqueue buffer entry (`struct vring_desc`).
///
/// # Verus & Safety Preconditions
/// - **IOMMU DMA Isolation:** `addr` must lie strictly inside the device's dedicated IOMMU DMA
///   domain and must never alias kernel text, page tables, or another domain's frames.
/// - **Bounds & Non-Overflow:** `len` must be non-zero and `addr + len` must not overflow `u64`.
/// - **Chain Validity:** Unknown flag bits are forbidden, and when [`VIRTIO_DESC_F_NEXT`] is set,
///   `next` must be strictly less than the configured virtqueue size.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct VirtIoDesc {
    /// Guest physical (or IOMMU-translated DMA) buffer address.
    pub addr: PhysAddr,
    /// Buffer length in bytes.
    pub len: u32,
    /// Descriptor flags (`VIRTIO_DESC_F_*`).
    pub flags: u16,
    /// Next descriptor index when [`VIRTIO_DESC_F_NEXT`] is set.
    pub next: u16,
}

impl VirtIoDesc {
    /// Validates basic descriptor invariants against `max_queue_size`.
    pub const fn validate(&self, max_queue_size: u16) -> Result<(), Errno> {
        if self.len == 0 {
            return Err(Errno::Einval);
        }
        if self.addr.checked_add(self.len as u64).is_none() {
            return Err(Errno::Eoverflow);
        }
        if (self.flags & !VIRTIO_DESC_F_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if (self.flags & VIRTIO_DESC_F_NEXT) != 0 && self.next >= max_queue_size {
            return Err(Errno::Erange);
        }
        Ok(())
    }
}

/// Phase 2 Ring-B block I/O contract (VirtIO-blk / NVMe abstraction).
///
/// # Verus & Safety Preconditions
/// - **IOMMU DMA Isolation:** Buffers exposed to hardware DMA via [`Self::submit_desc`] must
///   reside exclusively inside the device's IOMMU domain; Ring-A never passes raw kernel pointers.
/// - **Alignment & Bounds:** Sector reads and writes must supply non-empty buffers whose length is
///   an exact multiple of [`BLOCK_SECTOR_SIZE`] and whose sector range fits inside
///   [`Self::capacity_sectors`].
/// - **Exclusivity:** Each submitted buffer is exclusively owned by the device ring from
///   submission until completion/reclaim.
pub trait BlockIoContract {
    /// Total device capacity in [`BLOCK_SECTOR_SIZE`]-byte sectors.
    fn capacity_sectors(&self) -> u64;

    /// Reads complete sectors starting at `start_sector` into `dst`, returning bytes read.
    fn read_sectors(&mut self, start_sector: u64, dst: &mut [u8]) -> Result<usize, Errno>;

    /// Writes complete sectors starting at `start_sector` from `src`, returning bytes written.
    fn write_sectors(&mut self, start_sector: u64, src: &[u8]) -> Result<usize, Errno>;

    /// Flushes any volatile device write buffers to durable storage.
    fn flush(&mut self) -> Result<(), Errno>;

    /// Submits a validated [`VirtIoDesc`] descriptor to the device queue.
    fn submit_desc(&mut self, desc: VirtIoDesc) -> Result<(), Errno>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrux_types::PAGE_SIZE;

    #[derive(Debug, Default)]
    struct MockSubstrate {
        effects_applied: u64,
    }

    impl HardwareSubstrate for MockSubstrate {
        fn apply_effect(&mut self, _effect: &HardwareEffect) -> Result<(), Errno> {
            self.effects_applied = self.effects_applied.saturating_add(1);
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct MockPageTable {
        mapped: Option<(Pid, VirtAddr, PhysAddr, ProtFlags)>,
        flushes: u64,
    }

    impl PageTableContract for MockPageTable {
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
            if self.mapped.is_some() {
                return Err(Errno::Eexist);
            }
            self.mapped = Some((pid, va, pa, prot));
            Ok(())
        }

        fn unmap_page(&mut self, pid: Pid, va: VirtAddr) -> Result<PhysAddr, Errno> {
            if !va.is_page_aligned() {
                return Err(Errno::Einval);
            }
            match self.mapped {
                Some((mapped_pid, mapped_va, pa, _)) if mapped_pid == pid && mapped_va == va => {
                    self.mapped = None;
                    Ok(pa)
                }
                _ => Err(Errno::Enoent),
            }
        }

        fn flush_tlb_range(&mut self, _pid: Pid, start: VirtAddr, len: u64) -> Result<(), Errno> {
            if !start.is_page_aligned() || len == 0 || (len & PAGE_MASK) != 0 {
                return Err(Errno::Einval);
            }
            if start.checked_add(len).is_none() {
                return Err(Errno::Eoverflow);
            }
            self.flushes = self.flushes.saturating_add(1);
            Ok(())
        }
    }

    #[derive(Debug)]
    struct MockTrapFrame {
        ctx: UserContext,
    }

    impl TrapFrameView for MockTrapFrame {
        fn ip(&self) -> u64 {
            self.ctx.rip
        }

        fn sp(&self) -> u64 {
            self.ctx.rsp
        }

        fn syscall_nr(&self) -> u64 {
            self.ctx.rax
        }

        fn arg(&self, index: usize) -> Option<u64> {
            match index {
                0 => Some(self.ctx.rdi),
                1 => Some(self.ctx.rsi),
                2 => Some(self.ctx.rdx),
                3 => Some(self.ctx.r10),
                4 => Some(self.ctx.r8),
                5 => Some(self.ctx.r9),
                _ => None,
            }
        }
    }

    #[derive(Debug)]
    struct MockEntropy {
        state: u64,
    }

    impl MockEntropy {
        fn next_byte(&mut self) -> u8 {
            let mut x = self.state;
            x ^= x.wrapping_shl(13);
            x ^= x.wrapping_shr(7);
            x ^= x.wrapping_shl(17);
            self.state = x;
            u8::try_from(x & 0xff).unwrap_or(0)
        }
    }

    impl EntropySource for MockEntropy {
        fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
            for slot in dst.iter_mut() {
                *slot = self.next_byte();
            }
            Ok(dst.len())
        }

        fn seed_deterministic(&mut self, seed: u64) -> Result<(), Errno> {
            self.state = if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            };
            Ok(())
        }
    }

    #[derive(Debug)]
    struct MockBlockIo {
        sectors: u64,
        queue_size: u16,
        submitted: u64,
        flushed: bool,
    }

    impl MockBlockIo {
        fn validate_range(&self, start_sector: u64, byte_len: usize) -> Result<(), Errno> {
            if byte_len == 0 || byte_len.checked_rem(BLOCK_SECTOR_SIZE) != Some(0) {
                return Err(Errno::Einval);
            }
            let count = byte_len
                .checked_div(BLOCK_SECTOR_SIZE)
                .ok_or(Errno::Einval)?;
            let count_u64 = u64::try_from(count).map_err(|_| Errno::Eoverflow)?;
            let end = start_sector
                .checked_add(count_u64)
                .ok_or(Errno::Eoverflow)?;
            if end > self.sectors {
                return Err(Errno::Erange);
            }
            Ok(())
        }
    }

    impl BlockIoContract for MockBlockIo {
        fn capacity_sectors(&self) -> u64 {
            self.sectors
        }

        fn read_sectors(&mut self, start_sector: u64, dst: &mut [u8]) -> Result<usize, Errno> {
            self.validate_range(start_sector, dst.len())?;
            dst.fill(0xa5);
            Ok(dst.len())
        }

        fn write_sectors(&mut self, start_sector: u64, src: &[u8]) -> Result<usize, Errno> {
            self.validate_range(start_sector, src.len())?;
            self.flushed = false;
            Ok(src.len())
        }

        fn flush(&mut self) -> Result<(), Errno> {
            self.flushed = true;
            Ok(())
        }

        fn submit_desc(&mut self, desc: VirtIoDesc) -> Result<(), Errno> {
            desc.validate(self.queue_size)?;
            self.submitted = self.submitted.saturating_add(1);
            Ok(())
        }
    }

    #[test]
    fn phase2_ring_b_contracts_enforce_alignment_and_bounds() {
        let mut sub = MockSubstrate::default();
        assert_eq!(
            sub.apply_effect(&HardwareEffect::HaltIfNoRunnableTasks),
            Ok(())
        );
        assert_eq!(sub.effects_applied, 1);

        let prot = ProtFlags {
            read: true,
            write: true,
            exec: false,
        };
        let mut pt = MockPageTable::default();
        assert_eq!(
            pt.map_page(Pid(1), VirtAddr(0x4001), PhysAddr(0x8000), prot),
            Err(Errno::Einval)
        );
        assert_eq!(
            pt.map_page(Pid(1), VirtAddr(0x4000), PhysAddr(0x8001), prot),
            Err(Errno::Einval)
        );
        assert_eq!(
            pt.map_page(Pid(1), VirtAddr(0x4000), PhysAddr(0x8000), prot),
            Ok(())
        );
        assert_eq!(
            pt.flush_tlb_range(Pid(1), VirtAddr(0x4000), 0),
            Err(Errno::Einval)
        );
        assert_eq!(
            pt.flush_tlb_range(Pid(1), VirtAddr(0x4000), PAGE_SIZE),
            Ok(())
        );
        assert_eq!(
            pt.unmap_page(Pid(1), VirtAddr(0x4000)),
            Ok(PhysAddr(0x8000))
        );

        let frame = MockTrapFrame {
            ctx: UserContext {
                rip: 0x1000,
                rsp: 0x2000,
                rax: 39,
                rdi: 1,
                rsi: 2,
                rdx: 3,
                r10: 4,
                r8: 5,
                r9: 6,
            },
        };
        assert_eq!(frame.to_user_context(), frame.ctx);
        assert_eq!(frame.arg(6), None);

        let mut rng_a = MockEntropy { state: 0 };
        let mut rng_b = MockEntropy { state: 0 };
        assert_eq!(rng_a.seed_deterministic(42), Ok(()));
        assert_eq!(rng_b.seed_deterministic(42), Ok(()));
        let mut buf_a = [0u8; 16];
        let mut buf_b = [0u8; 16];
        assert_eq!(rng_a.fill_bytes(&mut buf_a), Ok(16));
        assert_eq!(rng_b.fill_bytes(&mut buf_b), Ok(16));
        assert_eq!(buf_a, buf_b);

        let mut blk = MockBlockIo {
            sectors: 4,
            queue_size: 8,
            submitted: 0,
            flushed: true,
        };
        let mut unaligned = [0u8; 100];
        assert_eq!(blk.read_sectors(0, &mut unaligned), Err(Errno::Einval));
        let mut sector = [0u8; BLOCK_SECTOR_SIZE];
        assert_eq!(blk.read_sectors(4, &mut sector), Err(Errno::Erange));
        assert_eq!(blk.write_sectors(0, &sector), Ok(BLOCK_SECTOR_SIZE));
        assert!(!blk.flushed);
        assert_eq!(blk.flush(), Ok(()));
        assert!(blk.flushed);

        let bad_next = VirtIoDesc {
            addr: PhysAddr(0x10_0000),
            len: 512,
            flags: VIRTIO_DESC_F_NEXT,
            next: 8,
        };
        assert_eq!(blk.submit_desc(bad_next), Err(Errno::Erange));
        let bad_overflow = VirtIoDesc {
            addr: PhysAddr(u64::MAX),
            len: 512,
            flags: VIRTIO_DESC_F_WRITE,
            next: 0,
        };
        assert_eq!(blk.submit_desc(bad_overflow), Err(Errno::Eoverflow));
        let ok_desc = VirtIoDesc {
            addr: PhysAddr(0x10_0000),
            len: 512,
            flags: VIRTIO_DESC_F_NEXT | VIRTIO_DESC_F_WRITE,
            next: 1,
        };
        assert_eq!(blk.submit_desc(ok_desc), Ok(()));
        assert_eq!(blk.submitted, 1);
    }

    #[test]
    fn io_mem_region_validates_bounds_alignment_and_overlap() {
        assert_eq!(IoMemRegion::new(PhysAddr(0x1000), 0), Err(Errno::Einval));
        assert_eq!(
            IoMemRegion::new(PhysAddr(u64::MAX - 3), 8),
            Err(Errno::Eoverflow)
        );

        let a = IoMemRegion::new(PhysAddr(0xfed0_0000), PAGE_SIZE);
        assert!(a.is_ok());
        let Ok(region_a) = a else {
            return;
        };
        assert_eq!(region_a.base(), PhysAddr(0xfed0_0000));
        assert_eq!(region_a.len(), PAGE_SIZE);
        assert!(!region_a.is_empty());
        assert_eq!(region_a.end(), Some(PhysAddr(0xfed0_1000)));
        assert!(region_a.is_page_aligned());
        assert_eq!(region_a.checked_offset(0, 0), Err(Errno::Einval));
        assert_eq!(region_a.checked_offset(0x10, 4), Ok(PhysAddr(0xfed0_0010)));
        assert_eq!(region_a.checked_offset(PAGE_SIZE, 4), Err(Errno::Erange));
        assert_eq!(region_a.checked_offset(u64::MAX, 1), Err(Errno::Eoverflow));

        let Ok(region_b) = IoMemRegion::new(PhysAddr(0xfed0_1000), PAGE_SIZE) else {
            return;
        };
        let Ok(region_c) = IoMemRegion::new(PhysAddr(0xfed0_0800), PAGE_SIZE) else {
            return;
        };
        assert!(!region_a.overlaps(&region_b));
        assert!(region_a.overlaps(&region_c));
        assert!(!region_c.is_page_aligned());
    }

    #[test]
    fn io_mem_region_quarantines_null_ioapic_and_lapic_unless_privileged() {
        // Null page exact and partial overlaps rejected.
        assert_eq!(IoMemRegion::new(PhysAddr(0), PAGE_SIZE), Err(Errno::Eperm));
        assert_eq!(IoMemRegion::new(PhysAddr(0x800), 0x1000), Err(Errno::Eperm));
        // IOAPIC exact and partial overlaps rejected.
        assert_eq!(
            IoMemRegion::new(PhysAddr(0xFEC0_0000), PAGE_SIZE),
            Err(Errno::Eperm)
        );
        assert_eq!(
            IoMemRegion::new(PhysAddr(0xFEBF_F800), PAGE_SIZE),
            Err(Errno::Eperm)
        );
        // LAPIC exact, interior, and partial overlaps rejected.
        assert_eq!(
            IoMemRegion::new(PhysAddr(0xFEE0_0000), PAGE_SIZE),
            Err(Errno::Eperm)
        );
        assert_eq!(
            IoMemRegion::new(PhysAddr(0xFEEF_F000), PAGE_SIZE),
            Err(Errno::Eperm)
        );
        assert_eq!(
            IoMemRegion::new(PhysAddr(0xFEE0_0000), 0x10_0000),
            Err(Errno::Eperm)
        );
        // Adjacent non-overlapping regions succeed.
        assert!(IoMemRegion::new(PhysAddr(0x1000), PAGE_SIZE).is_ok());
        assert!(IoMemRegion::new(PhysAddr(0xFEC0_1000), PAGE_SIZE).is_ok());
        assert!(IoMemRegion::new(PhysAddr(0xFEF0_0000), PAGE_SIZE).is_ok());

        // Privileged construction with RingBSubstrateGrant succeeds for quarantined ranges.
        let grant = RingBSubstrateGrant::new_ring_b();
        let lapic = IoMemRegion::new_privileged(PhysAddr(0xFEE0_0000), PAGE_SIZE, &grant);
        assert!(lapic.is_ok());
        let ioapic = IoMemRegion::new_privileged(PhysAddr(0xFEC0_0000), PAGE_SIZE, &grant);
        assert!(ioapic.is_ok());
        let nullp = IoMemRegion::new_privileged(PhysAddr(0), PAGE_SIZE, &grant);
        assert!(nullp.is_ok());
        assert_eq!(
            IoMemRegion::new_privileged(PhysAddr(0xFEE0_0000), 0, &grant),
            Err(Errno::Einval)
        );
    }

    #[test]
    fn untyped_frame_enforces_zeroization_and_tlb_release_lifecycle() {
        assert_eq!(UntypedFrame::new(PhysAddr(0)), Err(Errno::Einval));
        assert_eq!(UntypedFrame::new(PhysAddr(0x1001)), Err(Errno::Einval));
        assert_eq!(UntypedFrame::new(PhysAddr(0xFEE0_0000)), Err(Errno::Eperm));
        assert_eq!(UntypedFrame::new(PhysAddr(0xFEC0_0000)), Err(Errno::Eperm));

        let Ok(mut frame) = UntypedFrame::new(PhysAddr(0x0020_0000)) else {
            return;
        };
        assert_eq!(frame.phys_addr(), PhysAddr(0x0020_0000));
        assert_eq!(frame.state(), FrameState::Dirty);
        assert!(!frame.is_zeroed());

        // Cannot assign dirty frame to user process.
        assert_eq!(frame.assign_to_user(Pid(1)), Err(Errno::Eperm));
        assert_eq!(frame.release(true), Err(Errno::Einval));

        // Wrong buffer size rejected on zeroize_with.
        let mut short = [0xAAu8; 64];
        assert_eq!(frame.zeroize_with(&mut short), Err(Errno::Einval));

        // Proper 4 KiB zeroization scrubs memory and enables assignment.
        let mut page = [0xAAu8; 4096];
        assert_eq!(frame.zeroize_with(&mut page), Ok(()));
        assert!(page.iter().all(|&b| b == 0));
        assert!(frame.is_zeroed());

        assert_eq!(frame.assign_to_user(Pid(7)), Ok(PhysAddr(0x0020_0000)));
        assert_eq!(frame.state(), FrameState::Assigned(Pid(7)));
        assert_eq!(frame.assign_to_user(Pid(8)), Err(Errno::Ebusy));
        assert_eq!(frame.zeroize_with(&mut page), Err(Errno::Ebusy));

        // Release requires confirmed TLB flush and returns frame to Dirty.
        assert_eq!(frame.release(false), Err(Errno::Ebusy));
        assert_eq!(frame.release(true), Ok(()));
        assert_eq!(frame.state(), FrameState::Dirty);
        assert_eq!(frame.assign_to_user(Pid(8)), Err(Errno::Eperm));

        // Ring-B grant can also mark hardware-scrubbed frame zeroed.
        let grant = RingBSubstrateGrant::new_ring_b();
        assert_eq!(frame.mark_zeroed(&grant), Ok(()));
        assert_eq!(frame.assign_to_user(Pid(8)), Ok(PhysAddr(0x0020_0000)));
    }

    #[test]
    fn io_port_range_validates_bounds_and_top_port() {
        assert_eq!(IoPortRange::new(0x3f8, 0), Err(Errno::Einval));
        assert_eq!(IoPortRange::new(0xfffe, 3), Err(Errno::Eoverflow));

        let Ok(com1) = IoPortRange::new(0x3f8, 8) else {
            return;
        };
        assert_eq!(com1.base(), 0x3f8);
        assert_eq!(com1.len(), 8);
        assert!(!com1.is_empty());
        assert_eq!(com1.end_inclusive(), Some(0x3ff));
        assert!(com1.contains_port(0x3f8));
        assert!(com1.contains_port(0x3ff));
        assert!(!com1.contains_port(0x400));
        assert!(com1.contains_range(0, 8));
        assert!(!com1.contains_range(0, 0));
        assert!(!com1.contains_range(6, 4));
        assert!(!com1.contains_range(u16::MAX, 1));

        let Ok(top) = IoPortRange::new(0xfff8, 8) else {
            return;
        };
        assert_eq!(top.end_inclusive(), Some(0xffff));
        assert!(top.contains_port(0xffff));
        assert!(!com1.overlaps(&top));

        let Ok(overlap) = IoPortRange::new(0x3ff, 2) else {
            return;
        };
        assert!(com1.overlaps(&overlap));
    }

    #[test]
    fn dma_coherent_spec_validates_alignment_and_size() {
        assert_eq!(
            DmaCoherentSpec::new(0, 64, DmaDirection::ToDevice),
            Err(Errno::Einval)
        );
        assert_eq!(
            DmaCoherentSpec::new(64, 0, DmaDirection::ToDevice),
            Err(Errno::Einval)
        );
        assert_eq!(
            DmaCoherentSpec::new(64, 48, DmaDirection::FromDevice),
            Err(Errno::Einval)
        );
        assert_eq!(
            DmaCoherentSpec::new(u64::MAX, 4096, DmaDirection::Bidirectional),
            Err(Errno::Eoverflow)
        );

        let Ok(spec) = DmaCoherentSpec::new(100, 64, DmaDirection::ToDevice) else {
            return;
        };
        assert_eq!(spec.size(), 100);
        assert_eq!(spec.align(), 64);
        assert_eq!(spec.direction(), DmaDirection::ToDevice);
        assert_eq!(spec.aligned_size(), Some(128));
        assert!(!spec.is_page_granularity());

        let Ok(page_spec) = DmaCoherentSpec::new(PAGE_SIZE, PAGE_SIZE, DmaDirection::Bidirectional)
        else {
            return;
        };
        assert_eq!(page_spec.aligned_size(), Some(PAGE_SIZE));
        assert!(page_spec.is_page_granularity());
    }

    #[test]
    fn arch_regs_projects_from_trap_frame_and_user_context() {
        let ctx = UserContext {
            rip: 0x40_1000,
            rsp: 0x7fff_0000,
            rax: 1,
            rdi: 1,
            rsi: 0x50_0000,
            rdx: 13,
            r10: 0,
            r8: 0,
            r9: 0,
        };
        let regs = ArchRegs::from_user_context(&ctx);
        assert_eq!(regs.ip, 0x40_1000);
        assert_eq!(regs.sp, 0x7fff_0000);
        assert_eq!(regs.syscall_nr, 1);
        assert_eq!(regs.arg(0), Some(1));
        assert_eq!(regs.arg(1), Some(0x50_0000));
        assert_eq!(regs.arg(2), Some(13));
        assert_eq!(regs.arg(6), None);
        assert_eq!(regs.to_user_context(), ctx);

        let frame = MockTrapFrame { ctx };
        let projected = frame.to_arch_regs();
        assert_eq!(projected.ip, 0x40_1000);
        assert_eq!(projected.syscall_nr, 1);
        assert_eq!(projected.ret, 0);
        let with_ret = projected.with_return_value(13);
        assert_eq!(with_ret.ret, 13);
        assert_eq!(with_ret.to_user_context().rax, 13);
    }
}
