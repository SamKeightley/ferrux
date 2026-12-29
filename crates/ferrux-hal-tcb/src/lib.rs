#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_abi::{HardwareEffect, ProtFlags};
use ferrux_types::{Errno, PAGE_MASK, PAGE_SIZE, Pid, VirtAddr};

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
    /// Returns `true` when the address is aligned to [`PAGE_SIZE`].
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
/// - **Alignment:** `va`, `pa`, and flush `start`/`len` must be aligned to [`PAGE_SIZE`] (with
///   `len > 0` and non-overflowing `start + len`).
/// - **Exclusivity:** A mapped physical frame `pa` must be exclusively owned (or ref-counted) by
///   the allocator and never mutably aliased across address spaces or active DMA mappings.
/// - **Privilege & W^X Isolation:** User mappings must never expose Ring-0 kernel text, page
///   tables, or MMIO apertures; implementations enforce architectural W^X policy as required.
/// - **TLB Coherence:** Unmapped physical frames must not be recycled until
///   [`Self::flush_tlb_range`] completes on every CPU core that cached `pid`'s translation.
pub trait PageTableContract {
    /// Maps a single [`PAGE_SIZE`] virtual page `va` in `pid`'s address space to physical frame
    /// `pa` with permissions `prot`.
    fn map_page(
        &mut self,
        pid: Pid,
        va: VirtAddr,
        pa: PhysAddr,
        prot: ProtFlags,
    ) -> Result<(), Errno>;

    /// Unmaps the [`PAGE_SIZE`] virtual page at `va` in `pid`'s address space, returning the
    /// backing [`PhysAddr`] for reclamation after TLB invalidation.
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
            let count = byte_len.checked_div(BLOCK_SECTOR_SIZE).ok_or(Errno::Einval)?;
            let count_u64 = u64::try_from(count).map_err(|_| Errno::Eoverflow)?;
            let end = start_sector.checked_add(count_u64).ok_or(Errno::Eoverflow)?;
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
        assert_eq!(pt.unmap_page(Pid(1), VirtAddr(0x4000)), Ok(PhysAddr(0x8000)));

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
}
