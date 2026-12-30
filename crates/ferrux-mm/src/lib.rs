#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_abi::ProtFlags;
use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, PAGE_SIZE, Pid, VirtAddr};

pub const MAX_PAGES_PER_VMA: usize = 8;
pub const MAX_VMAS_PER_PROC: usize = 16;
pub const MAX_ADDRESS_SPACES: usize = 16;
pub const TOTAL_SAFE_PAGES: usize = 128;
pub const MAX_BRK_PAGES: u64 = 8;

pub const DEFAULT_BRK_BASE: u64 = 0x0000_4000_0000;
pub const DEFAULT_MMAP_BASE: u64 = 0x0000_7000_0000;

/// Protection policy controlling whether simultaneous write and execute permissions are allowed.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum MprotectPolicy {
    /// Permit any decoded `ProtFlags` combination (standard Linux compatibility).
    AllowWx,
    /// Enforce W^X (`!(prot.write && prot.exec)`), rejecting violations with `Errno::Eacces`.
    EnforceWx,
}

/// Untyped Plain-Old-Data (`Pod`) 4 KiB memory frame owned safely without raw pointers.
#[derive(Clone)]
pub struct SafeFrame {
    pub bytes: [u8; 4096],
}

impl core::fmt::Debug for SafeFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SafeFrame").finish_non_exhaustive()
    }
}

impl Default for SafeFrame {
    fn default() -> Self {
        Self { bytes: [0u8; 4096] }
    }
}

/// Validated Virtual Memory Area (`struct vm_area_struct` safe replacement).
#[derive(Debug, Clone)]
pub struct Vma {
    pub start: VirtAddr,
    pub len: u64,
    pub prot: ProtFlags,
    pub frames: [Option<GenId<SafeFrame>>; MAX_PAGES_PER_VMA],
    pub page_count: usize,
}

impl Vma {
    pub const fn end(&self) -> Option<VirtAddr> {
        self.start.checked_add(self.len)
    }

    #[must_use]
    pub fn overlaps(&self, other_start: VirtAddr, other_len: u64) -> bool {
        let Some(self_end) = self.end() else {
            return true;
        };
        let Some(other_end) = other_start.checked_add(other_len) else {
            return true;
        };
        self.start.0 < other_end.0 && other_start.0 < self_end.0
    }
}

/// Per-process isolated virtual address space.
#[derive(Debug)]
pub struct AddressSpace {
    pub owner: Pid,
    pub brk_base: VirtAddr,
    pub brk_current: VirtAddr,
    pub vmas: [Option<Vma>; MAX_VMAS_PER_PROC],
}

/// Deterministic Virtual Memory & Frame Manager (`mm/`).
#[derive(Debug)]
pub struct MemoryManager {
    frames: Arena<SafeFrame, TOTAL_SAFE_PAGES>,
    spaces: Arena<AddressSpace, MAX_ADDRESS_SPACES>,
}

impl Default for MemoryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryManager {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            frames: Arena::new(),
            spaces: Arena::new(),
        }
    }

    pub fn create_space(&mut self, owner: Pid) -> Result<GenId<AddressSpace>, Errno> {
        self.spaces.insert(AddressSpace {
            owner,
            brk_base: VirtAddr(DEFAULT_BRK_BASE),
            brk_current: VirtAddr(DEFAULT_BRK_BASE),
            vmas: core::array::from_fn(|_| None),
        })
    }

    pub fn set_space_owner(
        &mut self,
        space_id: GenId<AddressSpace>,
        owner: Pid,
    ) -> Result<(), Errno> {
        let space = self.spaces.get_mut(space_id).ok_or(Errno::Esrch)?;
        space.owner = owner;
        Ok(())
    }

    pub fn destroy_space(&mut self, space_id: GenId<AddressSpace>) -> Result<(), Errno> {
        let space = self.spaces.remove(space_id).ok_or(Errno::Esrch)?;
        for vma in space.vmas.into_iter().flatten() {
            self.rollback_frames(vma.frames);
        }
        Ok(())
    }

    /// Implements Linux `sys_brk`: queries or adjusts the program break deterministically.
    pub fn sys_brk(
        &mut self,
        space_id: GenId<AddressSpace>,
        requested: Option<VirtAddr>,
    ) -> Result<VirtAddr, Errno> {
        let space = self.spaces.get_mut(space_id).ok_or(Errno::Esrch)?;
        let Some(new_brk) = requested else {
            return Ok(space.brk_current);
        };
        let max_brk = space
            .brk_base
            .checked_add(PAGE_SIZE.saturating_mul(MAX_BRK_PAGES))
            .ok_or(Errno::Enomem)?;
        if new_brk.0 < space.brk_base.0 || new_brk.0 > max_brk.0 {
            return Ok(space.brk_current);
        }
        space.brk_current = new_brk;
        Ok(space.brk_current)
    }

    /// Implements anonymous `sys_mmap` with deterministic lowest-gap placement and `Pod` zero frames.
    pub fn sys_mmap_anon(
        &mut self,
        space_id: GenId<AddressSpace>,
        hint: VirtAddr,
        len: u64,
        prot: ProtFlags,
    ) -> Result<VirtAddr, Errno> {
        if len == 0 {
            return Err(Errno::Einval);
        }
        let aligned_len = VirtAddr(len).align_up_page().ok_or(Errno::Einval)?.0;
        let pages_u64 = aligned_len.checked_div(PAGE_SIZE).ok_or(Errno::Einval)?;
        let page_count = usize::try_from(pages_u64).map_err(|_| Errno::Enomem)?;
        if page_count == 0 || page_count > MAX_PAGES_PER_VMA {
            return Err(Errno::Enomem);
        }

        let start_addr = {
            let space = self.spaces.get(space_id).ok_or(Errno::Esrch)?;
            let candidate_base = if hint.0 >= DEFAULT_MMAP_BASE && hint.is_page_aligned() {
                hint
            } else {
                VirtAddr(DEFAULT_MMAP_BASE)
            };
            Self::find_free_gap(space, candidate_base, aligned_len)?
        };

        let mut allocated_frames: [Option<GenId<SafeFrame>>; MAX_PAGES_PER_VMA] =
            [None; MAX_PAGES_PER_VMA];
        for slot in allocated_frames.iter_mut().take(page_count) {
            match self.frames.insert(SafeFrame::default()) {
                Ok(fid) => *slot = Some(fid),
                Err(e) => {
                    self.rollback_frames(allocated_frames);
                    return Err(e);
                }
            }
        }

        let Some(space) = self.spaces.get_mut(space_id) else {
            self.rollback_frames(allocated_frames);
            return Err(Errno::Esrch);
        };
        for slot in &mut space.vmas {
            if slot.is_none() {
                *slot = Some(Vma {
                    start: start_addr,
                    len: aligned_len,
                    prot,
                    frames: allocated_frames,
                    page_count,
                });
                return Ok(start_addr);
            }
        }

        self.rollback_frames(allocated_frames);
        Err(Errno::Enomem)
    }

    pub fn sys_munmap(
        &mut self,
        space_id: GenId<AddressSpace>,
        addr: VirtAddr,
        len: u64,
    ) -> Result<(), Errno> {
        if !addr.is_page_aligned() || len == 0 {
            return Err(Errno::Einval);
        }
        let aligned_len = VirtAddr(len).align_up_page().ok_or(Errno::Einval)?.0;
        let space = self.spaces.get_mut(space_id).ok_or(Errno::Esrch)?;
        for slot in &mut space.vmas {
            let matches = slot
                .as_ref()
                .is_some_and(|v| v.start == addr && v.len == aligned_len);
            if matches {
                if let Some(removed) = slot.take() {
                    self.rollback_frames(removed.frames);
                }
                return Ok(());
            }
        }
        Err(Errno::Einval)
    }

    /// Implements Linux `sys_mprotect` over a page-aligned virtual address range.
    ///
    /// Performs full two-phase validation (alignment, overflow/bounds, W^X policy,
    /// full contiguous VMA coverage with no partial overlaps or unmapped gaps) before
    /// updating any VMA protection flags, guaranteeing no partial mutations on error.
    pub fn sys_mprotect(
        &mut self,
        space_id: GenId<AddressSpace>,
        addr: VirtAddr,
        len: u64,
        prot: ProtFlags,
        policy: MprotectPolicy,
    ) -> Result<(), Errno> {
        if !addr.is_page_aligned() || len == 0 {
            return Err(Errno::Einval);
        }
        let aligned_len = VirtAddr(len).align_up_page().ok_or(Errno::Einval)?.0;
        if aligned_len == 0 {
            return Err(Errno::Einval);
        }
        let range_end = addr.checked_add(aligned_len).ok_or(Errno::Einval)?;
        if matches!(policy, MprotectPolicy::EnforceWx) && prot.write && prot.exec {
            return Err(Errno::Eacces);
        }

        let space = self.spaces.get_mut(space_id).ok_or(Errno::Esrch)?;

        // Phase 1: Validate full range coverage before mutating any VMA.
        let mut covered_bytes: u64 = 0;
        for vma in space.vmas.iter().flatten() {
            if !vma.overlaps(addr, aligned_len) {
                continue;
            }
            let vma_end = vma.end().ok_or(Errno::Einval)?;
            if vma.start.0 < addr.0 || vma_end.0 > range_end.0 {
                return Err(Errno::Einval);
            }
            covered_bytes = covered_bytes.checked_add(vma.len).ok_or(Errno::Einval)?;
        }

        if covered_bytes != aligned_len {
            return Err(Errno::Enomem);
        }

        // Phase 2: Commit protection updates (infallible once Phase 1 succeeds).
        for vma in space.vmas.iter_mut().flatten() {
            let Some(vma_end) = vma.end() else {
                continue;
            };
            if vma.start.0 >= addr.0 && vma_end.0 <= range_end.0 {
                vma.prot = prot;
            }
        }
        Ok(())
    }

    fn rollback_frames(&mut self, frames: [Option<GenId<SafeFrame>>; MAX_PAGES_PER_VMA]) {
        for fid in frames.into_iter().flatten() {
            let _ = self.frames.remove(fid);
        }
    }

    fn find_free_gap(
        space: &AddressSpace,
        base: VirtAddr,
        aligned_len: u64,
    ) -> Result<VirtAddr, Errno> {
        let mut cursor = base;
        for _step in 0..64u32 {
            let collides = space
                .vmas
                .iter()
                .flatten()
                .any(|vma| vma.overlaps(cursor, aligned_len));
            if !collides {
                return Ok(cursor);
            }
            cursor = cursor.checked_add(aligned_len).ok_or(Errno::Enomem)?;
        }
        Err(Errno::Enomem)
    }

    /// Formal invariant check: verifies `brk` bounds, VMA alignment/disjointness/bounds,
    /// exact `page_count == len / PAGE_SIZE`, and full VMA-to-frame bijection (no aliased
    /// `SafeFrame`, no stale handles, and no leaked frames).
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut seen_frames = [false; TOTAL_SAFE_PAGES];
        let mut total_mapped_frames: usize = 0;

        for (_id, space) in self.spaces.iter() {
            let max_brk = space
                .brk_base
                .checked_add(PAGE_SIZE.saturating_mul(MAX_BRK_PAGES))
                .ok_or(Errno::Einval)?;
            if !space.brk_base.is_page_aligned()
                || space.brk_current.0 < space.brk_base.0
                || space.brk_current.0 > max_brk.0
            {
                return Err(Errno::Einval);
            }

            for (i, vma_opt) in space.vmas.iter().enumerate() {
                if let Some(vma) = vma_opt {
                    if !vma.start.is_page_aligned()
                        || vma.len == 0
                        || vma.len.checked_rem(PAGE_SIZE) != Some(0)
                        || vma.end().is_none()
                    {
                        return Err(Errno::Einval);
                    }
                    let expected_pages_u64 = vma.len.checked_div(PAGE_SIZE).ok_or(Errno::Einval)?;
                    let expected_pages =
                        usize::try_from(expected_pages_u64).map_err(|_| Errno::Einval)?;
                    if expected_pages == 0
                        || expected_pages > MAX_PAGES_PER_VMA
                        || vma.page_count != expected_pages
                    {
                        return Err(Errno::Einval);
                    }

                    for other in space.vmas.iter().skip(i.saturating_add(1)).flatten() {
                        if vma.overlaps(other.start, other.len) {
                            return Err(Errno::Einval);
                        }
                    }

                    for (slot_idx, frame_opt) in vma.frames.iter().enumerate() {
                        if slot_idx < vma.page_count {
                            let Some(fid) = *frame_opt else {
                                return Err(Errno::Einval);
                            };
                            if self.frames.get(fid).is_none() {
                                return Err(Errno::Einval);
                            }
                            let frame_idx =
                                usize::try_from(fid.index()).map_err(|_| Errno::Einval)?;
                            let Some(seen) = seen_frames.get_mut(frame_idx) else {
                                return Err(Errno::Einval);
                            };
                            if *seen {
                                return Err(Errno::Einval);
                            }
                            *seen = true;
                            total_mapped_frames = total_mapped_frames
                                .checked_add(1)
                                .ok_or(Errno::Einval)?;
                        } else if frame_opt.is_some() {
                            return Err(Errno::Einval);
                        }
                    }
                }
            }
        }

        if total_mapped_frames != self.frames.len() {
            return Err(Errno::Einval);
        }

        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::try_from(self.frames.len()).unwrap_or(0));
        for (id, frame) in self.frames.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            hasher.write_bytes(&frame.bytes);
        }
        hasher.write_u32(u32::try_from(self.spaces.len()).unwrap_or(0));
        for (_id, space) in self.spaces.iter() {
            hasher.write_u32(space.owner.0);
            hasher.write_u64(space.brk_base.0);
            hasher.write_u64(space.brk_current.0);
            for vma in space.vmas.iter().flatten() {
                hasher.write_u64(vma.start.0);
                hasher.write_u64(vma.len);
                hasher.write_bytes(&[
                    u8::from(vma.prot.read),
                    u8::from(vma.prot.write),
                    u8::from(vma.prot.exec),
                ]);
                hasher.write_u64(u64::try_from(vma.page_count).unwrap_or(0));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROT_R: ProtFlags = ProtFlags {
        read: true,
        write: false,
        exec: false,
    };
    const PROT_RW: ProtFlags = ProtFlags {
        read: true,
        write: true,
        exec: false,
    };
    const PROT_RX: ProtFlags = ProtFlags {
        read: true,
        write: false,
        exec: true,
    };
    const PROT_RWX: ProtFlags = ProtFlags {
        read: true,
        write: true,
        exec: true,
    };

    fn vma_prot_at(mm: &MemoryManager, space_id: GenId<AddressSpace>, addr: VirtAddr) -> Option<ProtFlags> {
        let space = mm.spaces.get(space_id)?;
        space
            .vmas
            .iter()
            .flatten()
            .find(|v| v.start == addr)
            .map(|v| v.prot)
    }

    #[test]
    fn mprotect_updates_single_and_contiguous_vmas() {
        let mut mm = MemoryManager::new();
        let space_res = mm.create_space(Pid(1));
        assert!(space_res.is_ok());
        let Ok(space) = space_res else {
            return;
        };

        let a1_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW);
        assert!(a1_res.is_ok());
        let Ok(a1) = a1_res else {
            return;
        };
        let a2_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW);
        assert!(a2_res.is_ok());
        let Ok(a2) = a2_res else {
            return;
        };
        assert_eq!(a1, VirtAddr(DEFAULT_MMAP_BASE));
        assert_eq!(a2, VirtAddr(DEFAULT_MMAP_BASE.saturating_add(PAGE_SIZE)));

        assert_eq!(
            mm.sys_mprotect(space, a1, PAGE_SIZE, PROT_R, MprotectPolicy::EnforceWx),
            Ok(())
        );
        assert_eq!(vma_prot_at(&mm, space, a1), Some(PROT_R));
        assert_eq!(vma_prot_at(&mm, space, a2), Some(PROT_RW));
        assert_eq!(mm.verify_invariants(), Ok(()));

        assert_eq!(
            mm.sys_mprotect(
                space,
                a1,
                PAGE_SIZE.saturating_mul(2),
                PROT_RX,
                MprotectPolicy::EnforceWx,
            ),
            Ok(())
        );
        assert_eq!(vma_prot_at(&mm, space, a1), Some(PROT_RX));
        assert_eq!(vma_prot_at(&mm, space, a2), Some(PROT_RX));
        assert_eq!(mm.verify_invariants(), Ok(()));
    }

    #[test]
    fn mprotect_wx_guard_rejects_without_mutation() {
        let mut mm = MemoryManager::new();
        let space_res = mm.create_space(Pid(1));
        assert!(space_res.is_ok());
        let Ok(space) = space_res else {
            return;
        };
        let addr_res = mm.sys_mmap_anon(space, VirtAddr(0), PAGE_SIZE, PROT_R);
        assert!(addr_res.is_ok());
        let Ok(addr) = addr_res else {
            return;
        };

        assert_eq!(
            mm.sys_mprotect(space, addr, PAGE_SIZE, PROT_RWX, MprotectPolicy::EnforceWx),
            Err(Errno::Eacces)
        );
        assert_eq!(vma_prot_at(&mm, space, addr), Some(PROT_R));
        assert_eq!(mm.verify_invariants(), Ok(()));

        assert_eq!(
            mm.sys_mprotect(space, addr, PAGE_SIZE, PROT_RWX, MprotectPolicy::AllowWx),
            Ok(())
        );
        assert_eq!(vma_prot_at(&mm, space, addr), Some(PROT_RWX));
        assert_eq!(mm.verify_invariants(), Ok(()));
    }

    #[test]
    fn mprotect_rejects_unaligned_zero_overflow_partial_and_gap_atomically() {
        let mut mm = MemoryManager::new();
        let space_res = mm.create_space(Pid(1));
        assert!(space_res.is_ok());
        let Ok(space) = space_res else {
            return;
        };
        let two_pages = PAGE_SIZE.saturating_mul(2);
        let a1_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), two_pages, PROT_RW);
        assert!(a1_res.is_ok());
        let Ok(a1) = a1_res else {
            return;
        };
        let gap_addr = VirtAddr(DEFAULT_MMAP_BASE.saturating_add(PAGE_SIZE.saturating_mul(4)));
        let a2_res = mm.sys_mmap_anon(space, gap_addr, PAGE_SIZE, PROT_RW);
        assert!(a2_res.is_ok());
        let Ok(a2) = a2_res else {
            return;
        };

        // Unaligned address
        assert_eq!(
            mm.sys_mprotect(
                space,
                VirtAddr(a1.0.saturating_add(1)),
                PAGE_SIZE,
                PROT_R,
                MprotectPolicy::EnforceWx,
            ),
            Err(Errno::Einval)
        );
        // Zero length
        assert_eq!(
            mm.sys_mprotect(space, a1, 0, PROT_R, MprotectPolicy::EnforceWx),
            Err(Errno::Einval)
        );
        // align_up_page overflow
        assert_eq!(
            mm.sys_mprotect(space, a1, u64::MAX, PROT_R, MprotectPolicy::EnforceWx),
            Err(Errno::Einval)
        );
        // addr + aligned_len overflow
        let near_max = VirtAddr(!0xFFF);
        assert_eq!(
            mm.sys_mprotect(space, near_max, two_pages, PROT_R, MprotectPolicy::EnforceWx),
            Err(Errno::Einval)
        );
        // Partial overlap into a 2-page VMA
        assert_eq!(
            mm.sys_mprotect(space, a1, PAGE_SIZE, PROT_R, MprotectPolicy::EnforceWx),
            Err(Errno::Einval)
        );
        // Span across unmapped gap (must not mutate a1 or a2)
        assert_eq!(
            mm.sys_mprotect(
                space,
                a1,
                PAGE_SIZE.saturating_mul(5),
                PROT_R,
                MprotectPolicy::EnforceWx,
            ),
            Err(Errno::Enomem)
        );

        assert_eq!(vma_prot_at(&mm, space, a1), Some(PROT_RW));
        assert_eq!(vma_prot_at(&mm, space, a2), Some(PROT_RW));
        assert_eq!(mm.verify_invariants(), Ok(()));
    }

    #[test]
    fn mmap_rolls_back_frames_on_pool_exhaustion() {
        let mut mm = MemoryManager::new();
        let s1_res = mm.create_space(Pid(1));
        assert!(s1_res.is_ok());
        let Ok(s1) = s1_res else {
            return;
        };
        let s2_res = mm.create_space(Pid(2));
        assert!(s2_res.is_ok());
        let Ok(s2) = s2_res else {
            return;
        };

        let eight_pages = PAGE_SIZE.saturating_mul(8);
        for _ in 0..15u32 {
            assert!(mm.sys_mmap_anon(s1, VirtAddr(0), eight_pages, PROT_RW).is_ok());
        }
        // Leave exactly 2 free frames in TOTAL_SAFE_PAGES (128 - 126 = 2).
        assert!(
            mm.sys_mmap_anon(s1, VirtAddr(0), PAGE_SIZE.saturating_mul(6), PROT_RW)
                .is_ok()
        );
        assert_eq!(mm.frames.len(), 126);

        // Request 4 pages in s2: must fail mid-allocation and roll back all 2 tentative frames.
        assert_eq!(
            mm.sys_mmap_anon(s2, VirtAddr(0), PAGE_SIZE.saturating_mul(4), PROT_RW),
            Err(Errno::Enomem)
        );
        assert_eq!(mm.frames.len(), 126);
        assert_eq!(mm.verify_invariants(), Ok(()));

        // The 2 remaining frames must still be allocatable.
        assert!(
            mm.sys_mmap_anon(s2, VirtAddr(0), PAGE_SIZE.saturating_mul(2), PROT_RW)
                .is_ok()
        );
        assert_eq!(mm.frames.len(), TOTAL_SAFE_PAGES);
        assert_eq!(mm.verify_invariants(), Ok(()));
    }

    #[test]
    fn verify_invariants_detects_aliasing_leak_page_count_and_brk_bounds() {
        let mut mm = MemoryManager::new();
        let space_res = mm.create_space(Pid(1));
        assert!(space_res.is_ok());
        let Ok(space) = space_res else {
            return;
        };
        let a1_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW);
        assert!(a1_res.is_ok());
        let Ok(a1) = a1_res else {
            return;
        };
        let _a2_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW);
        assert!(_a2_res.is_ok());
        let Ok(_a2) = _a2_res else {
            return;
        };
        assert_eq!(mm.verify_invariants(), Ok(()));

        // 1. brk_current below brk_base
        if let Some(sp) = mm.spaces.get_mut(space) {
            sp.brk_current = VirtAddr(DEFAULT_BRK_BASE.saturating_sub(PAGE_SIZE));
        }
        assert_eq!(mm.verify_invariants(), Err(Errno::Einval));
        if let Some(sp) = mm.spaces.get_mut(space) {
            sp.brk_current = VirtAddr(DEFAULT_BRK_BASE);
        }
        assert_eq!(mm.verify_invariants(), Ok(()));

        // 2. brk_current above MAX_BRK_PAGES bound
        if let Some(sp) = mm.spaces.get_mut(space) {
            sp.brk_current = VirtAddr(
                DEFAULT_BRK_BASE.saturating_add(PAGE_SIZE.saturating_mul(MAX_BRK_PAGES.saturating_add(1))),
            );
        }
        assert_eq!(mm.verify_invariants(), Err(Errno::Einval));
        if let Some(sp) = mm.spaces.get_mut(space) {
            sp.brk_current = VirtAddr(DEFAULT_BRK_BASE);
        }
        assert_eq!(mm.verify_invariants(), Ok(()));

        // 3. page_count mismatch
        if let Some(vma) = mm
            .spaces
            .get_mut(space)
            .and_then(|sp| sp.vmas.iter_mut().flatten().find(|v| v.start == a1))
        {
            vma.page_count = 2;
        }
        assert_eq!(mm.verify_invariants(), Err(Errno::Einval));
        if let Some(vma) = mm
            .spaces
            .get_mut(space)
            .and_then(|sp| sp.vmas.iter_mut().flatten().find(|v| v.start == a1))
        {
            vma.page_count = 1;
        }
        assert_eq!(mm.verify_invariants(), Ok(()));

        // 4. Aliased SafeFrame across two VMAs
        let mut original_second: Option<GenId<SafeFrame>> = None;
        if let Some(sp) = mm.spaces.get_mut(space) {
            let first_frame = sp
                .vmas
                .first()
                .and_then(Option::as_ref)
                .and_then(|v| v.frames.first().copied().flatten());
            if let Some(slot) = sp
                .vmas
                .get_mut(1)
                .and_then(Option::as_mut)
                .and_then(|second_vma| second_vma.frames.first_mut())
            {
                original_second = *slot;
                *slot = first_frame;
            }
        }
        assert_eq!(mm.verify_invariants(), Err(Errno::Einval));
        if let Some(slot) = mm
            .spaces
            .get_mut(space)
            .and_then(|sp| sp.vmas.get_mut(1))
            .and_then(Option::as_mut)
            .and_then(|second_vma| second_vma.frames.first_mut())
        {
            *slot = original_second;
        }
        assert_eq!(mm.verify_invariants(), Ok(()));

        // 5. Missing frame inside active prefix (dangling VMA slot)
        if let Some(slot) = mm
            .spaces
            .get_mut(space)
            .and_then(|sp| sp.vmas.get_mut(1))
            .and_then(Option::as_mut)
            .and_then(|second_vma| second_vma.frames.first_mut())
        {
            *slot = None;
        }
        assert_eq!(mm.verify_invariants(), Err(Errno::Einval));
        if let Some(slot) = mm
            .spaces
            .get_mut(space)
            .and_then(|sp| sp.vmas.get_mut(1))
            .and_then(Option::as_mut)
            .and_then(|second_vma| second_vma.frames.first_mut())
        {
            *slot = original_second;
        }
        assert_eq!(mm.verify_invariants(), Ok(()));

        // 6. Leaked frame in Arena with no owning VMA
        let leaked_res = mm.frames.insert(SafeFrame::default());
        assert!(leaked_res.is_ok());
        let Ok(leaked) = leaked_res else {
            return;
        };
        assert_eq!(mm.verify_invariants(), Err(Errno::Einval));
        let _ = mm.frames.remove(leaked);
        assert_eq!(mm.verify_invariants(), Ok(()));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(17)]
    fn proof_sys_brk_bounds_and_invariants() {
        let mut mm = MemoryManager::new();
        let Ok(space) = mm.create_space(Pid(1)) else {
            return;
        };
        let is_query: bool = kani::any();
        let req_addr: u64 = kani::any();
        let req = if is_query {
            None
        } else {
            Some(VirtAddr(req_addr))
        };
        if let Ok(brk) = mm.sys_brk(space, req) {
            let max_brk = DEFAULT_BRK_BASE.saturating_add(PAGE_SIZE.saturating_mul(MAX_BRK_PAGES));
            assert!(brk.0 >= DEFAULT_BRK_BASE);
            assert!(brk.0 <= max_brk);
        }
        assert!(mm.verify_invariants().is_ok());
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_sys_mmap_anon_invariants() {
        let mut mm = MemoryManager::new();
        let Ok(space) = mm.create_space(Pid(1)) else {
            return;
        };
        let hint: u64 = kani::any();
        let len1: u64 = kani::any();
        let len2: u64 = kani::any();
        let raw_prot: u32 = kani::any();
        kani::assume(len1 <= PAGE_SIZE.saturating_mul(2));
        kani::assume(len2 <= PAGE_SIZE.saturating_mul(2));
        let Ok(prot) = ProtFlags::decode(raw_prot) else {
            return;
        };
        let _ = mm.sys_mmap_anon(space, VirtAddr(hint), len1, prot);
        let _ = mm.sys_mmap_anon(space, VirtAddr(0), len2, prot);
        assert!(mm.verify_invariants().is_ok());
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_sys_munmap_releases_frames_and_preserves_invariants() {
        let mut mm = MemoryManager::new();
        let Ok(space) = mm.create_space(Pid(1)) else {
            return;
        };
        let len: u64 = kani::any();
        kani::assume(len > 0 && len <= PAGE_SIZE.saturating_mul(2));
        let prot = ProtFlags {
            read: true,
            write: true,
            exec: false,
        };
        let Ok(mapped) = mm.sys_mmap_anon(space, VirtAddr(0), len, prot) else {
            return;
        };
        let Some(aligned) = VirtAddr(len).align_up_page() else {
            return;
        };
        let exact: bool = kani::any();
        if exact {
            assert!(mm.sys_munmap(space, mapped, aligned.0).is_ok());
            assert!(mm.frames.is_empty());
        } else {
            let bad_addr: u64 = kani::any();
            let bad_len: u64 = kani::any();
            let _ = mm.sys_munmap(space, VirtAddr(bad_addr), bad_len);
        }
        assert!(mm.verify_invariants().is_ok());
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_sys_mprotect_atomic_and_wx_guard() {
        let mut mm = MemoryManager::new();
        let Ok(space) = mm.create_space(Pid(1)) else {
            return;
        };
        let map_len: u64 = kani::any();
        kani::assume(map_len == PAGE_SIZE || map_len == PAGE_SIZE.saturating_mul(2));
        let base_prot = ProtFlags {
            read: true,
            write: false,
            exec: false,
        };
        let Ok(mapped) = mm.sys_mmap_anon(space, VirtAddr(0), map_len, base_prot) else {
            return;
        };
        let addr: u64 = kani::any();
        let len: u64 = kani::any();
        let raw_prot: u32 = kani::any();
        let enforce_wx: bool = kani::any();
        let Ok(prot) = ProtFlags::decode(raw_prot) else {
            return;
        };
        let policy = if enforce_wx {
            MprotectPolicy::EnforceWx
        } else {
            MprotectPolicy::AllowWx
        };
        let res = mm.sys_mprotect(space, VirtAddr(addr), len, prot, policy);
        if enforce_wx && prot.write && prot.exec {
            assert!(res.is_err());
        }
        if res.is_ok() {
            assert!(VirtAddr(addr).is_page_aligned());
            assert!(len > 0);
            assert!(addr == mapped.0);
        }
        assert!(mm.verify_invariants().is_ok());
    }
}
