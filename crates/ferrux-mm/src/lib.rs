#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic virtual memory, VMA, and Copy-on-Write (CoW) page-fault manager (`mm/`).
//!
//! Covers:
//! - Safe `Pod` 4 KiB frame pool with explicit per-frame reference counts (`frame_refcounts`).
//! - Per-process isolated [`AddressSpace`] with `sys_brk`, `sys_mmap_anon`, `sys_munmap`,
//!   and two-phase atomic `sys_mprotect` (with optional W^X enforcement).
//! - Deterministic `fork()` sharing via [`MemoryManager::clone_space_cow`] and CoW fault
//!   resolution via [`MemoryManager::handle_page_fault`] (in-place promotion when refcount is 1,
//!   private copy split when shared).
//! - Formal invariant checking ([`MemoryManager::verify_invariants`]) and deterministic state
//!   hashing ([`MemoryManager::hash_state`]) for DST.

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

/// Access kind presented to [`MemoryManager::handle_page_fault`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PageFaultAccess {
    /// Read access to a mapped page.
    Read,
    /// Write access to a mapped page (triggers CoW promotion or split when write-protected).
    Write,
    /// Instruction fetch from a mapped page.
    Exec,
}

/// Result of resolving a deterministic page fault in [`MemoryManager::handle_page_fault`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PageFaultOutcome {
    /// Access satisfied directly with no CoW transition required.
    Resolved,
    /// Write fault cleared CoW protection in place because the frame had refcount 1.
    CowPromoted,
    /// Write fault split a shared frame (`refcount > 1`) into a new private copy.
    CowCopied,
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
    /// Bitmask of page slots within `0..page_count` that are write-protected for Copy-on-Write.
    pub cow_mask: u8,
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

    /// Returns whether `page_idx` is currently write-protected for CoW.
    #[must_use]
    pub const fn is_page_cow(&self, page_idx: usize) -> bool {
        if page_idx >= self.page_count || page_idx >= MAX_PAGES_PER_VMA {
            return false;
        }
        (self.cow_mask & (1u8 << page_idx)) != 0
    }

    /// Sets or clears the CoW write-protect bit for `page_idx`.
    fn set_page_cow(&mut self, page_idx: usize, cow: bool) {
        if page_idx >= self.page_count || page_idx >= MAX_PAGES_PER_VMA {
            return;
        }
        let bit = 1u8 << page_idx;
        if cow {
            self.cow_mask |= bit;
        } else {
            self.cow_mask &= !bit;
        }
    }

    /// Returns effective per-page protection flags with `write` cleared while CoW-protected.
    #[must_use]
    pub const fn effective_page_prot(&self, page_idx: usize) -> ProtFlags {
        ProtFlags {
            read: self.prot.read,
            write: self.prot.write && !self.is_page_cow(page_idx),
            exec: self.prot.exec,
        }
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
    frame_refcounts: [u32; TOTAL_SAFE_PAGES],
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
            frame_refcounts: [0u32; TOTAL_SAFE_PAGES],
            spaces: Arena::new(),
        }
    }

    /// Number of live physical frames currently allocated in the frame pool.
    #[must_use]
    pub fn used_frames(&self) -> usize {
        self.frames.len()
    }

    /// Number of active address spaces.
    #[must_use]
    pub fn space_count(&self) -> usize {
        self.spaces.len()
    }

    /// Returns the current reference count for `fid` if the handle is live.
    #[must_use]
    pub fn frame_refcount(&self, fid: GenId<SafeFrame>) -> Option<u32> {
        self.frames.get(fid)?;
        let idx = usize::try_from(fid.index()).ok()?;
        self.frame_refcounts.get(idx).copied()
    }

    /// Returns the frame reference count mapped at `addr` inside `space_id`.
    pub fn page_refcount(
        &self,
        space_id: GenId<AddressSpace>,
        addr: VirtAddr,
    ) -> Result<u32, Errno> {
        let space = self.spaces.get(space_id).ok_or(Errno::Esrch)?;
        let (vma, page_idx) = Self::find_vma_for_addr(space, addr)?;
        let fid = vma
            .frames
            .get(page_idx)
            .copied()
            .flatten()
            .ok_or(Errno::Efault)?;
        self.frame_refcount(fid).ok_or(Errno::Efault)
    }

    /// Returns whether the page covering `addr` in `space_id` is marked Copy-on-Write.
    pub fn is_page_cow(
        &self,
        space_id: GenId<AddressSpace>,
        addr: VirtAddr,
    ) -> Result<bool, Errno> {
        let space = self.spaces.get(space_id).ok_or(Errno::Esrch)?;
        let (vma, page_idx) = Self::find_vma_for_addr(space, addr)?;
        Ok(vma.is_page_cow(page_idx))
    }

    /// Returns effective per-page protection flags (clearing `write` while CoW-protected).
    pub fn page_effective_prot(
        &self,
        space_id: GenId<AddressSpace>,
        addr: VirtAddr,
    ) -> Result<ProtFlags, Errno> {
        let space = self.spaces.get(space_id).ok_or(Errno::Esrch)?;
        let (vma, page_idx) = Self::find_vma_for_addr(space, addr)?;
        Ok(vma.effective_page_prot(page_idx))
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
            self.release_frames(vma.frames);
        }
        Ok(())
    }

    /// Clones `parent_id` into a new address space owned by `child_owner` using Copy-on-Write.
    ///
    /// Every mapped frame has its reference count incremented atomically. Pages belonging to
    /// writable VMAs are write-protected (`cow_mask`) in both parent and child so the first
    /// write to either side splits into a private copy (or promotes in place if the sibling
    /// has already unmapped or split away).
    pub fn clone_space_cow(
        &mut self,
        parent_id: GenId<AddressSpace>,
        child_owner: Pid,
    ) -> Result<GenId<AddressSpace>, Errno> {
        let parent = self.spaces.get(parent_id).ok_or(Errno::Esrch)?;
        let brk_base = parent.brk_base;
        let brk_current = parent.brk_current;
        let mut child_vmas: [Option<Vma>; MAX_VMAS_PER_PROC] = parent.vmas.clone();

        // Phase 1: Increment refcounts for every shared frame, rolling back on overflow.
        let mut incremented: [Option<GenId<SafeFrame>>; MAX_VMAS_PER_PROC * MAX_PAGES_PER_VMA] =
            [None; MAX_VMAS_PER_PROC * MAX_PAGES_PER_VMA];
        let mut inc_count: usize = 0;

        for vma in child_vmas.iter_mut().flatten() {
            for page_idx in 0..vma.page_count {
                let Some(fid) = vma.frames.get(page_idx).copied().flatten() else {
                    Self::rollback_increments(
                        &mut self.frame_refcounts,
                        incremented.get(..inc_count).unwrap_or(&[]),
                    );
                    return Err(Errno::Efault);
                };
                if let Err(err) = self.retain_frame(fid) {
                    Self::rollback_increments(
                        &mut self.frame_refcounts,
                        incremented.get(..inc_count).unwrap_or(&[]),
                    );
                    return Err(err);
                }
                if let Some(slot) = incremented.get_mut(inc_count) {
                    *slot = Some(fid);
                    inc_count = inc_count.saturating_add(1);
                }
                if vma.prot.write {
                    vma.set_page_cow(page_idx, true);
                }
            }
        }

        // Phase 2: Insert child address space (if full, roll back refcounts atomically).
        let child_id = match self.spaces.insert(AddressSpace {
            owner: child_owner,
            brk_base,
            brk_current,
            vmas: child_vmas,
        }) {
            Ok(id) => id,
            Err(err) => {
                Self::rollback_increments(
                    &mut self.frame_refcounts,
                    incremented.get(..inc_count).unwrap_or(&[]),
                );
                return Err(err);
            }
        };

        // Phase 3: Write-protect writable pages on the parent VMA side as well (infallible).
        if let Some(parent_mut) = self.spaces.get_mut(parent_id) {
            for vma in parent_mut.vmas.iter_mut().flatten() {
                if vma.prot.write {
                    for page_idx in 0..vma.page_count {
                        vma.set_page_cow(page_idx, true);
                    }
                }
            }
        }

        Ok(child_id)
    }

    /// Deterministic page-fault handler (`mm/memory.c`).
    ///
    /// Resolves read/exec/write checks against VMA permissions and performs Copy-on-Write
    /// promotion (when `refcount == 1`) or private frame split (when `refcount > 1`).
    pub fn handle_page_fault(
        &mut self,
        space_id: GenId<AddressSpace>,
        addr: VirtAddr,
        access: PageFaultAccess,
    ) -> Result<PageFaultOutcome, Errno> {
        let (vma_idx, page_idx, old_fid, cow_set) = {
            let space = self.spaces.get(space_id).ok_or(Errno::Esrch)?;
            let (vma_idx, vma, page_idx) = Self::find_vma_index_for_addr(space, addr)?;
            match access {
                PageFaultAccess::Read => {
                    if !vma.prot.read {
                        return Err(Errno::Eacces);
                    }
                    return Ok(PageFaultOutcome::Resolved);
                }
                PageFaultAccess::Exec => {
                    if !vma.prot.exec {
                        return Err(Errno::Eacces);
                    }
                    return Ok(PageFaultOutcome::Resolved);
                }
                PageFaultAccess::Write => {
                    if !vma.prot.write {
                        return Err(Errno::Eacces);
                    }
                }
            }
            let fid = vma
                .frames
                .get(page_idx)
                .copied()
                .flatten()
                .ok_or(Errno::Efault)?;
            (vma_idx, page_idx, fid, vma.is_page_cow(page_idx))
        };

        if !cow_set {
            return Ok(PageFaultOutcome::Resolved);
        }

        let refcount = self.frame_refcount(old_fid).ok_or(Errno::Efault)?;
        if refcount == 0 {
            return Err(Errno::Einval);
        }

        if refcount == 1 {
            // Exclusively owned frame: clear CoW write-protect bit in place (no copy).
            let space = self.spaces.get_mut(space_id).ok_or(Errno::Esrch)?;
            let vma = space
                .vmas
                .get_mut(vma_idx)
                .and_then(Option::as_mut)
                .ok_or(Errno::Efault)?;
            vma.set_page_cow(page_idx, false);
            return Ok(PageFaultOutcome::CowPromoted);
        }

        // Shared frame (`refcount > 1`): clone bytes into a new private frame.
        let copy = self.frames.get(old_fid).ok_or(Errno::Efault)?.clone();
        let new_fid = self.alloc_frame(copy)?;

        let Some(space) = self.spaces.get_mut(space_id) else {
            self.release_frame(new_fid);
            return Err(Errno::Esrch);
        };
        let Some(vma) = space.vmas.get_mut(vma_idx).and_then(Option::as_mut) else {
            self.release_frame(new_fid);
            return Err(Errno::Efault);
        };
        let Some(frame_slot) = vma.frames.get_mut(page_idx) else {
            self.release_frame(new_fid);
            return Err(Errno::Efault);
        };

        *frame_slot = Some(new_fid);
        vma.set_page_cow(page_idx, false);
        self.release_frame(old_fid);
        Ok(PageFaultOutcome::CowCopied)
    }

    /// Reads bytes from the mapped page containing `addr` after checking read permissions.
    pub fn read_page_bytes(
        &self,
        space_id: GenId<AddressSpace>,
        addr: VirtAddr,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        let space = self.spaces.get(space_id).ok_or(Errno::Esrch)?;
        let (vma, page_idx) = Self::find_vma_for_addr(space, addr)?;
        if !vma.prot.read {
            return Err(Errno::Eacces);
        }
        let fid = vma
            .frames
            .get(page_idx)
            .copied()
            .flatten()
            .ok_or(Errno::Efault)?;
        let frame = self.frames.get(fid).ok_or(Errno::Efault)?;
        let offset = usize::try_from(addr.0.checked_rem(PAGE_SIZE).ok_or(Errno::Einval)?)
            .map_err(|_| Errno::Einval)?;
        let available = frame.bytes.len().saturating_sub(offset);
        let to_copy = out.len().min(available);
        let src = frame
            .bytes
            .get(offset..offset.saturating_add(to_copy))
            .ok_or(Errno::Einval)?;
        let dst = out.get_mut(..to_copy).ok_or(Errno::Einval)?;
        dst.copy_from_slice(src);
        Ok(to_copy)
    }

    /// Writes bytes to the mapped page containing `addr`, resolving CoW faults transparently.
    pub fn write_page_bytes(
        &mut self,
        space_id: GenId<AddressSpace>,
        addr: VirtAddr,
        data: &[u8],
    ) -> Result<usize, Errno> {
        let _outcome = self.handle_page_fault(space_id, addr, PageFaultAccess::Write)?;
        let space = self.spaces.get(space_id).ok_or(Errno::Esrch)?;
        let (vma, page_idx) = Self::find_vma_for_addr(space, addr)?;
        let fid = vma
            .frames
            .get(page_idx)
            .copied()
            .flatten()
            .ok_or(Errno::Efault)?;
        let offset = usize::try_from(addr.0.checked_rem(PAGE_SIZE).ok_or(Errno::Einval)?)
            .map_err(|_| Errno::Einval)?;
        let frame = self.frames.get_mut(fid).ok_or(Errno::Efault)?;
        let available = frame.bytes.len().saturating_sub(offset);
        let to_copy = data.len().min(available);
        let dst = frame
            .bytes
            .get_mut(offset..offset.saturating_add(to_copy))
            .ok_or(Errno::Einval)?;
        let src = data.get(..to_copy).ok_or(Errno::Einval)?;
        dst.copy_from_slice(src);
        Ok(to_copy)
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
            match self.alloc_frame(SafeFrame::default()) {
                Ok(fid) => *slot = Some(fid),
                Err(e) => {
                    self.release_frames(allocated_frames);
                    return Err(e);
                }
            }
        }

        let Some(space) = self.spaces.get_mut(space_id) else {
            self.release_frames(allocated_frames);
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
                    cow_mask: 0,
                });
                return Ok(start_addr);
            }
        }

        self.release_frames(allocated_frames);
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
        let _range_end = addr.checked_add(aligned_len).ok_or(Errno::Einval)?;
        let space = self.spaces.get_mut(space_id).ok_or(Errno::Esrch)?;
        for slot in &mut space.vmas {
            let matches = slot
                .as_ref()
                .is_some_and(|v| v.start == addr && v.len == aligned_len);
            if matches {
                if let Some(removed) = slot.take() {
                    self.release_frames(removed.frames);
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
    /// When enabling write access on a VMA with shared frames (`refcount > 1`), those
    /// pages are marked CoW so subsequent writes never mutate sibling address spaces.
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

        // Phase 1: Validate full range coverage before mutating any VMA.
        {
            let space = self.spaces.get(space_id).ok_or(Errno::Esrch)?;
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
        }

        // Snapshot shared frame flags before taking mutable borrow on `self.spaces`.
        let mut shared_mask = [[false; MAX_PAGES_PER_VMA]; MAX_VMAS_PER_PROC];
        if prot.write
            && let Some(space) = self.spaces.get(space_id)
        {
            for (vma_idx, vma_opt) in space.vmas.iter().enumerate() {
                let Some(vma) = vma_opt else {
                    continue;
                };
                let Some(vma_end) = vma.end() else {
                    continue;
                };
                if vma.start.0 >= addr.0 && vma_end.0 <= range_end.0 {
                    for page_idx in 0..vma.page_count {
                        if let Some(fid) = vma.frames.get(page_idx).copied().flatten()
                            && self.frame_refcount(fid).unwrap_or(0) > 1
                            && let Some(row) = shared_mask.get_mut(vma_idx)
                            && let Some(cell) = row.get_mut(page_idx)
                        {
                            *cell = true;
                        }
                    }
                }
            }
        }

        // Phase 2: Commit protection updates (infallible once Phase 1 succeeds).
        let space = self.spaces.get_mut(space_id).ok_or(Errno::Esrch)?;
        for (vma_idx, vma_opt) in space.vmas.iter_mut().enumerate() {
            let Some(vma) = vma_opt else {
                continue;
            };
            let Some(vma_end) = vma.end() else {
                continue;
            };
            if vma.start.0 >= addr.0 && vma_end.0 <= range_end.0 {
                vma.prot = prot;
                if prot.write
                    && let Some(row) = shared_mask.get(vma_idx)
                {
                    for page_idx in 0..vma.page_count {
                        if row.get(page_idx).copied().unwrap_or(false) {
                            vma.set_page_cow(page_idx, true);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn alloc_frame(&mut self, frame: SafeFrame) -> Result<GenId<SafeFrame>, Errno> {
        let fid = self.frames.insert(frame)?;
        let idx = usize::try_from(fid.index()).map_err(|_| {
            let _ = self.frames.remove(fid);
            Errno::Einval
        })?;
        let Some(refcount) = self.frame_refcounts.get_mut(idx) else {
            let _ = self.frames.remove(fid);
            return Err(Errno::Einval);
        };
        *refcount = 1;
        Ok(fid)
    }

    fn retain_frame(&mut self, fid: GenId<SafeFrame>) -> Result<(), Errno> {
        if self.frames.get(fid).is_none() {
            return Err(Errno::Efault);
        }
        let idx = usize::try_from(fid.index()).map_err(|_| Errno::Einval)?;
        let refcount = self.frame_refcounts.get_mut(idx).ok_or(Errno::Einval)?;
        if *refcount == 0 {
            return Err(Errno::Einval);
        }
        *refcount = refcount.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    fn release_frame(&mut self, fid: GenId<SafeFrame>) {
        let Ok(idx) = usize::try_from(fid.index()) else {
            return;
        };
        let Some(refcount) = self.frame_refcounts.get_mut(idx) else {
            return;
        };
        if *refcount == 0 {
            return;
        }
        *refcount = refcount.saturating_sub(1);
        if *refcount == 0 {
            let _ = self.frames.remove(fid);
        }
    }

    fn release_frames(&mut self, frames: [Option<GenId<SafeFrame>>; MAX_PAGES_PER_VMA]) {
        for fid in frames.into_iter().flatten() {
            self.release_frame(fid);
        }
    }

    fn rollback_increments(
        frame_refcounts: &mut [u32; TOTAL_SAFE_PAGES],
        incremented: &[Option<GenId<SafeFrame>>],
    ) {
        for fid in incremented.iter().copied().flatten() {
            if let Ok(idx) = usize::try_from(fid.index())
                && let Some(rc) = frame_refcounts.get_mut(idx)
            {
                *rc = rc.saturating_sub(1);
            }
        }
    }

    fn find_vma_index_for_addr(
        space: &AddressSpace,
        addr: VirtAddr,
    ) -> Result<(usize, &Vma, usize), Errno> {
        for (vma_idx, vma_opt) in space.vmas.iter().enumerate() {
            let Some(vma) = vma_opt else {
                continue;
            };
            let Some(vma_end) = vma.end() else {
                continue;
            };
            if addr.0 >= vma.start.0 && addr.0 < vma_end.0 {
                let delta = addr.0.checked_sub(vma.start.0).ok_or(Errno::Efault)?;
                let page_u64 = delta.checked_div(PAGE_SIZE).ok_or(Errno::Efault)?;
                let page_idx = usize::try_from(page_u64).map_err(|_| Errno::Efault)?;
                if page_idx >= vma.page_count {
                    return Err(Errno::Efault);
                }
                return Ok((vma_idx, vma, page_idx));
            }
        }
        Err(Errno::Efault)
    }

    fn find_vma_for_addr(space: &AddressSpace, addr: VirtAddr) -> Result<(&Vma, usize), Errno> {
        let (_idx, vma, page_idx) = Self::find_vma_index_for_addr(space, addr)?;
        Ok((vma, page_idx))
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
    /// exact `page_count == len / PAGE_SIZE`, unused `cow_mask` bits cleared, exact
    /// per-frame reference count agreement with `frame_refcounts`, and zero leaked frames.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut observed_refs = [0u32; TOTAL_SAFE_PAGES];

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
                    // Unused bits above `page_count` must remain zero.
                    if vma.page_count < MAX_PAGES_PER_VMA && (vma.cow_mask >> vma.page_count) != 0 {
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
                            let Some(count) = observed_refs.get_mut(frame_idx) else {
                                return Err(Errno::Einval);
                            };
                            *count = count.checked_add(1).ok_or(Errno::Einval)?;
                        } else if frame_opt.is_some() {
                            return Err(Errno::Einval);
                        }
                    }
                }
            }
        }

        let mut distinct_referenced: usize = 0;
        for (idx, (&observed, &tracked)) in observed_refs
            .iter()
            .zip(self.frame_refcounts.iter())
            .enumerate()
        {
            if observed != tracked {
                return Err(Errno::Einval);
            }
            if observed > 0 {
                distinct_referenced = distinct_referenced.checked_add(1).ok_or(Errno::Einval)?;
            } else if tracked != 0 {
                let _ = idx;
                return Err(Errno::Einval);
            }
        }

        if distinct_referenced != self.frames.len() {
            return Err(Errno::Einval);
        }

        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::try_from(self.frames.len()).unwrap_or(0));
        for (id, frame) in self.frames.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            let rc = usize::try_from(id.index())
                .ok()
                .and_then(|idx| self.frame_refcounts.get(idx).copied())
                .unwrap_or(0);
            hasher.write_u32(rc);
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
                    vma.cow_mask,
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

    fn vma_prot_at(
        mm: &MemoryManager,
        space_id: GenId<AddressSpace>,
        addr: VirtAddr,
    ) -> Option<ProtFlags> {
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
        let Ok(space) = mm.create_space(Pid(1)) else {
            return;
        };

        let Ok(a1) = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW)
        else {
            return;
        };
        let Ok(a2) = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW)
        else {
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
        let Ok(space) = mm.create_space(Pid(1)) else {
            return;
        };
        let Ok(addr) = mm.sys_mmap_anon(space, VirtAddr(0), PAGE_SIZE, PROT_R) else {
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
        let Ok(space) = mm.create_space(Pid(1)) else {
            return;
        };
        let two_pages = PAGE_SIZE.saturating_mul(2);
        let Ok(a1) = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), two_pages, PROT_RW)
        else {
            return;
        };
        let gap_addr = VirtAddr(DEFAULT_MMAP_BASE.saturating_add(PAGE_SIZE.saturating_mul(4)));
        let Ok(a2) = mm.sys_mmap_anon(space, gap_addr, PAGE_SIZE, PROT_RW) else {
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
            mm.sys_mprotect(
                space,
                near_max,
                two_pages,
                PROT_R,
                MprotectPolicy::EnforceWx
            ),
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
        let Ok(s1) = mm.create_space(Pid(1)) else {
            return;
        };
        let Ok(s2) = mm.create_space(Pid(2)) else {
            return;
        };

        let eight_pages = PAGE_SIZE.saturating_mul(8);
        for _ in 0..15u32 {
            assert!(
                mm.sys_mmap_anon(s1, VirtAddr(0), eight_pages, PROT_RW)
                    .is_ok()
            );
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
    fn verify_invariants_detects_refcount_mismatch_leak_page_count_and_brk_bounds() {
        let mut mm = MemoryManager::new();
        let Ok(space) = mm.create_space(Pid(1)) else {
            return;
        };
        let Ok(a1) = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW)
        else {
            return;
        };
        let Ok(_a2) = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW)
        else {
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
                DEFAULT_BRK_BASE
                    .saturating_add(PAGE_SIZE.saturating_mul(MAX_BRK_PAGES.saturating_add(1))),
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

        // 4. Uncounted alias across two VMAs (observed refcount 2 vs tracked 1)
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
        let Ok(leaked) = mm.frames.insert(SafeFrame::default()) else {
            return;
        };
        assert_eq!(mm.verify_invariants(), Err(Errno::Einval));
        let _ = mm.frames.remove(leaked);
        assert_eq!(mm.verify_invariants(), Ok(()));

        // 7. Stray high bit in cow_mask beyond page_count
        if let Some(vma) = mm
            .spaces
            .get_mut(space)
            .and_then(|sp| sp.vmas.iter_mut().flatten().find(|v| v.start == a1))
        {
            vma.cow_mask = 1u8 << 3;
        }
        assert_eq!(mm.verify_invariants(), Err(Errno::Einval));
        if let Some(vma) = mm
            .spaces
            .get_mut(space)
            .and_then(|sp| sp.vmas.iter_mut().flatten().find(|v| v.start == a1))
        {
            vma.cow_mask = 0;
        }
        assert_eq!(mm.verify_invariants(), Ok(()));
    }

    #[test]
    fn cow_clone_split_promote_and_reclaim() {
        let mut mm = MemoryManager::new();
        let Ok(parent) = mm.create_space(Pid(1)) else {
            return;
        };
        let Ok(addr) = mm.sys_mmap_anon(parent, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW)
        else {
            return;
        };
        assert_eq!(mm.write_page_bytes(parent, addr, b"hello"), Ok(5));
        assert_eq!(mm.used_frames(), 1);
        assert_eq!(mm.page_refcount(parent, addr), Ok(1));

        // Fork-style CoW clone: zero new physical frames allocated, refcount becomes 2.
        let Ok(child) = mm.clone_space_cow(parent, Pid(2)) else {
            return;
        };
        assert_eq!(mm.used_frames(), 1);
        assert_eq!(mm.page_refcount(parent, addr), Ok(2));
        assert_eq!(mm.page_refcount(child, addr), Ok(2));
        assert_eq!(mm.is_page_cow(parent, addr), Ok(true));
        assert_eq!(mm.is_page_cow(child, addr), Ok(true));
        assert_eq!(mm.page_effective_prot(parent, addr), Ok(PROT_R));
        assert_eq!(mm.page_effective_prot(child, addr), Ok(PROT_R));
        assert_eq!(mm.verify_invariants(), Ok(()));

        // Child write triggers CoW split -> new private frame allocated, parent untouched.
        assert_eq!(
            mm.handle_page_fault(child, addr, PageFaultAccess::Write),
            Ok(PageFaultOutcome::CowCopied)
        );
        assert_eq!(mm.used_frames(), 2);
        assert_eq!(mm.page_refcount(parent, addr), Ok(1));
        assert_eq!(mm.page_refcount(child, addr), Ok(1));
        assert_eq!(mm.is_page_cow(child, addr), Ok(false));
        assert_eq!(mm.is_page_cow(parent, addr), Ok(true));
        assert_eq!(mm.write_page_bytes(child, addr, b"world"), Ok(5));

        let mut pbuf = [0u8; 5];
        let mut cbuf = [0u8; 5];
        assert_eq!(mm.read_page_bytes(parent, addr, &mut pbuf), Ok(5));
        assert_eq!(mm.read_page_bytes(child, addr, &mut cbuf), Ok(5));
        assert_eq!(&pbuf, b"hello");
        assert_eq!(&cbuf, b"world");

        // Parent now owns its frame exclusively: write promotes in place without copying.
        assert_eq!(
            mm.handle_page_fault(parent, addr, PageFaultAccess::Write),
            Ok(PageFaultOutcome::CowPromoted)
        );
        assert_eq!(mm.used_frames(), 2);
        assert_eq!(mm.is_page_cow(parent, addr), Ok(false));
        assert_eq!(mm.page_effective_prot(parent, addr), Ok(PROT_RW));

        // Reclaiming both spaces frees all physical frames.
        assert_eq!(mm.destroy_space(child), Ok(()));
        assert_eq!(mm.used_frames(), 1);
        assert_eq!(mm.destroy_space(parent), Ok(()));
        assert_eq!(mm.used_frames(), 0);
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
