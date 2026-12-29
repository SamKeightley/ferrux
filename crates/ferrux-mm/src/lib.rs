#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_abi::ProtFlags;
use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, PAGE_SIZE, Pid, VirtAddr};

pub const MAX_PAGES_PER_VMA: usize = 8;
pub const MAX_VMAS_PER_PROC: usize = 16;
pub const MAX_ADDRESS_SPACES: usize = 16;
pub const TOTAL_SAFE_PAGES: usize = 128;

pub const DEFAULT_BRK_BASE: u64 = 0x0000_4000_0000;
pub const DEFAULT_MMAP_BASE: u64 = 0x0000_7000_0000;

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
            for frame_id in vma.frames.into_iter().flatten() {
                let _ = self.frames.remove(frame_id);
            }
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
            .checked_add(PAGE_SIZE.saturating_mul(8))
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
                    for prev in allocated_frames.into_iter().flatten() {
                        let _ = self.frames.remove(prev);
                    }
                    return Err(e);
                }
            }
        }

        let space = self.spaces.get_mut(space_id).ok_or(Errno::Esrch)?;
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

        for fid in allocated_frames.into_iter().flatten() {
            let _ = self.frames.remove(fid);
        }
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
                    for fid in removed.frames.into_iter().flatten() {
                        let _ = self.frames.remove(fid);
                    }
                }
                return Ok(());
            }
        }
        Err(Errno::Einval)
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

    /// Formal invariant check: verifies every VMA is page-aligned, positive-length, and pairwise disjoint.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for (_id, space) in self.spaces.iter() {
            if space.brk_current.0 < space.brk_base.0 {
                return Err(Errno::Einval);
            }
            for (i, vma_opt) in space.vmas.iter().enumerate() {
                if let Some(vma) = vma_opt {
                    if !vma.start.is_page_aligned()
                        || vma.len == 0
                        || vma.len.checked_rem(PAGE_SIZE) != Some(0)
                    {
                        return Err(Errno::Einval);
                    }
                    for other in space.vmas.iter().skip(i.saturating_add(1)).flatten() {
                        if vma.overlaps(other.start, other.len) {
                            return Err(Errno::Einval);
                        }
                    }
                }
            }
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
