use ferrux_abi::ProtFlags;
use ferrux_types::{Errno, GenId, PAGE_SIZE, VirtAddr};

use crate::{
    AddressSpace, MAX_PAGES_PER_VMA, MAX_VMAS_PER_PROC, MemoryManager, MprotectPolicy, SafeFrame,
    Vma,
};

impl Vma {
    pub(crate) fn slice_pages(
        &self,
        start_page: usize,
        count: usize,
        prot: ProtFlags,
    ) -> Result<Self, Errno> {
        if count == 0
            || start_page
                .checked_add(count)
                .is_none_or(|end| end > self.page_count)
        {
            return Err(Errno::Einval);
        }
        let byte_off = u64::try_from(start_page)
            .ok()
            .and_then(|p| p.checked_mul(PAGE_SIZE))
            .ok_or(Errno::Einval)?;
        let new_start = self.start.checked_add(byte_off).ok_or(Errno::Einval)?;
        let new_len = u64::try_from(count)
            .ok()
            .and_then(|p| p.checked_mul(PAGE_SIZE))
            .ok_or(Errno::Einval)?;

        let mut frames = [None; MAX_PAGES_PER_VMA];
        let mut cow_mask = 0u8;
        for i in 0..count {
            let src_idx = start_page.checked_add(i).ok_or(Errno::Einval)?;
            let fid = self.frames.get(src_idx).copied().flatten();
            if let Some(dst) = frames.get_mut(i) {
                *dst = fid;
            }
            if self.is_page_cow(src_idx) {
                cow_mask |= 1u8 << i;
            }
        }
        Ok(Self {
            start: new_start,
            len: new_len,
            prot,
            frames,
            page_count: count,
            cow_mask,
        })
    }
}

fn page_delta(hi: u64, lo: u64) -> Result<usize, Errno> {
    let diff = hi.checked_sub(lo).ok_or(Errno::Einval)?;
    let pages = diff.checked_div(PAGE_SIZE).ok_or(Errno::Einval)?;
    usize::try_from(pages).map_err(|_| Errno::Einval)
}

fn insert_vma_slot(vmas: &mut [Option<Vma>; MAX_VMAS_PER_PROC], vma: Vma) -> Result<(), Errno> {
    for slot in vmas.iter_mut() {
        if slot.is_none() {
            *slot = Some(vma);
            return Ok(());
        }
    }
    Err(Errno::Enomem)
}

pub(crate) fn sys_munmap_impl(
    mm: &mut MemoryManager,
    space_id: GenId<AddressSpace>,
    addr: VirtAddr,
    len: u64,
) -> Result<(), Errno> {
    if !addr.is_page_aligned() || len == 0 {
        return Err(Errno::Einval);
    }
    let aligned_len = VirtAddr(len).align_up_page().ok_or(Errno::Einval)?.0;
    let range_end = addr.checked_add(aligned_len).ok_or(Errno::Einval)?;
    if range_end.0 > VirtAddr::USER_CANONICAL_MAX {
        return Err(Errno::Einval);
    }

    let mut overlapping = [false; MAX_VMAS_PER_PROC];
    let mut full_removals = [false; MAX_VMAS_PER_PROC];
    let mut free_slots: usize = 0;
    let mut full_count: usize = 0;
    let mut middle_splits: usize = 0;

    {
        let space = mm.spaces.get(space_id).ok_or(Errno::Esrch)?;
        for (idx, slot) in space.vmas.iter().enumerate() {
            let Some(vma) = slot else {
                free_slots = free_slots.saturating_add(1);
                continue;
            };
            if !vma.overlaps(addr, aligned_len) {
                continue;
            }
            if let Some(flag) = overlapping.get_mut(idx) {
                *flag = true;
            }
            let v_end = vma.end().ok_or(Errno::Einval)?;
            if vma.start.0 >= addr.0 && v_end.0 <= range_end.0 {
                if let Some(flag) = full_removals.get_mut(idx) {
                    *flag = true;
                }
                full_count = full_count.saturating_add(1);
            } else if vma.start.0 < addr.0 && v_end.0 > range_end.0 {
                middle_splits = middle_splits.saturating_add(1);
            }
        }
    }

    if free_slots.saturating_add(full_count) < middle_splits {
        return Err(Errno::Enomem);
    }

    let mut to_release: [Option<GenId<SafeFrame>>; MAX_VMAS_PER_PROC * MAX_PAGES_PER_VMA] =
        [None; MAX_VMAS_PER_PROC * MAX_PAGES_PER_VMA];
    let mut release_len: usize = 0;

    {
        let space = mm.spaces.get_mut(space_id).ok_or(Errno::Esrch)?;

        // Pass 1: Remove fully covered VMAs first so their slots are free for middle splits.
        for (idx, is_full) in full_removals.iter().enumerate() {
            if !*is_full {
                continue;
            }
            if let Some(removed) = space.vmas.get_mut(idx).and_then(Option::take) {
                for fid in removed
                    .frames
                    .into_iter()
                    .take(removed.page_count)
                    .flatten()
                {
                    if let Some(dst) = to_release.get_mut(release_len) {
                        *dst = Some(fid);
                        release_len = release_len.saturating_add(1);
                    }
                }
            }
        }

        // Pass 2: Trim or split partially overlapping VMAs.
        for idx in 0..MAX_VMAS_PER_PROC {
            let is_ov = overlapping.get(idx).copied().unwrap_or(false);
            let is_full = full_removals.get(idx).copied().unwrap_or(false);
            if !is_ov || is_full {
                continue;
            }
            let Some(vma) = space.vmas.get_mut(idx).and_then(Option::take) else {
                continue;
            };
            let v_end = vma.end().ok_or(Errno::Einval)?;
            let ov_start = vma.start.0.max(addr.0);
            let ov_end = v_end.0.min(range_end.0);

            let left_pages = page_delta(ov_start, vma.start.0)?;
            let unmap_pages = page_delta(ov_end, ov_start)?;
            let right_start = left_pages.checked_add(unmap_pages).ok_or(Errno::Einval)?;
            let right_pages = vma
                .page_count
                .checked_sub(right_start)
                .ok_or(Errno::Einval)?;

            for p in left_pages..right_start {
                if let Some(fid) = vma.frames.get(p).copied().flatten()
                    && let Some(dst) = to_release.get_mut(release_len)
                {
                    *dst = Some(fid);
                    release_len = release_len.saturating_add(1);
                }
            }

            if left_pages > 0 && right_pages > 0 {
                let left = vma.slice_pages(0, left_pages, vma.prot)?;
                let right = vma.slice_pages(right_start, right_pages, vma.prot)?;
                if let Some(slot) = space.vmas.get_mut(idx) {
                    *slot = Some(left);
                }
                insert_vma_slot(&mut space.vmas, right)?;
            } else if left_pages > 0 {
                let left = vma.slice_pages(0, left_pages, vma.prot)?;
                if let Some(slot) = space.vmas.get_mut(idx) {
                    *slot = Some(left);
                }
            } else if right_pages > 0 {
                let right = vma.slice_pages(right_start, right_pages, vma.prot)?;
                if let Some(slot) = space.vmas.get_mut(idx) {
                    *slot = Some(right);
                }
            }
        }
    }

    for fid in to_release.iter().take(release_len).copied().flatten() {
        mm.release_frame(fid);
    }

    Ok(())
}

pub(crate) fn sys_mprotect_impl(
    mm: &mut MemoryManager,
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
    if range_end.0 > VirtAddr::USER_CANONICAL_MAX {
        return Err(Errno::Einval);
    }
    if matches!(policy, MprotectPolicy::EnforceWx) && prot.write && prot.exec {
        return Err(Errno::Eacces);
    }

    let mut overlapping = [false; MAX_VMAS_PER_PROC];
    let mut shared_mask = [[false; MAX_PAGES_PER_VMA]; MAX_VMAS_PER_PROC];

    // Phase 1: Validate full contiguous coverage and VMA slot capacity before mutating.
    {
        let space = mm.spaces.get(space_id).ok_or(Errno::Esrch)?;
        let mut covered_bytes: u64 = 0;
        let mut free_slots: usize = 0;
        let mut extra_slots: usize = 0;

        for (vma_idx, vma_opt) in space.vmas.iter().enumerate() {
            let Some(vma) = vma_opt else {
                free_slots = free_slots.saturating_add(1);
                continue;
            };
            if !vma.overlaps(addr, aligned_len) {
                continue;
            }
            if let Some(flag) = overlapping.get_mut(vma_idx) {
                *flag = true;
            }
            let v_end = vma.end().ok_or(Errno::Einval)?;
            let ov_start = vma.start.0.max(addr.0);
            let ov_end = v_end.0.min(range_end.0);
            let ov_len = ov_end.checked_sub(ov_start).ok_or(Errno::Einval)?;
            covered_bytes = covered_bytes.checked_add(ov_len).ok_or(Errno::Einval)?;

            if vma.start.0 < addr.0 {
                extra_slots = extra_slots.saturating_add(1);
            }
            if v_end.0 > range_end.0 {
                extra_slots = extra_slots.saturating_add(1);
            }

            if prot.write {
                for page_idx in 0..vma.page_count {
                    if let Some(fid) = vma.frames.get(page_idx).copied().flatten()
                        && mm.frame_refcount(fid).unwrap_or(0) > 1
                        && let Some(row) = shared_mask.get_mut(vma_idx)
                        && let Some(cell) = row.get_mut(page_idx)
                    {
                        *cell = true;
                    }
                }
            }
        }

        if covered_bytes != aligned_len || free_slots < extra_slots {
            return Err(Errno::Enomem);
        }
    }

    // Phase 2: Commit protection updates and splits atomically.
    let space = mm.spaces.get_mut(space_id).ok_or(Errno::Esrch)?;
    for vma_idx in 0..MAX_VMAS_PER_PROC {
        if !overlapping.get(vma_idx).copied().unwrap_or(false) {
            continue;
        }
        let Some(vma) = space.vmas.get_mut(vma_idx).and_then(Option::take) else {
            continue;
        };
        let v_end = vma.end().ok_or(Errno::Einval)?;
        let ov_start = vma.start.0.max(addr.0);
        let ov_end = v_end.0.min(range_end.0);

        let left_pages = page_delta(ov_start, vma.start.0)?;
        let mid_pages = page_delta(ov_end, ov_start)?;
        let right_start = left_pages.checked_add(mid_pages).ok_or(Errno::Einval)?;
        let right_pages = vma
            .page_count
            .checked_sub(right_start)
            .ok_or(Errno::Einval)?;

        let mut mid = vma.slice_pages(left_pages, mid_pages, prot)?;
        if prot.write
            && let Some(row) = shared_mask.get(vma_idx)
        {
            for i in 0..mid_pages {
                let src_idx = left_pages.checked_add(i).ok_or(Errno::Einval)?;
                if row.get(src_idx).copied().unwrap_or(false) {
                    mid.set_page_cow(i, true);
                }
            }
        }

        if let Some(slot) = space.vmas.get_mut(vma_idx) {
            *slot = Some(mid);
        }
        if left_pages > 0 {
            let left = vma.slice_pages(0, left_pages, vma.prot)?;
            insert_vma_slot(&mut space.vmas, left)?;
        }
        if right_pages > 0 {
            let right = vma.slice_pages(right_start, right_pages, vma.prot)?;
            insert_vma_slot(&mut space.vmas, right)?;
        }
    }

    Ok(())
}
