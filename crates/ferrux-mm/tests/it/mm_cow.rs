// SPDX-License-Identifier: GPL-2.0-only

use ferrux_abi::ProtFlags;
use ferrux_mm::{
    DEFAULT_MMAP_BASE, MAX_PAGES_PER_VMA, MemoryManager, MprotectPolicy, PageFaultAccess,
    PageFaultOutcome, TOTAL_SAFE_PAGES,
};
use ferrux_types::{DeterministicHasher, Errno, PAGE_SIZE, Pid, VirtAddr};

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
const PROT_RWX: ProtFlags = ProtFlags {
    read: true,
    write: true,
    exec: true,
};

fn state_hash(mm: &MemoryManager) -> u64 {
    let mut hasher = DeterministicHasher::new();
    mm.hash_state(&mut hasher);
    hasher.finish()
}

fn boxed_mm() -> Box<MemoryManager> {
    Box::default()
}

#[test]
fn cow_multipage_partial_split_keeps_untouched_pages_shared() {
    let mut mm = boxed_mm();
    let Ok(parent) = mm.create_space(Pid(1)) else {
        return;
    };
    let two_pages = PAGE_SIZE.saturating_mul(2);
    let Ok(base) = mm.sys_mmap_anon(parent, VirtAddr(DEFAULT_MMAP_BASE), two_pages, PROT_RW) else {
        return;
    };
    let second = VirtAddr(base.0.saturating_add(PAGE_SIZE));

    assert_eq!(mm.write_page_bytes(parent, base, b"page0"), Ok(5));
    assert_eq!(mm.write_page_bytes(parent, second, b"page1"), Ok(5));
    assert_eq!(mm.used_frames(), 2);

    let Ok(child) = mm.clone_space_cow(parent, Pid(2)) else {
        return;
    };
    assert_eq!(mm.used_frames(), 2);
    assert_eq!(mm.page_refcount(parent, base), Ok(2));
    assert_eq!(mm.page_refcount(parent, second), Ok(2));
    assert_eq!(mm.verify_invariants(), Ok(()));

    // Only write to page 0 in child: page 1 must remain shared and CoW-protected.
    assert_eq!(
        mm.handle_page_fault(child, base, PageFaultAccess::Write),
        Ok(PageFaultOutcome::CowCopied)
    );
    assert_eq!(mm.used_frames(), 3);
    assert_eq!(mm.page_refcount(parent, base), Ok(1));
    assert_eq!(mm.page_refcount(child, base), Ok(1));
    assert_eq!(mm.page_refcount(parent, second), Ok(2));
    assert_eq!(mm.page_refcount(child, second), Ok(2));
    assert_eq!(mm.is_page_cow(child, base), Ok(false));
    assert_eq!(mm.is_page_cow(child, second), Ok(true));
    assert_eq!(mm.is_page_cow(parent, second), Ok(true));

    assert_eq!(mm.write_page_bytes(child, base, b"child"), Ok(5));
    let mut p0 = [0u8; 5];
    let mut p1 = [0u8; 5];
    let mut c0 = [0u8; 5];
    let mut c1 = [0u8; 5];
    assert_eq!(mm.read_page_bytes(parent, base, &mut p0), Ok(5));
    assert_eq!(mm.read_page_bytes(parent, second, &mut p1), Ok(5));
    assert_eq!(mm.read_page_bytes(child, base, &mut c0), Ok(5));
    assert_eq!(mm.read_page_bytes(child, second, &mut c1), Ok(5));
    assert_eq!(&p0, b"page0");
    assert_eq!(&p1, b"page1");
    assert_eq!(&c0, b"child");
    assert_eq!(&c1, b"page1");
    assert_eq!(mm.verify_invariants(), Ok(()));
}

#[test]
fn cow_three_way_refcount_chain_and_reclamation() {
    let mut mm = boxed_mm();
    let Ok(p) = mm.create_space(Pid(1)) else {
        return;
    };
    let Ok(addr) = mm.sys_mmap_anon(p, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW) else {
        return;
    };
    assert_eq!(mm.write_page_bytes(p, addr, b"init"), Ok(4));

    let Ok(c) = mm.clone_space_cow(p, Pid(2)) else {
        return;
    };
    let Ok(gc) = mm.clone_space_cow(c, Pid(3)) else {
        return;
    };
    assert_eq!(mm.used_frames(), 1);
    assert_eq!(mm.page_refcount(p, addr), Ok(3));
    assert_eq!(mm.page_refcount(c, addr), Ok(3));
    assert_eq!(mm.page_refcount(gc, addr), Ok(3));

    // Grandchild splits away -> refcount drops 3 -> 2 for parent/child.
    assert_eq!(
        mm.handle_page_fault(gc, addr, PageFaultAccess::Write),
        Ok(PageFaultOutcome::CowCopied)
    );
    assert_eq!(mm.used_frames(), 2);
    assert_eq!(mm.page_refcount(p, addr), Ok(2));
    assert_eq!(mm.page_refcount(c, addr), Ok(2));
    assert_eq!(mm.page_refcount(gc, addr), Ok(1));
    assert_eq!(mm.write_page_bytes(gc, addr, b"grch"), Ok(4));

    // Destroying child drops refcount 2 -> 1 for parent; parent promotes on write with zero copy.
    assert_eq!(mm.destroy_space(c), Ok(()));
    assert_eq!(mm.used_frames(), 2);
    assert_eq!(mm.page_refcount(p, addr), Ok(1));
    assert_eq!(
        mm.handle_page_fault(p, addr, PageFaultAccess::Write),
        Ok(PageFaultOutcome::CowPromoted)
    );
    assert_eq!(mm.used_frames(), 2);
    assert_eq!(mm.write_page_bytes(p, addr, b"prnt"), Ok(4));

    // Repeated write after promotion resolves directly.
    assert_eq!(
        mm.handle_page_fault(p, addr, PageFaultAccess::Write),
        Ok(PageFaultOutcome::Resolved)
    );

    let mut pbuf = [0u8; 4];
    let mut gbuf = [0u8; 4];
    assert_eq!(mm.read_page_bytes(p, addr, &mut pbuf), Ok(4));
    assert_eq!(mm.read_page_bytes(gc, addr, &mut gbuf), Ok(4));
    assert_eq!(&pbuf, b"prnt");
    assert_eq!(&gbuf, b"grch");

    assert_eq!(mm.destroy_space(gc), Ok(()));
    assert_eq!(mm.used_frames(), 1);
    assert_eq!(mm.destroy_space(p), Ok(()));
    assert_eq!(mm.used_frames(), 0);
    assert_eq!(mm.verify_invariants(), Ok(()));
}

#[test]
fn mprotect_transitions_on_shared_cow_pages() {
    let mut mm = boxed_mm();
    let Ok(parent) = mm.create_space(Pid(1)) else {
        return;
    };
    let Ok(ro_addr) = mm.sys_mmap_anon(parent, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_R)
    else {
        return;
    };

    // Clone read-only shared page (refcount = 2, not yet CoW).
    let Ok(child) = mm.clone_space_cow(parent, Pid(2)) else {
        return;
    };
    assert_eq!(mm.page_refcount(parent, ro_addr), Ok(2));
    assert_eq!(mm.is_page_cow(child, ro_addr), Ok(false));

    // Write fault on read-only VMA returns EACCES without splitting.
    assert_eq!(
        mm.handle_page_fault(child, ro_addr, PageFaultAccess::Write),
        Err(Errno::Eacces)
    );
    assert_eq!(mm.used_frames(), 1);

    // EnforceWx must reject RWX on shared VMA atomically.
    assert_eq!(
        mm.sys_mprotect(
            child,
            ro_addr,
            PAGE_SIZE,
            PROT_RWX,
            MprotectPolicy::EnforceWx
        ),
        Err(Errno::Eacces)
    );
    assert_eq!(mm.page_effective_prot(child, ro_addr), Ok(PROT_R));

    // Upgrading shared read-only VMA to RW must mark it CoW so parent stays isolated.
    assert_eq!(
        mm.sys_mprotect(
            child,
            ro_addr,
            PAGE_SIZE,
            PROT_RW,
            MprotectPolicy::EnforceWx
        ),
        Ok(())
    );
    assert_eq!(mm.is_page_cow(child, ro_addr), Ok(true));
    assert_eq!(mm.page_effective_prot(child, ro_addr), Ok(PROT_R));
    assert_eq!(
        mm.handle_page_fault(child, ro_addr, PageFaultAccess::Write),
        Ok(PageFaultOutcome::CowCopied)
    );
    assert_eq!(mm.used_frames(), 2);
    assert_eq!(mm.write_page_bytes(child, ro_addr, b"X"), Ok(1));

    let mut pbuf = [0u8; 1];
    assert_eq!(mm.read_page_bytes(parent, ro_addr, &mut pbuf), Ok(1));
    assert_eq!(&pbuf, &[0]);

    // Downgrading child back to PROT_R blocks subsequent writes with EACCES.
    assert_eq!(
        mm.sys_mprotect(child, ro_addr, PAGE_SIZE, PROT_R, MprotectPolicy::EnforceWx),
        Ok(())
    );
    assert_eq!(
        mm.handle_page_fault(child, ro_addr, PageFaultAccess::Write),
        Err(Errno::Eacces)
    );
    assert_eq!(mm.verify_invariants(), Ok(()));
}

#[test]
fn cow_fault_enomem_is_atomic_when_frame_pool_full() {
    let mut mm = boxed_mm();
    let Ok(parent) = mm.create_space(Pid(1)) else {
        return;
    };
    let max_vma_bytes = PAGE_SIZE.saturating_mul(u64::try_from(MAX_PAGES_PER_VMA).unwrap_or(0));
    let full_vmas = TOTAL_SAFE_PAGES.checked_div(MAX_PAGES_PER_VMA).unwrap_or(0);
    let mut first_addr = None;
    for _ in 0..full_vmas {
        let Ok(a) = mm.sys_mmap_anon(parent, VirtAddr(DEFAULT_MMAP_BASE), max_vma_bytes, PROT_RW)
        else {
            return;
        };
        if first_addr.is_none() {
            first_addr = Some(a);
        }
    }
    let Some(target) = first_addr else {
        return;
    };
    assert_eq!(mm.used_frames(), TOTAL_SAFE_PAGES);

    let Ok(child) = mm.clone_space_cow(parent, Pid(2)) else {
        return;
    };
    let before = state_hash(&mm);
    assert_eq!(
        mm.handle_page_fault(child, target, PageFaultAccess::Write),
        Err(Errno::Enomem)
    );
    assert_eq!(state_hash(&mm), before);
    assert_eq!(mm.is_page_cow(child, target), Ok(true));
    assert_eq!(mm.page_refcount(child, target), Ok(2));
    assert_eq!(mm.verify_invariants(), Ok(()));
}

#[test]
fn munmap_rejects_address_plus_len_overflow() {
    let mut mm = boxed_mm();
    let Ok(space) = mm.create_space(Pid(1)) else {
        return;
    };
    let near_max = VirtAddr(!0xFFF);
    assert_eq!(
        mm.sys_munmap(space, near_max, PAGE_SIZE.saturating_mul(2)),
        Err(Errno::Einval)
    );
    assert_eq!(mm.verify_invariants(), Ok(()));
}

#[test]
fn cow_sequence_hash_is_deterministic() {
    let run = || {
        let mut mm = boxed_mm();
        let Ok(p) = mm.create_space(Pid(1)) else {
            return 0;
        };
        let Ok(addr) = mm.sys_mmap_anon(p, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW) else {
            return 0;
        };
        let _ = mm.write_page_bytes(p, addr, b"ferrux");
        let Ok(c) = mm.clone_space_cow(p, Pid(2)) else {
            return 0;
        };
        let _ = mm.handle_page_fault(c, addr, PageFaultAccess::Write);
        let _ = mm.write_page_bytes(c, addr, b"cow!!!");
        let _ = mm.destroy_space(p);
        state_hash(&mm)
    };
    let h1 = run();
    let h2 = run();
    assert_ne!(h1, 0);
    assert_eq!(h1, h2);
}
