use ferrux_abi::ProtFlags;
use ferrux_mm::{
    DEFAULT_BRK_BASE, DEFAULT_MMAP_BASE, MAX_ADDRESS_SPACES, MAX_BRK_PAGES, MAX_PAGES_PER_VMA,
    MAX_VMAS_PER_PROC, MemoryManager, MprotectPolicy, TOTAL_SAFE_PAGES,
};
use ferrux_types::{DeterministicHasher, Errno, PAGE_SIZE, Pid, VirtAddr};

const PROT_NONE: ProtFlags = ProtFlags {
    read: false,
    write: false,
    exec: false,
};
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
const PROT_WX: ProtFlags = ProtFlags {
    read: false,
    write: true,
    exec: true,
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

fn check_invariants(mm: &MemoryManager) {
    assert_eq!(mm.verify_invariants(), Ok(()));
}

fn pages(count: u64) -> u64 {
    PAGE_SIZE.saturating_mul(count)
}

fn boxed_mm() -> Box<MemoryManager> {
    Box::default()
}

fn next_xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn vma_fragmentation_checkerboard_and_lowest_gap_reuse() {
    let mut mm = boxed_mm();
    let space_res = mm.create_space(Pid(1));
    assert!(space_res.is_ok());
    let Ok(space) = space_res else {
        return;
    };
    check_invariants(&mm);

    let mut mapped: [Option<VirtAddr>; MAX_VMAS_PER_PROC] = [None; MAX_VMAS_PER_PROC];
    for (idx, slot) in mapped.iter_mut().enumerate() {
        let addr_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW);
        assert!(addr_res.is_ok());
        let Ok(addr) = addr_res else {
            return;
        };
        let expected =
            VirtAddr(DEFAULT_MMAP_BASE.saturating_add(pages(u64::try_from(idx).unwrap_or(0))));
        assert_eq!(addr, expected);
        *slot = Some(addr);
        check_invariants(&mm);
    }

    let before_full = state_hash(&mm);
    assert_eq!(
        mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RW),
        Err(Errno::Enomem)
    );
    assert_eq!(state_hash(&mm), before_full);
    check_invariants(&mm);

    // Unmap alternating (even) VMAs to form checkerboard holes.
    for (idx, slot) in mapped.iter().enumerate() {
        if idx.checked_rem(2) == Some(0) {
            assert!(slot.is_some());
            let Some(addr) = *slot else {
                return;
            };
            assert_eq!(mm.sys_munmap(space, addr, PAGE_SIZE), Ok(()));
            check_invariants(&mm);
        }
    }

    // Re-allocating single pages must deterministically fill the freed lowest gaps.
    for idx in 0..MAX_VMAS_PER_PROC {
        if idx.checked_rem(2) == Some(0) {
            let expected_opt = mapped.get(idx).copied().flatten();
            assert!(expected_opt.is_some());
            let Some(expected) = expected_opt else {
                return;
            };
            let reused_res =
                mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_R);
            assert!(reused_res.is_ok());
            let Ok(reused) = reused_res else {
                return;
            };
            assert_eq!(reused, expected);
            check_invariants(&mm);
        }
    }

    // Unmap everything and verify full cleanup.
    for addr in mapped.into_iter().flatten() {
        assert_eq!(mm.sys_munmap(space, addr, PAGE_SIZE), Ok(()));
        check_invariants(&mm);
    }
    assert_eq!(mm.destroy_space(space), Ok(()));
    check_invariants(&mm);
}

#[test]
fn vma_mixed_size_fragmentation_and_invalid_munmap_atomicity() {
    let mut mm = boxed_mm();
    let space_res = mm.create_space(Pid(2));
    assert!(space_res.is_ok());
    let Ok(space) = space_res else {
        return;
    };
    check_invariants(&mm);

    let a1_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(1), PROT_RW);
    assert!(a1_res.is_ok());
    let Ok(a1) = a1_res else {
        return;
    };
    check_invariants(&mm);
    let a2_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(2), PROT_RW);
    assert!(a2_res.is_ok());
    let Ok(a2) = a2_res else {
        return;
    };
    check_invariants(&mm);
    let a3_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(1), PROT_RW);
    assert!(a3_res.is_ok());
    let Ok(a3) = a3_res else {
        return;
    };
    check_invariants(&mm);
    let a4_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(2), PROT_RW);
    assert!(a4_res.is_ok());
    let Ok(a4) = a4_res else {
        return;
    };
    check_invariants(&mm);

    // Free a1 (1 page) and a3 (1 page), leaving 2-page blocks in between.
    assert_eq!(mm.sys_munmap(space, a1, pages(1)), Ok(()));
    check_invariants(&mm);
    assert_eq!(mm.sys_munmap(space, a3, pages(1)), Ok(()));
    check_invariants(&mm);

    // A 4-page mapping cannot fit in either 1-page hole and must land beyond a4 without overlap.
    let big_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(4), PROT_R);
    assert!(big_res.is_ok());
    let Ok(big) = big_res else {
        return;
    };
    let a4_end = a4.0.saturating_add(pages(2));
    assert!(big.0 >= a4_end);
    check_invariants(&mm);

    // Invalid munmap calls must return Errno::Einval and leave state untouched.
    let snapshot = state_hash(&mm);
    assert_eq!(
        mm.sys_munmap(space, VirtAddr(a2.0.saturating_add(1)), pages(2)),
        Err(Errno::Einval)
    );
    assert_eq!(mm.sys_munmap(space, a2, 0), Err(Errno::Einval));
    assert_eq!(mm.sys_munmap(space, a2, pages(1)), Err(Errno::Einval));
    assert_eq!(mm.sys_munmap(space, a1, pages(1)), Err(Errno::Einval));
    assert_eq!(mm.sys_munmap(space, big, u64::MAX), Err(Errno::Einval));
    assert_eq!(state_hash(&mm), snapshot);
    check_invariants(&mm);

    // Multi-round churn reusing holes for 1-page allocations.
    for _round in 0..4u32 {
        let h1_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(1), PROT_RW);
        assert!(h1_res.is_ok());
        let Ok(h1) = h1_res else {
            return;
        };
        check_invariants(&mm);
        let h2_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(1), PROT_RW);
        assert!(h2_res.is_ok());
        let Ok(h2) = h2_res else {
            return;
        };
        check_invariants(&mm);
        assert_eq!(h1, a1);
        assert_eq!(h2, a3);
        assert_eq!(mm.sys_munmap(space, h1, pages(1)), Ok(()));
        check_invariants(&mm);
        assert_eq!(mm.sys_munmap(space, h2, pages(1)), Ok(()));
        check_invariants(&mm);
    }

    assert_eq!(mm.sys_munmap(space, a2, pages(2)), Ok(()));
    check_invariants(&mm);
    assert_eq!(mm.sys_munmap(space, a4, pages(2)), Ok(()));
    check_invariants(&mm);
    assert_eq!(mm.sys_munmap(space, big, pages(4)), Ok(()));
    check_invariants(&mm);
}

#[test]
fn vma_non_aligned_lengths_and_hint_fallback() {
    let mut mm = boxed_mm();
    let space_res = mm.create_space(Pid(3));
    assert!(space_res.is_ok());
    let Ok(space) = space_res else {
        return;
    };
    check_invariants(&mm);

    // Zero length and oversized length must fail atomically.
    let before = state_hash(&mm);
    assert_eq!(
        mm.sys_mmap_anon(space, VirtAddr(0), 0, PROT_RW),
        Err(Errno::Einval)
    );
    assert_eq!(
        mm.sys_mmap_anon(
            space,
            VirtAddr(0),
            pages(
                u64::try_from(MAX_PAGES_PER_VMA)
                    .unwrap_or(0)
                    .saturating_add(1)
            ),
            PROT_RW
        ),
        Err(Errno::Enomem)
    );
    assert_eq!(
        mm.sys_mmap_anon(space, VirtAddr(0), u64::MAX, PROT_RW),
        Err(Errno::Einval)
    );
    assert_eq!(state_hash(&mm), before);
    check_invariants(&mm);

    // Hints below DEFAULT_MMAP_BASE or unaligned fall back to DEFAULT_MMAP_BASE.
    let p1_res = mm.sys_mmap_anon(space, VirtAddr(0x1000), 1, PROT_RW);
    assert!(p1_res.is_ok());
    let Ok(p1) = p1_res else {
        return;
    };
    assert_eq!(p1, VirtAddr(DEFAULT_MMAP_BASE));
    check_invariants(&mm);

    let p2_res = mm.sys_mmap_anon(
        space,
        VirtAddr(DEFAULT_MMAP_BASE.saturating_add(123)),
        PAGE_SIZE.saturating_add(1),
        PROT_RW,
    );
    assert!(p2_res.is_ok());
    let Ok(p2) = p2_res else {
        return;
    };
    assert_eq!(p2, VirtAddr(DEFAULT_MMAP_BASE.saturating_add(pages(2))));
    check_invariants(&mm);

    // Aligned hint above DEFAULT_MMAP_BASE is honored directly.
    let max_pages_u64 = u64::try_from(MAX_PAGES_PER_VMA).unwrap_or(0);
    let high_hint = VirtAddr(DEFAULT_MMAP_BASE.saturating_add(pages(32)));
    let p3_res = mm.sys_mmap_anon(space, high_hint, pages(max_pages_u64), PROT_RX);
    assert!(p3_res.is_ok());
    let Ok(p3) = p3_res else {
        return;
    };
    assert_eq!(p3, high_hint);
    check_invariants(&mm);

    assert_eq!(mm.sys_munmap(space, p1, pages(1)), Ok(()));
    check_invariants(&mm);
    assert_eq!(mm.sys_munmap(space, p2, pages(2)), Ok(()));
    check_invariants(&mm);
    assert_eq!(mm.sys_munmap(space, p3, pages(max_pages_u64)), Ok(()));
    check_invariants(&mm);
}

#[test]
fn brk_growth_shrink_and_boundary_clamping() {
    let mut mm = boxed_mm();
    let space_res = mm.create_space(Pid(4));
    assert!(space_res.is_ok());
    let Ok(space) = space_res else {
        return;
    };
    check_invariants(&mm);

    let max_brk = VirtAddr(DEFAULT_BRK_BASE.saturating_add(pages(MAX_BRK_PAGES)));
    assert_eq!(mm.sys_brk(space, None), Ok(VirtAddr(DEFAULT_BRK_BASE)));
    check_invariants(&mm);

    // Step upward page-by-page to MAX_BRK_PAGES.
    for step in 1..=MAX_BRK_PAGES {
        let target = VirtAddr(DEFAULT_BRK_BASE.saturating_add(pages(step)));
        assert_eq!(mm.sys_brk(space, Some(target)), Ok(target));
        assert_eq!(mm.sys_brk(space, None), Ok(target));
        check_invariants(&mm);
    }

    // Attempts above max_brk must return unchanged current brk without mutating state.
    let at_max_hash = state_hash(&mm);
    assert_eq!(
        mm.sys_brk(space, Some(VirtAddr(max_brk.0.saturating_add(1)))),
        Ok(max_brk)
    );
    assert_eq!(
        mm.sys_brk(space, Some(VirtAddr(max_brk.0.saturating_add(PAGE_SIZE)))),
        Ok(max_brk)
    );
    assert_eq!(mm.sys_brk(space, Some(VirtAddr(u64::MAX))), Ok(max_brk));
    assert_eq!(state_hash(&mm), at_max_hash);
    check_invariants(&mm);

    // Shrink with sub-page precision down to brk_base.
    let mid = VirtAddr(DEFAULT_BRK_BASE.saturating_add(PAGE_SIZE.saturating_add(512)));
    assert_eq!(mm.sys_brk(space, Some(mid)), Ok(mid));
    check_invariants(&mm);

    // Attempts below brk_base must return unchanged current brk without mutating state.
    let mid_hash = state_hash(&mm);
    assert_eq!(mm.sys_brk(space, Some(VirtAddr(0))), Ok(mid));
    assert_eq!(
        mm.sys_brk(space, Some(VirtAddr(DEFAULT_BRK_BASE.saturating_sub(1)))),
        Ok(mid)
    );
    assert_eq!(state_hash(&mm), mid_hash);
    check_invariants(&mm);

    assert_eq!(
        mm.sys_brk(space, Some(VirtAddr(DEFAULT_BRK_BASE))),
        Ok(VirtAddr(DEFAULT_BRK_BASE))
    );
    check_invariants(&mm);
}

#[test]
fn brk_isolation_and_stale_space_rejection() {
    let mut mm = boxed_mm();
    let s1_res = mm.create_space(Pid(10));
    assert!(s1_res.is_ok());
    let Ok(s1) = s1_res else {
        return;
    };
    let s2_res = mm.create_space(Pid(11));
    assert!(s2_res.is_ok());
    let Ok(s2) = s2_res else {
        return;
    };
    check_invariants(&mm);

    let s1_brk = VirtAddr(DEFAULT_BRK_BASE.saturating_add(pages(5)));
    let s2_brk = VirtAddr(DEFAULT_BRK_BASE.saturating_add(pages(2)));
    assert_eq!(mm.sys_brk(s1, Some(s1_brk)), Ok(s1_brk));
    assert_eq!(mm.sys_brk(s2, Some(s2_brk)), Ok(s2_brk));
    check_invariants(&mm);

    // Changing owner and destroying s1 must not disturb s2.
    assert_eq!(mm.set_space_owner(s1, Pid(42)), Ok(()));
    check_invariants(&mm);
    assert_eq!(mm.destroy_space(s1), Ok(()));
    check_invariants(&mm);

    let after_destroy = state_hash(&mm);
    assert_eq!(mm.sys_brk(s1, None), Err(Errno::Esrch));
    assert_eq!(mm.sys_brk(s1, Some(s1_brk)), Err(Errno::Esrch));
    assert_eq!(mm.set_space_owner(s1, Pid(99)), Err(Errno::Esrch));
    assert_eq!(mm.destroy_space(s1), Err(Errno::Esrch));
    assert_eq!(
        mm.sys_mmap_anon(s1, VirtAddr(0), PAGE_SIZE, PROT_RW),
        Err(Errno::Esrch)
    );
    assert_eq!(
        mm.sys_munmap(s1, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE),
        Err(Errno::Esrch)
    );
    assert_eq!(
        mm.sys_mprotect(
            s1,
            VirtAddr(DEFAULT_MMAP_BASE),
            PAGE_SIZE,
            PROT_R,
            MprotectPolicy::EnforceWx,
        ),
        Err(Errno::Esrch)
    );
    assert_eq!(state_hash(&mm), after_destroy);
    assert_eq!(mm.sys_brk(s2, None), Ok(s2_brk));
    check_invariants(&mm);
}

#[test]
fn mprotect_wx_policy_transitions_and_zero_mutation() {
    let mut mm = boxed_mm();
    let space_res = mm.create_space(Pid(5));
    assert!(space_res.is_ok());
    let Ok(space) = space_res else {
        return;
    };
    let a1_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(1), PROT_RW);
    assert!(a1_res.is_ok());
    let Ok(a1) = a1_res else {
        return;
    };
    let a2_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(1), PROT_RW);
    assert!(a2_res.is_ok());
    let Ok(a2) = a2_res else {
        return;
    };
    check_invariants(&mm);

    // EnforceWx rejects both RWX and WX with zero state mutation.
    let before_wx_reject = state_hash(&mm);
    assert_eq!(
        mm.sys_mprotect(space, a1, pages(2), PROT_RWX, MprotectPolicy::EnforceWx),
        Err(Errno::Eacces)
    );
    assert_eq!(
        mm.sys_mprotect(space, a1, pages(1), PROT_WX, MprotectPolicy::EnforceWx),
        Err(Errno::Eacces)
    );
    assert_eq!(state_hash(&mm), before_wx_reject);
    check_invariants(&mm);

    // Valid W^X lifecycle transitions.
    let transitions = [PROT_R, PROT_RX, PROT_R, PROT_NONE, PROT_RW];
    for prot in transitions {
        assert_eq!(
            mm.sys_mprotect(space, a1, pages(2), prot, MprotectPolicy::EnforceWx),
            Ok(())
        );
        check_invariants(&mm);
    }

    // AllowWx permits RWX and WX explicitly.
    let before_allow = state_hash(&mm);
    assert_eq!(
        mm.sys_mprotect(space, a1, pages(1), PROT_RWX, MprotectPolicy::AllowWx),
        Ok(())
    );
    assert_eq!(
        mm.sys_mprotect(space, a2, pages(1), PROT_WX, MprotectPolicy::AllowWx),
        Ok(())
    );
    assert_ne!(state_hash(&mm), before_allow);
    check_invariants(&mm);
}

#[test]
fn mprotect_partial_overlap_and_gap_atomicity() {
    let mut mm = boxed_mm();
    let space_res = mm.create_space(Pid(6));
    assert!(space_res.is_ok());
    let Ok(space) = space_res else {
        return;
    };

    // Layout: [a1: 2 pages][a2: 1 page][gap: 1 page][a3: 2 pages]
    let a1_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(2), PROT_RW);
    assert!(a1_res.is_ok());
    let Ok(a1) = a1_res else {
        return;
    };
    let a2_res = mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), pages(1), PROT_RW);
    assert!(a2_res.is_ok());
    let Ok(a2) = a2_res else {
        return;
    };
    let a3_hint = VirtAddr(DEFAULT_MMAP_BASE.saturating_add(pages(4)));
    let a3_res = mm.sys_mmap_anon(space, a3_hint, pages(2), PROT_RW);
    assert!(a3_res.is_ok());
    let Ok(a3) = a3_res else {
        return;
    };
    assert_eq!(a2, VirtAddr(a1.0.saturating_add(pages(2))));
    assert_eq!(a3, a3_hint);
    check_invariants(&mm);

    let snapshot = state_hash(&mm);

    // Leading partial overlap of a1 (first page only).
    assert_eq!(
        mm.sys_mprotect(space, a1, pages(1), PROT_R, MprotectPolicy::EnforceWx),
        Err(Errno::Einval)
    );
    // Trailing partial overlap of a1 (second page only).
    assert_eq!(
        mm.sys_mprotect(
            space,
            VirtAddr(a1.0.saturating_add(PAGE_SIZE)),
            pages(1),
            PROT_R,
            MprotectPolicy::EnforceWx,
        ),
        Err(Errno::Einval)
    );
    // Full a2 plus trailing page of a1.
    assert_eq!(
        mm.sys_mprotect(
            space,
            VirtAddr(a1.0.saturating_add(PAGE_SIZE)),
            pages(2),
            PROT_R,
            MprotectPolicy::EnforceWx,
        ),
        Err(Errno::Einval)
    );
    // Spanning unmapped gap between a2 and a3.
    assert_eq!(
        mm.sys_mprotect(space, a1, pages(6), PROT_R, MprotectPolicy::EnforceWx),
        Err(Errno::Enomem)
    );
    assert_eq!(
        mm.sys_mprotect(space, a2, pages(2), PROT_R, MprotectPolicy::EnforceWx),
        Err(Errno::Enomem)
    );
    // Purely unmapped gap.
    assert_eq!(
        mm.sys_mprotect(
            space,
            VirtAddr(DEFAULT_MMAP_BASE.saturating_add(pages(3))),
            pages(1),
            PROT_R,
            MprotectPolicy::EnforceWx,
        ),
        Err(Errno::Enomem)
    );
    // Unaligned address, zero length, and overflow cases.
    assert_eq!(
        mm.sys_mprotect(
            space,
            VirtAddr(a1.0.saturating_add(1)),
            pages(2),
            PROT_R,
            MprotectPolicy::EnforceWx,
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        mm.sys_mprotect(space, a1, 0, PROT_R, MprotectPolicy::EnforceWx),
        Err(Errno::Einval)
    );
    assert_eq!(
        mm.sys_mprotect(space, a1, u64::MAX, PROT_R, MprotectPolicy::EnforceWx),
        Err(Errno::Einval)
    );
    assert_eq!(
        mm.sys_mprotect(
            space,
            VirtAddr(!0xFFF),
            pages(2),
            PROT_R,
            MprotectPolicy::EnforceWx,
        ),
        Err(Errno::Einval)
    );

    // State hash must be strictly unchanged across every rejected call.
    assert_eq!(state_hash(&mm), snapshot);
    check_invariants(&mm);

    // Full contiguous update across a1 + a2 must succeed.
    assert_eq!(
        mm.sys_mprotect(space, a1, pages(3), PROT_RX, MprotectPolicy::EnforceWx),
        Ok(())
    );
    assert_ne!(state_hash(&mm), snapshot);
    check_invariants(&mm);
}

#[test]
fn frame_pool_exhaustion_rollback_and_full_recovery() {
    let mut mm = boxed_mm();
    let s1_res = mm.create_space(Pid(20));
    assert!(s1_res.is_ok());
    let Ok(s1) = s1_res else {
        return;
    };
    let s2_res = mm.create_space(Pid(21));
    assert!(s2_res.is_ok());
    let Ok(s2) = s2_res else {
        return;
    };
    check_invariants(&mm);

    let max_pages_u64 = u64::try_from(MAX_PAGES_PER_VMA).unwrap_or(0);
    // Consume 15 * 8 = 120 pages in s1, then 5 pages => 125/128 used, 3 free.
    for _ in 0..15u32 {
        assert!(
            mm.sys_mmap_anon(s1, VirtAddr(0), pages(max_pages_u64), PROT_RW)
                .is_ok()
        );
        check_invariants(&mm);
    }
    assert!(mm.sys_mmap_anon(s1, VirtAddr(0), pages(5), PROT_RW).is_ok());
    check_invariants(&mm);

    // Oversized requests must fail mid-allocation and roll back tentative frames atomically.
    let before_oom = state_hash(&mm);
    assert_eq!(
        mm.sys_mmap_anon(s2, VirtAddr(0), pages(4), PROT_RW),
        Err(Errno::Enomem)
    );
    assert_eq!(
        mm.sys_mmap_anon(s2, VirtAddr(0), pages(max_pages_u64), PROT_RW),
        Err(Errno::Enomem)
    );
    assert_eq!(state_hash(&mm), before_oom);
    check_invariants(&mm);

    // Exact remaining 3 pages must still succeed.
    assert!(mm.sys_mmap_anon(s2, VirtAddr(0), pages(3), PROT_RW).is_ok());
    check_invariants(&mm);

    let full_pool_hash = state_hash(&mm);
    assert_eq!(
        mm.sys_mmap_anon(s2, VirtAddr(0), PAGE_SIZE, PROT_RW),
        Err(Errno::Enomem)
    );
    assert_eq!(state_hash(&mm), full_pool_hash);
    check_invariants(&mm);

    // Destroy both spaces and confirm all TOTAL_SAFE_PAGES (128) frames are recovered cleanly.
    assert_eq!(mm.destroy_space(s1), Ok(()));
    check_invariants(&mm);
    assert_eq!(mm.destroy_space(s2), Ok(()));
    check_invariants(&mm);

    let s3_res = mm.create_space(Pid(22));
    assert!(s3_res.is_ok());
    let Ok(s3) = s3_res else {
        return;
    };
    let full_vmas = TOTAL_SAFE_PAGES.checked_div(MAX_PAGES_PER_VMA).unwrap_or(0);
    for _ in 0..full_vmas {
        assert!(
            mm.sys_mmap_anon(s3, VirtAddr(0), pages(max_pages_u64), PROT_RW)
                .is_ok()
        );
        check_invariants(&mm);
    }
    assert_eq!(
        mm.sys_mmap_anon(s3, VirtAddr(0), PAGE_SIZE, PROT_RW),
        Err(Errno::Enomem)
    );
    assert_eq!(mm.destroy_space(s3), Ok(()));
    check_invariants(&mm);
}

#[test]
fn address_space_exhaustion_and_reuse_recovery() {
    let mut mm = boxed_mm();
    let mut spaces = [None; MAX_ADDRESS_SPACES];

    for (idx, slot) in spaces.iter_mut().enumerate() {
        let sid_res = mm.create_space(Pid(u32::try_from(idx).unwrap_or(0).saturating_add(1)));
        assert!(sid_res.is_ok());
        let Ok(sid) = sid_res else {
            return;
        };
        assert!(
            mm.sys_mmap_anon(sid, VirtAddr(0), pages(2), PROT_RW)
                .is_ok()
        );
        *slot = Some(sid);
        check_invariants(&mm);
    }

    let before_full = state_hash(&mm);
    assert_eq!(mm.create_space(Pid(999)), Err(Errno::Enomem));
    assert_eq!(state_hash(&mm), before_full);
    check_invariants(&mm);

    // Destroy half of the spaces and re-create them to exercise generational slot reuse.
    let half = MAX_ADDRESS_SPACES.checked_div(2).unwrap_or(0);
    for slot in spaces.iter_mut().take(half) {
        let sid_opt = slot.take();
        assert!(sid_opt.is_some());
        let Some(sid) = sid_opt else {
            return;
        };
        assert_eq!(mm.destroy_space(sid), Ok(()));
        check_invariants(&mm);
    }

    for (idx, slot) in spaces.iter_mut().take(half).enumerate() {
        let sid_res = mm.create_space(Pid(u32::try_from(idx).unwrap_or(0).saturating_add(100)));
        assert!(sid_res.is_ok());
        let Ok(sid) = sid_res else {
            return;
        };
        assert!(mm.sys_mmap_anon(sid, VirtAddr(0), pages(2), PROT_R).is_ok());
        *slot = Some(sid);
        check_invariants(&mm);
    }

    for sid in spaces.into_iter().flatten() {
        assert_eq!(mm.destroy_space(sid), Ok(()));
        check_invariants(&mm);
    }
}

fn run_deterministic_trace(mm: &mut MemoryManager, seed: u64, steps: u32) -> [u64; 200] {
    let mut rng = seed;
    let mut hashes = [0u64; 200];
    let mut spaces = [None; 4];
    let mut last_addr: [Option<(VirtAddr, u64)>; 4] = [None; 4];
    let prots = [PROT_NONE, PROT_R, PROT_RW, PROT_RX, PROT_WX, PROT_RWX];

    for (step_idx, out_hash) in hashes
        .iter_mut()
        .enumerate()
        .take(usize::try_from(steps).unwrap_or(0))
    {
        let r = next_xorshift64(&mut rng);
        let slot_idx = usize::try_from(r.checked_rem(4).unwrap_or(0)).unwrap_or(0);
        let op = r.checked_rem(6).unwrap_or(0);

        match op {
            0 => {
                if let Some(slot) = spaces.get_mut(slot_idx)
                    && slot.is_none()
                    && let Ok(sid) = mm.create_space(Pid(u32::try_from(step_idx).unwrap_or(0)))
                {
                    *slot = Some(sid);
                }
            }
            1 => {
                if let Some(Some(sid)) = spaces.get(slot_idx).copied() {
                    let delta_pages = r.checked_rem(MAX_BRK_PAGES.saturating_add(3)).unwrap_or(0);
                    let target = VirtAddr(DEFAULT_BRK_BASE.saturating_add(pages(delta_pages)));
                    let _ = mm.sys_brk(sid, Some(target));
                }
            }
            2 => {
                if let Some(Some(sid)) = spaces.get(slot_idx).copied() {
                    let n_pages = r.checked_rem(4).unwrap_or(0).saturating_add(1);
                    let len = pages(n_pages);
                    let prot = prots
                        .get(usize::try_from(r.checked_rem(6).unwrap_or(0)).unwrap_or(0))
                        .copied()
                        .unwrap_or(PROT_RW);
                    if let Ok(addr) = mm.sys_mmap_anon(sid, VirtAddr(DEFAULT_MMAP_BASE), len, prot)
                        && let Some(last) = last_addr.get_mut(slot_idx)
                    {
                        *last = Some((addr, len));
                    }
                }
            }
            3 => {
                if let (Some(Some(sid)), Some(Some((addr, len)))) = (
                    spaces.get(slot_idx).copied(),
                    last_addr.get(slot_idx).copied(),
                ) {
                    let prot = prots
                        .get(usize::try_from(r.checked_rem(6).unwrap_or(0)).unwrap_or(0))
                        .copied()
                        .unwrap_or(PROT_R);
                    let policy = if r.checked_rem(2) == Some(0) {
                        MprotectPolicy::EnforceWx
                    } else {
                        MprotectPolicy::AllowWx
                    };
                    let _ = mm.sys_mprotect(sid, addr, len, prot, policy);
                }
            }
            4 => {
                if let (Some(Some(sid)), Some(last)) =
                    (spaces.get(slot_idx).copied(), last_addr.get_mut(slot_idx))
                    && let Some((addr, len)) = last.take()
                {
                    let _ = mm.sys_munmap(sid, addr, len);
                }
            }
            _ => {
                if let Some(slot) = spaces.get_mut(slot_idx)
                    && let Some(sid) = slot.take()
                {
                    let _ = mm.destroy_space(sid);
                    if let Some(last) = last_addr.get_mut(slot_idx) {
                        *last = None;
                    }
                }
            }
        }

        check_invariants(mm);
        *out_hash = state_hash(mm);
    }

    hashes
}

#[test]
fn deterministic_stress_replay_matches_state_hash() {
    let mut mm_a = boxed_mm();
    let mut mm_b = boxed_mm();
    let hashes_a = run_deterministic_trace(&mut mm_a, 0x5EED_CAFE_BABE_1234, 200);
    let hashes_b = run_deterministic_trace(&mut mm_b, 0x5EED_CAFE_BABE_1234, 200);
    assert_eq!(hashes_a, hashes_b);
}
