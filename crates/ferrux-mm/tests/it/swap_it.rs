// SPDX-License-Identifier: GPL-2.0-only

use ferrux_mm::swap::{SWAP_MAX_AREAS, SWAP_MAX_SLOTS, SwapAllocator, SwapEntry, SwapManager};
use ferrux_types::Errno;

#[test]
fn priority_allocation_and_fallback_to_lower_priority() {
    let mut mgr = SwapManager::new();

    // Register low priority (negative), medium (0), and high (10)
    let low = mgr.swapon(b"swap_low", 2, -5).unwrap_or(0);
    let mid = mgr.swapon(b"swap_mid", 1, 0).unwrap_or(0);
    let high = mgr.swapon(b"swap_high", 2, 10).unwrap_or(0);
    assert_ne!(low, 0);
    assert_ne!(mid, 0);
    assert_ne!(high, 0);

    // First two allocations come from `high` (slots 0, 1)
    let e1 = mgr.alloc_slot().unwrap_or(SwapEntry::INVALID);
    let e2 = mgr.alloc_slot().unwrap_or(SwapEntry::INVALID);
    assert_eq!((e1.area_id(), e1.slot()), (high, 0));
    assert_eq!((e2.area_id(), e2.slot()), (high, 1));

    // Next falls back to `mid`
    let e3 = mgr.alloc_slot().unwrap_or(SwapEntry::INVALID);
    assert_eq!((e3.area_id(), e3.slot()), (mid, 0));

    // Next two fall back to `low`
    let e4 = mgr.alloc_slot().unwrap_or(SwapEntry::INVALID);
    let e5 = mgr.alloc_slot().unwrap_or(SwapEntry::INVALID);
    assert_eq!((e4.area_id(), e4.slot()), (low, 0));
    assert_eq!((e5.area_id(), e5.slot()), (low, 1));

    // All slots exhausted -> ENOSPC
    assert_eq!(mgr.alloc_slot(), Err(Errno::Enospc));

    // Freeing a slot in `high` causes the next alloc to reuse `high`
    assert_eq!(mgr.free_slot(e1), Ok(()));
    let e6 = mgr.alloc_slot().unwrap_or(SwapEntry::INVALID);
    assert_eq!((e6.area_id(), e6.slot()), (high, 0));

    let stats = mgr.swap_stats();
    assert_eq!(stats.active_areas, 3);
    assert_eq!(stats.total_slots, 5);
    assert_eq!(stats.used_slots, 5);
    assert_eq!(stats.free_slots, 0);
    assert!(mgr.verify_invariants());
}

#[test]
fn swapon_duplicate_ebusy_and_swapoff_protection() {
    let mut mgr = SwapManager::new();

    // Invalid parameters -> EINVAL
    assert_eq!(mgr.swapon(b"", 4, 0), Err(Errno::Einval));
    assert_eq!(mgr.swapon(b"bad", 0, 0), Err(Errno::Einval));
    assert_eq!(
        mgr.swapon(b"too_big", SWAP_MAX_SLOTS + 1, 0),
        Err(Errno::Einval)
    );

    let id = mgr.swapon(b"swap0", 2, 1).unwrap_or(0);
    // Duplicate active name -> EBUSY
    assert_eq!(mgr.swapon(b"swap0", 2, 5), Err(Errno::Ebusy));

    // Allocate one slot: swapoff must fail with EBUSY
    let e1 = mgr.alloc_slot().unwrap_or(SwapEntry::INVALID);
    assert_eq!(mgr.swapoff(b"swap0"), Err(Errno::Ebusy));

    // Double free and out-of-range free -> EINVAL
    assert_eq!(mgr.free_slot(e1), Ok(()));
    assert_eq!(mgr.free_slot(e1), Err(Errno::Einval));
    assert_eq!(mgr.free_slot(SwapEntry::encode(id, 99)), Err(Errno::Einval));
    assert_eq!(mgr.free_slot(SwapEntry::encode(999, 0)), Err(Errno::Enoent));

    // Now all slots are free: swapoff succeeds; second swapoff -> ENOENT
    assert_eq!(mgr.swapoff(b"swap0"), Ok(()));
    assert_eq!(mgr.swapoff(b"swap0"), Err(Errno::Enoent));
    assert_eq!(mgr.area_stats(id), Err(Errno::Enoent));
    assert_eq!(mgr.swap_stats().active_areas, 0);
    assert!(mgr.verify_invariants());
}

#[test]
fn enospc_when_max_areas_reached_and_hash_state_deterministic() {
    let run = || {
        let mut mgr = SwapManager::new();
        for idx in 0..SWAP_MAX_AREAS {
            let name = [b's', b'0' + u8::try_from(idx).unwrap_or(0)];
            assert!(
                mgr.swapon(&name, 2, i16::try_from(idx).unwrap_or(0))
                    .is_ok()
            );
        }
        assert_eq!(mgr.swapon(b"extra", 2, 0), Err(Errno::Enospc));
        let h0 = mgr.hash_state();
        let entry = mgr.alloc_slot().unwrap_or(SwapEntry::INVALID);
        let h1 = mgr.hash_state();
        let _ = mgr.free_slot(entry);
        let h2 = mgr.hash_state();
        (h0, h1, h2, entry)
    };

    let (a0, a1, a2, ae) = run();
    let (b0, b1, b2, be) = run();
    assert_eq!((a0, a1, a2, ae), (b0, b1, b2, be));
    assert_ne!(a0, a1);
    assert_eq!(a0, a2);
    // Highest priority index (SWAP_MAX_AREAS - 1) was allocated first
    assert_eq!(ae.area_id(), u32::try_from(SWAP_MAX_AREAS).unwrap_or(0));
    assert_eq!(ae.slot(), 0);
}

#[test]
fn swap_refcount_sharing_and_allocator_trait() {
    let mut mgr = SwapManager::new();
    assert!(SwapEntry::INVALID.is_invalid());
    assert!(mgr.swapon(b"swap_cow", 2, 7).is_ok());

    let entry = mgr.alloc_swap_slot().unwrap_or(SwapEntry::INVALID);
    assert!(!entry.is_invalid());
    assert!(mgr.is_allocated(entry));
    assert_eq!(mgr.swap_slot_refcount(entry), Ok(1));

    let meta = mgr.slot_meta(entry);
    assert!(meta.is_ok());
    if let Ok(m) = meta {
        assert_eq!(m.entry, entry);
        assert_eq!(m.refcount, 1);
        assert_eq!(m.priority, 7);
    }

    // Duplicate for CoW fork sharing -> refcount becomes 2; single free keeps slot allocated.
    let h_ref1 = mgr.hash_state();
    assert_eq!(mgr.dup_swap_slot(entry), Ok(2));
    let h_ref2 = mgr.hash_state();
    assert_ne!(h_ref1, h_ref2);
    assert_eq!(mgr.swap_slot_refcount(entry), Ok(2));
    assert_eq!(mgr.swap_usage().used_slots, 1);
    assert!(mgr.verify_invariants());

    assert_eq!(mgr.free_swap_slot(entry), Ok(()));
    assert!(mgr.is_allocated(entry));
    assert_eq!(mgr.swap_slot_refcount(entry), Ok(1));
    assert_eq!(mgr.swapoff(b"swap_cow"), Err(Errno::Ebusy));

    // Final free drops refcount 1 -> 0 and reclaims the slot.
    assert_eq!(mgr.free_swap_slot(entry), Ok(()));
    assert!(!mgr.is_allocated(entry));
    assert_eq!(mgr.swap_slot_refcount(entry), Err(Errno::Einval));
    assert_eq!(mgr.swap_usage().used_slots, 0);
    assert_eq!(mgr.swapoff(b"swap_cow"), Ok(()));
    assert!(mgr.verify_invariants());
}

#[test]
fn ferrux_traits_swap_allocator_dispatch() -> Result<(), Errno> {
    let mut mgr = SwapManager::new();
    let _ = mgr.swapon(b"swap_trait", 2, 5)?;

    let alloc: &mut dyn ferrux_traits::SwapAllocator = &mut mgr;
    let slot = alloc.alloc_slot()?;
    assert_eq!(alloc.refcount(slot), Ok(1));
    assert_eq!(alloc.retain_slot(slot), Ok(2));
    assert_eq!(alloc.refcount(slot), Ok(2));
    assert_eq!(alloc.release_slot(slot), Ok(1));
    assert_eq!(alloc.release_slot(slot), Ok(0));
    assert_eq!(alloc.refcount(slot), Err(Errno::Einval));
    assert_eq!(alloc.release_slot(slot), Err(Errno::Einval));
    assert!(mgr.verify_invariants());
    Ok(())
}
