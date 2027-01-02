// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-dma`.

use ferrux_dma::{DmaDir, DmaPool, SgEntry, SgList};
use ferrux_types::Errno;

#[test]
fn alignment_enforcement_and_invalid_args() {
    let mut pool: DmaPool<8, 16> = DmaPool::new(0x1000, 0x4000).unwrap();

    // Non-power-of-two alignments and zero length rejected.
    assert_eq!(pool.map(64, 0, DmaDir::ToDevice), Err(Errno::Einval));
    assert_eq!(pool.map(64, 48, DmaDir::FromDevice), Err(Errno::Einval));
    assert_eq!(pool.map(0, 64, DmaDir::Bidirectional), Err(Errno::Einval));

    // Allocate 16 bytes at 16-byte alignment -> 0x1000.
    let (h1, m1) = pool.map(16, 16, DmaDir::ToDevice).unwrap();
    assert_eq!(m1.iova, 0x1000);
    assert_eq!(m1.len, 16);

    // Next allocation requesting 256-byte alignment jumps to 0x1100, leaving [0x1010, 0x1100).
    let (h2, m2) = pool.map(64, 256, DmaDir::FromDevice).unwrap();
    assert_eq!(m2.iova, 0x1100);
    assert_eq!(m2.iova % 256, 0);
    assert_eq!(pool.free_range_count(), 2);

    // Small 16-byte allocation reuses the leading gap at 0x1010.
    let (h3, m3) = pool.map(16, 16, DmaDir::Bidirectional).unwrap();
    assert_eq!(m3.iova, 0x1010);
    assert_eq!(pool.verify_invariants(), Ok(()));

    pool.unmap(h1).unwrap();
    pool.unmap(h2).unwrap();
    pool.unmap(h3).unwrap();
    assert_eq!(pool.active_count(), 0);
    assert_eq!(pool.free_range_count(), 1);
    assert_eq!(pool.verify_invariants(), Ok(()));
}

#[test]
fn iova_exhaustion_reclamation_and_double_unmap_rejection() {
    let mut pool: DmaPool<8, 16> = DmaPool::new(0x10_000, 1024).unwrap();
    let initial_hash = pool.hash_state();

    let (h1, m1) = pool.map(512, 64, DmaDir::ToDevice).unwrap();
    let (h2, m2) = pool.map(512, 64, DmaDir::FromDevice).unwrap();
    assert_eq!(m1.iova, 0x10_000);
    assert_eq!(m2.iova, 0x10_200);
    assert_eq!(pool.free_range_count(), 0);

    // Pool exhausted -> ENOSPC.
    assert_eq!(pool.map(1, 1, DmaDir::ToDevice), Err(Errno::Enospc));

    // Unmapping both coalesces back to the exact single original free interval.
    assert_eq!(pool.unmap(h1), Ok(m1));
    assert_eq!(pool.unmap(h2), Ok(m2));
    assert_eq!(pool.free_range_count(), 1);
    assert_eq!(pool.hash_state(), initial_hash);

    // Double-unmap is rejected via generational handle invalidation.
    assert_eq!(pool.unmap(h1), Err(Errno::Einval));
    assert_eq!(pool.unmap(h2), Err(Errno::Einval));

    // Allocation succeeds again after reclamation.
    let (h3, m3) = pool.map(1024, 64, DmaDir::Bidirectional).unwrap();
    assert_eq!(m3.iova, 0x10_000);
    assert_ne!(h3, h1);
    assert_eq!(pool.verify_invariants(), Ok(()));
}

#[test]
fn scatter_gather_coalescing_and_overflow_checks() {
    let mut sg1: SgList<4> = SgList::new();
    let mut sg2: SgList<4> = SgList::new();

    // Adjacent segments coalesce into one entry.
    sg1.push(0x2000, 512).unwrap();
    sg1.push(0x2200, 512).unwrap();
    sg1.push(0x2400, 1024).unwrap();
    assert_eq!(sg1.len(), 1);
    assert_eq!(sg1.total_len(), 2048);
    assert_eq!(
        sg1.get(0),
        Some(&SgEntry {
            iova: 0x2000,
            len: 2048
        })
    );

    sg2.push(0x2000, 2048).unwrap();
    assert_eq!(sg1.hash_state(), sg2.hash_state());

    // Non-adjacent segment adds a new entry.
    sg1.push(0x4000, 256).unwrap();
    assert_eq!(sg1.len(), 2);
    assert_eq!(sg1.total_len(), 2304);

    // Zero-length segment rejected with EINVAL.
    assert_eq!(sg1.push(0x5000, 0), Err(Errno::Einval));

    // Address-range overflow rejected with EOVERFLOW.
    assert_eq!(sg1.push(u64::MAX - 10, 32), Err(Errno::Eoverflow));

    // Total-length overflow rejected with EOVERFLOW.
    let mut big: SgList<4> = SgList::new();
    big.push(0, u64::MAX - 10).unwrap();
    assert_eq!(big.push(0, 20), Err(Errno::Eoverflow));

    // Fixed capacity enforced with ENOSPC.
    let mut tiny: SgList<2> = SgList::new();
    tiny.push(0x1000, 64).unwrap();
    tiny.push(0x3000, 64).unwrap();
    assert_eq!(tiny.push(0x5000, 64), Err(Errno::Enospc));
}

#[test]
fn unmap_with_full_free_list_preserves_mapping_and_invariants() -> Result<(), Errno> {
    // Pool with MAX_FREE = 1: allocate 3 contiguous blocks [0..64), [64..128), [128..192).
    let mut pool: DmaPool<4, 1> = DmaPool::new(0x1000, 192)?;
    let (h1, _m1) = pool.map(64, 64, DmaDir::ToDevice)?;
    let (h2, _m2) = pool.map(64, 64, DmaDir::ToDevice)?;
    let (h3, _m3) = pool.map(64, 64, DmaDir::ToDevice)?;
    assert_eq!(pool.free_range_count(), 0);

    // Unmap h1 -> fills the single free-range slot [0x1000..0x1040).
    let _ = pool.unmap(h1)?;
    assert_eq!(pool.free_range_count(), 1);

    // Unmap h3 ([0x1080..0x10C0)) is non-adjacent to [0x1000..0x1040) -> MAX_FREE exceeded!
    // Must fail with ENOSPC WITHOUT removing h3 or violating space conservation.
    assert_eq!(pool.unmap(h3), Err(Errno::Enospc));
    assert!(pool.get(h3).is_some());
    assert_eq!(pool.active_count(), 2);
    assert_eq!(pool.verify_invariants(), Ok(()));

    // Unmap h2 (adjacent to h1) coalesces cleanly, then h3 succeeds too!
    let _ = pool.unmap(h2)?;
    let _ = pool.unmap(h3)?;
    assert_eq!(pool.active_count(), 0);
    assert_eq!(pool.free_range_count(), 1);
    assert_eq!(pool.verify_invariants(), Ok(()));
    Ok(())
}
