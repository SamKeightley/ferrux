use ferrux_bitmap::Bitmap;
use ferrux_types::Errno;

#[test]
fn single_bit_alloc_free_and_counts() {
    let mut bm = Bitmap::<2>::new();
    assert_eq!(bm.capacity(), 128);
    assert_eq!(bm.count_ones(), 0);
    assert_eq!(bm.count_zeros(), 128);

    assert_eq!(bm.alloc(), Some(0));
    assert_eq!(bm.alloc(), Some(1));
    assert_eq!(bm.get(0), Some(true));
    assert_eq!(bm.get(1), Some(true));
    assert_eq!(bm.get(2), Some(false));
    assert_eq!(bm.count_ones(), 2);
    assert_eq!(bm.count_zeros(), 126);

    assert_eq!(bm.free(0), Ok(()));
    assert_eq!(bm.get(0), Some(false));
    assert_eq!(bm.find_first_zero(), Some(0));
    assert_eq!(bm.alloc(), Some(0));
}

#[test]
fn contiguous_cross_word_allocations() {
    let mut bm = Bitmap::<3>::new();
    assert_eq!(bm.set(60), Ok(()));
    assert_eq!(bm.set(65), Ok(()));

    // Gap between 61..=64 is 4 bits; requesting 5 must skip past bit 65.
    assert_eq!(bm.find_contiguous_zeros(5), Some(0));
    assert_eq!(bm.alloc_contiguous(60), Some(0));

    // Now bits 0..=60 are set, 61..=64 are free (4 bits), 65 is set.
    assert_eq!(bm.find_contiguous_zeros(5), Some(66));
    assert_eq!(bm.alloc_contiguous(70), Some(66)); // crosses word 1 -> word 2 boundary
    assert_eq!(bm.get(127), Some(true));
    assert_eq!(bm.get(128), Some(true));
    assert_eq!(bm.get(135), Some(true));
    assert_eq!(bm.get(136), Some(false));

    assert_eq!(bm.alloc_contiguous(0), None);
    assert_eq!(bm.alloc_contiguous(193), None);
}

#[test]
fn exhaustion_reuse_and_clear_all() {
    let mut bm = Bitmap::<1>::new();
    for expected in 0..64usize {
        assert_eq!(bm.alloc(), Some(expected));
    }
    assert_eq!(bm.alloc(), None);
    assert_eq!(bm.count_ones(), 64);
    assert_eq!(bm.count_zeros(), 0);

    assert_eq!(bm.free(42), Ok(()));
    assert_eq!(bm.alloc(), Some(42));
    assert_eq!(bm.alloc(), None);

    bm.clear_all();
    assert_eq!(bm.count_ones(), 0);
    assert_eq!(bm.count_zeros(), 64);
    assert_eq!(bm.find_first_zero(), Some(0));
}

#[test]
fn out_of_bounds_and_double_free_rejection() {
    let mut bm = Bitmap::<1>::new();
    assert_eq!(bm.get(64), None);
    assert_eq!(bm.set(64), Err(Errno::Einval));
    assert_eq!(bm.clear(64), Err(Errno::Einval));
    assert_eq!(bm.free(64), Err(Errno::Einval));

    // Double free on unallocated bit.
    assert_eq!(bm.free(0), Err(Errno::Einval));

    assert_eq!(bm.alloc(), Some(0));
    assert_eq!(bm.free(0), Ok(()));
    assert_eq!(bm.free(0), Err(Errno::Einval));
}
