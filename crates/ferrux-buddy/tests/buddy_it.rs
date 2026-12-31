use ferrux_buddy::BuddyAllocator;
use ferrux_types::Errno;

#[test]
fn validates_const_node_count_and_full_tree_alloc_free() {
    assert!(BuddyAllocator::<3, 14>::new().is_err());
    assert!(BuddyAllocator::<3, 16>::new().is_err());

    let mut buddy = BuddyAllocator::<3, 15>::new().unwrap_or_else(|_| unreachable!());
    assert_eq!(buddy.total_blocks(), 8);
    assert_eq!(buddy.free_blocks(), 8);
    assert_eq!(buddy.allocated_blocks(), 0);

    let root = buddy.alloc_order(3);
    assert_eq!(root, Ok(0));
    assert_eq!(buddy.free_blocks(), 0);
    assert_eq!(buddy.allocated_blocks(), 8);
    assert_eq!(buddy.alloc_order(0), Err(Errno::Enomem));

    assert_eq!(buddy.free_order(0, 3), Ok(()));
    assert_eq!(buddy.free_blocks(), 8);
    assert_eq!(buddy.allocated_blocks(), 0);
}

#[test]
fn splits_across_orders_and_coalesces_back_to_root() {
    let mut buddy = BuddyAllocator::<3, 15>::new().unwrap_or_else(|_| unreachable!());

    let a = buddy.alloc_order(0);
    let b = buddy.alloc_order(0);
    let c = buddy.alloc_order(1);
    let d = buddy.alloc_order(2);

    assert_eq!(a, Ok(0));
    assert_eq!(b, Ok(1));
    assert_eq!(c, Ok(2));
    assert_eq!(d, Ok(4));
    assert_eq!(buddy.free_blocks(), 0);
    assert_eq!(buddy.allocated_blocks(), 8);

    assert_eq!(buddy.free_order(0, 0), Ok(()));
    assert_eq!(buddy.free_order(1, 0), Ok(()));
    assert_eq!(buddy.free_order(2, 1), Ok(()));
    assert_eq!(buddy.free_order(4, 2), Ok(()));
    assert_eq!(buddy.free_blocks(), 8);

    // Must have fully coalesced back to order 3.
    assert_eq!(buddy.alloc_order(3), Ok(0));
}

#[test]
fn rejects_invalid_order_misaligned_and_double_free() {
    let mut buddy = BuddyAllocator::<2, 7>::new().unwrap_or_else(|_| unreachable!());

    assert_eq!(buddy.alloc_order(3), Err(Errno::Einval));
    assert_eq!(buddy.free_order(0, 3), Err(Errno::Einval));
    assert_eq!(buddy.free_order(4, 0), Err(Errno::Einval));
    assert_eq!(buddy.free_order(1, 1), Err(Errno::Einval));

    // Freeing an unallocated block fails.
    assert_eq!(buddy.free_order(0, 2), Err(Errno::Einval));

    assert_eq!(buddy.alloc_order(1), Ok(0));
    assert_eq!(buddy.free_order(0, 0), Err(Errno::Einval)); // wrong order
    assert_eq!(buddy.free_order(0, 1), Ok(()));
    assert_eq!(buddy.free_order(0, 1), Err(Errno::Einval)); // double free
}

#[test]
fn exhaustion_and_reuse() {
    let mut buddy = BuddyAllocator::<2, 7>::new().unwrap_or_else(|_| unreachable!());
    assert_eq!(buddy.alloc_order(0), Ok(0));
    assert_eq!(buddy.alloc_order(0), Ok(1));
    assert_eq!(buddy.alloc_order(0), Ok(2));
    assert_eq!(buddy.alloc_order(0), Ok(3));
    assert_eq!(buddy.alloc_order(0), Err(Errno::Enomem));

    assert_eq!(buddy.free_order(2, 0), Ok(()));
    assert_eq!(buddy.alloc_order(0), Ok(2));
    assert_eq!(buddy.free_order(0, 0), Ok(()));
    assert_eq!(buddy.free_order(1, 0), Ok(()));
    assert_eq!(buddy.alloc_order(1), Ok(0));
}
