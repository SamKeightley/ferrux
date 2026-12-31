use ferrux_bump::BumpArena;
use ferrux_types::Errno;

#[test]
fn aligned_allocations_and_invalid_align_rejection() {
    let mut arena = BumpArena::<256>::new();
    assert_eq!(arena.capacity(), 256);
    assert_eq!(arena.used(), 0);
    assert_eq!(arena.remaining(), 256);

    assert_eq!(arena.alloc_layout(1, 1), Ok(0));
    assert_eq!(arena.alloc_layout(1, 2), Ok(2));
    assert_eq!(arena.alloc_layout(1, 4), Ok(4));
    assert_eq!(arena.alloc_layout(1, 8), Ok(8));
    assert_eq!(arena.alloc_layout(1, 16), Ok(16));
    assert_eq!(arena.alloc_layout(1, 64), Ok(64));
    assert_eq!(arena.used(), 65);
    assert_eq!(arena.remaining(), 191);
    assert_eq!(arena.high_water(), 65);

    assert_eq!(arena.alloc_layout(4, 0), Err(Errno::Einval));
    assert_eq!(arena.alloc_layout(4, 3), Err(Errno::Einval));
    assert_eq!(arena.alloc_layout(4, 6), Err(Errno::Einval));
    assert_eq!(arena.used(), 65);
}

#[test]
fn oom_and_overflow_protection() {
    let mut arena = BumpArena::<16>::new();
    assert_eq!(arena.alloc_layout(16, 1), Ok(0));
    assert_eq!(arena.alloc_layout(1, 1), Err(Errno::Enomem));
    assert_eq!(arena.alloc_layout(usize::MAX, 1), Err(Errno::Enomem));
    assert_eq!(
        arena.alloc_layout(1, 1usize << (usize::BITS - 1)),
        Err(Errno::Enomem)
    );
    assert_eq!(arena.used(), 16);
}

#[test]
fn slice_copy_read_checkpoint_rollback_and_reset() {
    let mut arena = BumpArena::<64>::new();
    let msg1 = b"hello";
    let msg2 = b"world!";

    let off1 = arena.alloc_slice(msg1).unwrap_or(0);
    assert_eq!(arena.get_slice(off1, msg1.len()), Some(msg1.as_slice()));
    assert_eq!(arena.get_slice(off1, 6), None);

    let mark = arena.checkpoint();
    let off2 = arena.alloc_slice(msg2).unwrap_or(0);
    assert_eq!(arena.get_slice(off2, msg2.len()), Some(msg2.as_slice()));
    assert_eq!(arena.high_water(), msg1.len().saturating_add(msg2.len()));

    assert_eq!(arena.rollback(mark.saturating_add(10)), Err(Errno::Einval));
    assert_eq!(arena.rollback(mark), Ok(()));
    assert_eq!(arena.used(), msg1.len());
    assert_eq!(arena.get_slice(off2, msg2.len()), None);
    assert_eq!(arena.high_water(), msg1.len().saturating_add(msg2.len()));

    arena.reset();
    assert_eq!(arena.used(), 0);
    assert_eq!(arena.remaining(), 64);
    assert_eq!(arena.high_water(), msg1.len().saturating_add(msg2.len()));
}
