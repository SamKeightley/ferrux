#![forbid(unsafe_code)]

use ferrux_futex::{FUTEX_ALIGN_MASK, FutexKey, FutexTable, FutexWaiter, MAX_WAITERS};
use ferrux_types::{DeterministicHasher, Errno, Pid, VirtAddr};

fn digest(table: &FutexTable) -> u64 {
    let mut hasher = DeterministicHasher::new();
    table.hash_state(&mut hasher);
    hasher.finish()
}

#[test]
fn key_alignment_and_namespace_isolation() -> Result<(), Errno> {
    assert_eq!(FUTEX_ALIGN_MASK, 3);

    let mut ft = FutexTable::new();
    let mut out = [Pid(0); 4];

    for offset in 1u64..4 {
        let priv_bad = FutexKey::private(Pid(1), VirtAddr(0x1000u64.saturating_add(offset)));
        let shared_bad = FutexKey::shared(7, 0x200u64.saturating_add(offset));
        assert!(!priv_bad.is_aligned());
        assert!(!shared_bad.is_aligned());
        assert_eq!(ft.wait(priv_bad, Pid(1), 0, 0), Err(Errno::Einval));
        assert_eq!(ft.wait(shared_bad, Pid(1), 0, 0), Err(Errno::Einval));
        assert_eq!(ft.wake(priv_bad, 1, &mut out), Err(Errno::Einval));
        assert_eq!(ft.wake(shared_bad, 1, &mut out), Err(Errno::Einval));
        let valid = FutexKey::shared(7, 0x200);
        assert_eq!(
            ft.requeue(priv_bad, valid, 1, 1, &mut out),
            Err(Errno::Einval)
        );
        assert_eq!(
            ft.requeue(valid, shared_bad, 1, 1, &mut out),
            Err(Errno::Einval)
        );
    }

    let priv_a = FutexKey::private(Pid(1), VirtAddr(0x1000));
    let priv_b = FutexKey::private(Pid(2), VirtAddr(0x1000));
    let shared_a = FutexKey::shared(1, 0x1000);
    let shared_b = FutexKey::shared(2, 0x1000);

    assert!(priv_a.is_aligned());
    assert!(shared_a.is_aligned());

    ft.wait(priv_a, Pid(10), 7, 7)?;
    ft.wait(priv_b, Pid(20), 7, 7)?;
    ft.wait(shared_a, Pid(30), 7, 7)?;
    ft.wait(shared_b, Pid(40), 7, 7)?;

    assert_eq!(ft.len(), 4);
    assert_eq!(ft.waiter_count(priv_a), 1);
    assert_eq!(ft.waiter_count(priv_b), 1);
    assert_eq!(ft.waiter_count(shared_a), 1);
    assert_eq!(ft.waiter_count(shared_b), 1);

    assert_eq!(ft.wake(priv_a, 4, &mut out)?, 1);
    assert_eq!(out.first().copied(), Some(Pid(10)));
    assert_eq!(ft.wake(shared_a, 4, &mut out)?, 1);
    assert_eq!(out.first().copied(), Some(Pid(30)));
    assert_eq!(ft.waiter_count(priv_b), 1);
    assert_eq!(ft.waiter_count(shared_b), 1);

    ft.verify_invariants()
}

#[test]
fn wait_value_mismatch_and_duplicate_pid_across_keys() -> Result<(), Errno> {
    let mut ft = FutexTable::default();
    let k1 = FutexKey::private(Pid(1), VirtAddr(0x4000));
    let k2 = FutexKey::shared(9, 0x4000);
    let before = digest(&ft);

    assert_eq!(ft.wait(k1, Pid(5), 11, 10), Err(Errno::Eagain));
    assert!(ft.is_empty());
    assert_eq!(digest(&ft), before);

    ft.wait(k1, Pid(5), 10, 10)?;
    // Same PID cannot wait twice on the same key or on a different key.
    assert_eq!(ft.wait(k1, Pid(5), 10, 10), Err(Errno::Einval));
    assert_eq!(ft.wait(k2, Pid(5), 10, 10), Err(Errno::Einval));
    assert_eq!(ft.len(), 1);
    ft.verify_invariants()
}

#[test]
fn wake_preserves_fifo_order_and_respects_output_bounds() -> Result<(), Errno> {
    let mut ft = FutexTable::new();
    let k1 = FutexKey::shared(42, 0x00);
    let k2 = FutexKey::shared(42, 0x04);

    ft.wait(k1, Pid(50), 1, 1)?;
    ft.wait(k2, Pid(99), 1, 1)?;
    ft.wait(k1, Pid(10), 1, 1)?;
    ft.wait(k1, Pid(30), 1, 1)?;
    ft.wait(k1, Pid(20), 1, 1)?;

    let mut zero = [Pid(0); 0];
    assert_eq!(ft.wake(k1, 10, &mut zero)?, 0);
    assert_eq!(ft.waiter_count(k1), 4);

    let mut out = [Pid(777); 2];
    assert_eq!(ft.wake(k1, 0, &mut out)?, 0);
    assert_eq!(out, [Pid(777), Pid(777)]);

    // `max_wake` exceeds `out.len()`, so only `out.len()` waiters wake in FIFO order.
    assert_eq!(ft.wake(k1, 8, &mut out)?, 2);
    assert_eq!(out, [Pid(50), Pid(10)]);
    assert_eq!(ft.waiter_count(k1), 2);
    assert_eq!(ft.waiter_count(k2), 1);

    let mut tail = [Pid(888); 4];
    assert_eq!(ft.wake(k1, 4, &mut tail)?, 2);
    assert_eq!(tail, [Pid(30), Pid(20), Pid(888), Pid(888)]);
    assert_eq!(ft.wake(k1, 4, &mut tail)?, 0);
    ft.verify_invariants()
}

#[test]
fn requeue_full_partial_same_key_and_zero_requeue() -> Result<(), Errno> {
    let mut ft = FutexTable::new();
    let src = FutexKey::shared(100, 0x00);
    let dst = FutexKey::shared(100, 0x08);
    let mut out = [Pid(0); 8];

    // Requeue on empty source is a no-op.
    assert_eq!(ft.requeue(src, dst, 2, 3, &mut out)?, (0, 0));

    // Existing waiter on destination must stay ahead of requeued waiters.
    ft.wait(dst, Pid(100), 0, 0)?;
    for pid in [1u32, 2, 3, 4, 5] {
        ft.wait(src, Pid(pid), 0, 0)?;
    }

    // Wake 1, requeue 0 leaves remaining waiters on `src`.
    assert_eq!(ft.requeue(src, dst, 1, 0, &mut out)?, (1, 0));
    assert_eq!(out.first().copied(), Some(Pid(1)));
    assert_eq!(ft.waiter_count(src), 4);
    assert_eq!(ft.waiter_count(dst), 1);

    // Same-key requeue wakes only and reports 0 requeued.
    assert_eq!(ft.requeue(src, src, 1, 4, &mut out)?, (1, 0));
    assert_eq!(out.first().copied(), Some(Pid(2)));
    assert_eq!(ft.waiter_count(src), 3);

    // Wake 0, requeue 2 moves Pid(3), Pid(4) behind Pid(100) on `dst`.
    assert_eq!(ft.requeue(src, dst, 0, 2, &mut out)?, (0, 2));
    assert_eq!(ft.waiter_count(src), 1);
    assert_eq!(ft.waiter_count(dst), 3);
    ft.verify_invariants()?;

    assert_eq!(ft.wake(dst, 8, &mut out)?, 3);
    assert_eq!(out.get(..3), Some([Pid(100), Pid(3), Pid(4)].as_slice()));
    assert_eq!(ft.wake(src, 8, &mut out)?, 1);
    assert_eq!(out.first().copied(), Some(Pid(5)));
    assert!(ft.is_empty());
    ft.verify_invariants()
}

#[test]
fn timeout_cancellation_via_cancel_waiter_preserves_fifo_and_requeue() -> Result<(), Errno> {
    let mut a = FutexTable::new();
    let mut b = FutexTable::new();
    let k1 = FutexKey::private(Pid(7), VirtAddr(0x8000));
    let k2 = FutexKey::private(Pid(7), VirtAddr(0x8004));

    assert!(!a.cancel_waiter(Pid(999)));

    for pid in [10u32, 20, 30, 40, 50] {
        a.wait(k1, Pid(pid), 0, 0)?;
        b.wait(k1, Pid(pid), 0, 0)?;
    }
    assert_eq!(digest(&a), digest(&b));

    // Simulate timeout interrupting middle waiter (Pid(30)) and head waiter (Pid(10)).
    assert!(a.cancel_waiter(Pid(30)));
    assert!(!a.cancel_waiter(Pid(30)));
    assert_ne!(digest(&a), digest(&b));
    assert!(b.cancel_waiter(Pid(30)));
    assert_eq!(digest(&a), digest(&b));

    assert!(a.cancel_waiter(Pid(10)));
    assert!(b.cancel_waiter(Pid(10)));
    assert_eq!(a.len(), 3);

    // Timed-out waiter may immediately wait again (placed at tail with new sequence).
    a.wait(k1, Pid(10), 0, 0)?;
    b.wait(k1, Pid(10), 0, 0)?;
    assert_eq!(a.len(), 4);

    let mut out = [Pid(0); 4];
    assert_eq!(a.requeue(k1, k2, 1, 2, &mut out)?, (1, 2));
    assert_eq!(out.first().copied(), Some(Pid(20)));
    assert_eq!(a.waiter_count(k2), 2);
    assert_eq!(a.wake(k2, 4, &mut out)?, 2);
    assert_eq!(out.get(..2), Some([Pid(40), Pid(50)].as_slice()));
    assert_eq!(a.wake(k1, 4, &mut out)?, 1);
    assert_eq!(out.first().copied(), Some(Pid(10)));
    a.verify_invariants()
}

#[test]
fn capacity_saturation_and_slot_reuse() -> Result<(), Errno> {
    let mut ft = FutexTable::new();
    let k = FutexKey::shared(5, 0x100);
    assert_eq!(ft.capacity(), MAX_WAITERS);

    for i in 0..u32::try_from(MAX_WAITERS).map_err(|_| Errno::Eoverflow)? {
        ft.wait(k, Pid(i), 0, 0)?;
    }
    assert_eq!(ft.len(), MAX_WAITERS);
    assert_eq!(ft.wait(k, Pid(9999), 0, 0), Err(Errno::Enomem));

    // Free two slots (one via wake, one via timeout cancellation) and refill.
    let mut out = [Pid(0); 1];
    assert_eq!(ft.wake(k, 1, &mut out)?, 1);
    assert_eq!(out.first().copied(), Some(Pid(0)));
    assert!(ft.cancel_waiter(Pid(32)));
    assert_eq!(ft.len(), MAX_WAITERS.saturating_sub(2));

    ft.wait(k, Pid(1001), 0, 0)?;
    ft.wait(k, Pid(1002), 0, 0)?;
    assert_eq!(ft.len(), MAX_WAITERS);
    assert_eq!(ft.wait(k, Pid(1003), 0, 0), Err(Errno::Enomem));

    // Exercise public waiter struct fields.
    let sample = FutexWaiter {
        key: k,
        pid: Pid(1001),
        seq: 1,
    };
    assert_eq!(sample.pid, Pid(1001));
    assert_eq!(sample.seq, 1);
    assert_eq!(sample.key, k);

    ft.verify_invariants()
}

#[test]
fn address_space_private_keying_null_kernel_rejection_and_requeue_bounds() -> Result<(), Errno> {
    use ferrux_futex::AddressSpaceId;

    let mut ft = FutexTable::new();
    let mut out = [Pid(0); 4];

    // 1. Reject NULL and kernel-range / non-canonical VirtAddrs with Efault.
    let null_key = FutexKey::private_mm(AddressSpaceId(1), VirtAddr(0));
    let kern_key =
        FutexKey::private_mm(AddressSpaceId(1), VirtAddr(VirtAddr::KERNEL_CANONICAL_MIN));
    let noncanon_key = FutexKey::private_mm(AddressSpaceId(1), VirtAddr(0x0000_8000_0000_0000));
    for bad in [null_key, kern_key, noncanon_key] {
        assert_eq!(ft.wait(bad, Pid(1), 0, 0), Err(Errno::Efault));
        assert_eq!(ft.wake(bad, 1, &mut out), Err(Errno::Efault));
        let good = FutexKey::shared(1, 0x10);
        assert_eq!(ft.requeue(bad, good, 1, 1, &mut out), Err(Errno::Efault));
        assert_eq!(ft.requeue(good, bad, 1, 1, &mut out), Err(Errno::Efault));
    }

    // 2. Threads sharing an AddressSpaceId synchronize on the same private futex,
    // while a different AddressSpaceId at the same VirtAddr is isolated.
    let mm_a = FutexKey::private_mm(AddressSpaceId(100), VirtAddr(0x2000));
    let mm_b = FutexKey::private_mm(AddressSpaceId(200), VirtAddr(0x2000));
    ft.wait(mm_a, Pid(10), 1, 1)?;
    ft.wait(mm_a, Pid(11), 1, 1)?;
    ft.wait(mm_b, Pid(20), 1, 1)?;
    assert_eq!(ft.waiter_count(mm_a), 2);
    assert_eq!(ft.waiter_count(mm_b), 1);
    assert_eq!(ft.wake(mm_a, 2, &mut out)?, 2);
    assert_eq!(out.get(..2), Some([Pid(10), Pid(11)].as_slice()));
    assert_eq!(ft.waiter_count(mm_b), 1);
    assert_eq!(ft.wake(mm_b, 1, &mut out)?, 1);

    // 3. Requeue does not misclassify un-woken waiters as requeued when `woken_out`
    // is smaller than `max_wake`, and rejects negative/overflowing counts.
    let k1 = FutexKey::shared(50, 0x00);
    let k2 = FutexKey::shared(50, 0x04);
    for p in [1u32, 2, 3, 4] {
        ft.wait(k1, Pid(p), 0, 0)?;
    }
    let mut small_out = [Pid(0); 1];
    assert_eq!(
        ft.requeue(k1, k2, usize::MAX, 1, &mut small_out),
        Err(Errno::Einval)
    );
    assert_eq!(
        ft.requeue(k1, k2, 1, usize::MAX, &mut small_out),
        Err(Errno::Einval)
    );
    // Asking to wake 3 with room for only 1 must wake 1 and requeue 0 (leaving Pid 2,3,4 on k1).
    assert_eq!(ft.requeue(k1, k2, 3, 2, &mut small_out)?, (1, 0));
    assert_eq!(small_out, [Pid(1)]);
    assert_eq!(ft.waiter_count(k1), 3);
    assert_eq!(ft.waiter_count(k2), 0);

    ft.verify_invariants()
}
