#![forbid(unsafe_code)]

use ferrux_futex::{
    FUTEX_OWNER_DIED, FUTEX_WAITERS, FUTEX_WAITV_MAX, FutexKey, FutexTable, FutexWaitvEntry,
    PiFutexTable, PiLockOutcome, RobustListEntry, RobustListHead, RobustListRegistry, WaitvTable,
};
use ferrux_types::{Errno, Pid, VirtAddr};

#[test]
fn robust_list_registration_and_exit_marks_owner_died_and_wakes() -> Result<(), Errno> {
    let mut reg = RobustListRegistry::new();
    let mut ft = FutexTable::new();

    // Unaligned head/pending addresses are rejected.
    assert_eq!(
        RobustListHead::new(VirtAddr(0x1002), 0, None),
        Err(Errno::Einval)
    );
    assert_eq!(
        RobustListHead::new(VirtAddr(0x1000), 0, Some(VirtAddr(0x2001))),
        Err(Errno::Einval)
    );

    let head = RobustListHead::new(VirtAddr(0x1000), 8, Some(VirtAddr(0x2000)))?;
    reg.set_robust_list(Pid(10), head)?;
    assert_eq!(reg.len(), 1);
    assert_eq!(reg.get_robust_list(Pid(10)), Some(head));
    reg.verify_invariants()?;

    // Update existing registration in place without growing len.
    let head2 = RobustListHead::new(VirtAddr(0x3000), 16, None)?;
    reg.set_robust_list(Pid(10), head2)?;
    assert_eq!(reg.len(), 1);
    assert_eq!(reg.get_robust_list(Pid(10)), Some(head2));

    let k_owned = FutexKey::shared(1, 0x00);
    let k_other = FutexKey::shared(1, 0x04);
    ft.wait(k_owned, Pid(20), 10 | FUTEX_WAITERS, 10 | FUTEX_WAITERS)?;
    ft.wait(k_owned, Pid(21), 10 | FUTEX_WAITERS, 10 | FUTEX_WAITERS)?;

    let mut entries = [
        RobustListEntry {
            key: k_owned,
            word: 10 | FUTEX_WAITERS,
        },
        RobustListEntry {
            key: k_other,
            word: 99,
        },
    ];
    let mut woken = [Pid(0); 4];
    let report = reg.exit_robust_list(Pid(10), &mut entries, &mut ft, &mut woken)?;
    assert_eq!(report.entries_processed, 2);
    assert_eq!(report.owner_died_marked, 1);
    assert_eq!(report.waiters_woken, 1);
    assert!(!report.truncated);
    assert_eq!(woken.first(), Some(&Pid(20)));
    assert_eq!(entries[0].word, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    assert_eq!(entries[1].word, 99);
    assert!(reg.is_empty());
    assert_eq!(reg.verify_invariants(), Ok(()));
    assert_eq!(ft.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn pi_futex_priority_inheritance_boosts_and_hands_off() -> Result<(), Errno> {
    let mut pi = PiFutexTable::new();
    let k = FutexKey::private(Pid(1), VirtAddr(0x5000));
    let bad = FutexKey::private(Pid(1), VirtAddr(0x5002));

    assert_eq!(pi.lock_pi(bad, Pid(1), 50), Err(Errno::Einval));
    assert_eq!(pi.lock_pi(k, Pid(1), 100)?, PiLockOutcome::Acquired);
    assert_eq!(pi.owner_of(k), Some(Pid(1)));
    assert_eq!(pi.effective_owner_prio(k), Some(100));

    // Recursive lock by owner fails with Ebusy.
    assert_eq!(pi.lock_pi(k, Pid(1), 100), Err(Errno::Ebusy));

    // Lower-urgency waiter (prio 120) does not lower effective priority.
    assert_eq!(
        pi.lock_pi(k, Pid(2), 120)?,
        PiLockOutcome::Blocked {
            owner: Pid(1),
            boosted_owner_prio: 100,
        }
    );

    // Higher-urgency waiter (prio 20) boosts owner from 100 -> 20.
    assert_eq!(
        pi.lock_pi(k, Pid(3), 20)?,
        PiLockOutcome::Blocked {
            owner: Pid(1),
            boosted_owner_prio: 20,
        }
    );
    assert_eq!(
        pi.lock_pi(k, Pid(4), 20)?,
        PiLockOutcome::Blocked {
            owner: Pid(1),
            boosted_owner_prio: 20,
        }
    );
    pi.verify_invariants()?;

    // Non-owner unlock fails with Eperm.
    assert_eq!(pi.unlock_pi(k, Pid(3)), Err(Errno::Eperm));

    // Unlock wakes Pid(3) (prio 20, older seq than Pid(4)), keeping boosted_prio 20 due to Pid(4).
    assert_eq!(pi.unlock_pi(k, Pid(1))?, Some((Pid(3), 20)));
    assert_eq!(pi.owner_of(k), Some(Pid(3)));
    pi.verify_invariants()?;

    // Unlock wakes Pid(4) (prio 20).
    assert_eq!(pi.unlock_pi(k, Pid(3))?, Some((Pid(4), 20)));
    // Unlock wakes Pid(2) (prio 120).
    assert_eq!(pi.unlock_pi(k, Pid(4))?, Some((Pid(2), 120)));
    // Final unlock frees lock.
    assert_eq!(pi.unlock_pi(k, Pid(2))?, None);
    assert_eq!(pi.lock_count(), 0);
    assert_eq!(pi.waiter_count(), 0);
    pi.verify_invariants()?;
    Ok(())
}

#[test]
fn waitv_multi_key_wait_and_atomic_wakeup_teardown() -> Result<(), Errno> {
    let mut wv = WaitvTable::new();
    let k1 = FutexKey::shared(10, 0x00);
    let k2 = FutexKey::shared(10, 0x04);
    let k3 = FutexKey::shared(10, 0x08);

    // Empty slice rejected.
    assert_eq!(wv.waitv(Pid(1), &[]), Err(Errno::Einval));
    // Oversized slice rejected.
    let too_many = [FutexWaitvEntry {
        key: k1,
        current_val: 0,
        expected_val: 0,
    }; FUTEX_WAITV_MAX + 1];
    assert_eq!(wv.waitv(Pid(1), &too_many), Err(Errno::Einval));

    // Any value mismatch fails atomically with Eagain without enqueueing.
    let mismatch = [
        FutexWaitvEntry {
            key: k1,
            current_val: 1,
            expected_val: 1,
        },
        FutexWaitvEntry {
            key: k2,
            current_val: 2,
            expected_val: 1,
        },
    ];
    assert_eq!(wv.waitv(Pid(1), &mismatch), Err(Errno::Eagain));
    assert!(wv.is_empty());

    // Valid multi-key wait on k1 and k2 for Pid(1), k2 and k3 for Pid(2).
    wv.waitv(
        Pid(1),
        &[
            FutexWaitvEntry {
                key: k1,
                current_val: 0,
                expected_val: 0,
            },
            FutexWaitvEntry {
                key: k2,
                current_val: 0,
                expected_val: 0,
            },
        ],
    )?;
    wv.waitv(
        Pid(2),
        &[
            FutexWaitvEntry {
                key: k2,
                current_val: 0,
                expected_val: 0,
            },
            FutexWaitvEntry {
                key: k3,
                current_val: 0,
                expected_val: 0,
            },
        ],
    )?;
    assert_eq!(wv.len(), 2);
    wv.verify_invariants()?;

    // Signalling k2 wakes Pid(1) first (FIFO), tearing down its k1 subscription too.
    let mut out = [Pid(0); 1];
    assert_eq!(wv.wake_key(k2, 1, &mut out)?, 1);
    assert_eq!(out[0], Pid(1));
    assert_eq!(wv.len(), 1);
    assert_eq!(wv.wake_key(k1, 1, &mut out)?, 0);

    // Signalling k3 wakes Pid(2).
    assert_eq!(wv.wake_key(k3, 1, &mut out)?, 1);
    assert_eq!(out[0], Pid(2));
    assert!(wv.is_empty());
    wv.verify_invariants()?;
    Ok(())
}
