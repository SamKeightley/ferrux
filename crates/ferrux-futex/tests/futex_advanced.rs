use ferrux_futex::{
    cancel_waitv, futex_waitv, FutexKey, FutexTable, FutexWaitvEntry, PiFutexTable,
    RobustFutexEntry, RobustListHead, RobustListTable, RobustRecovery, FUTEX_OWNER_DIED,
    FUTEX_WAITERS, FUTEX_WAITV_MAX,
};
use ferrux_types::{DeterministicHasher, Errno, Pid, VirtAddr};

#[test]
fn robust_list_register_and_exit_recovery() {
    let mut rtable = RobustListTable::new();
    let mut ftable = FutexTable::new();
    let dying = Pid(10);
    let waiter = Pid(11);
    let key_waited = FutexKey::shared(1, 0x10);
    let key_idle = FutexKey::shared(1, 0x14);
    let key_other = FutexKey::shared(1, 0x18);

    let head = RobustListHead {
        list: VirtAddr(0x6000_0000),
        futex_offset: 8,
        list_op_pending: VirtAddr(0),
    };
    assert_eq!(rtable.set_robust_list(dying, head), Ok(()));
    assert_eq!(rtable.get_robust_list(dying), Ok(head));
    assert_eq!(rtable.get_robust_list(Pid(999)), Err(Errno::Esrch));

    assert_eq!(ftable.wait(key_waited, waiter, 1, 1), Ok(()));

    let mut held = [
        RobustFutexEntry {
            key: key_waited,
            word: FUTEX_WAITERS | dying.0,
        },
        RobustFutexEntry {
            key: key_idle,
            word: dying.0,
        },
        RobustFutexEntry {
            key: key_other,
            word: 42, // owned by someone else, untouched
        },
    ];
    let mut out = [RobustRecovery {
        key: key_idle,
        new_word: 0,
        woken: 0,
    }; 4];

    let n = rtable
        .exit_robust_list(dying, &mut held, &mut ftable, &mut out)
        .expect("exit_robust_list");
    assert_eq!(n, 2);
    assert_eq!(held[0].word, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    assert_eq!(held[1].word, FUTEX_OWNER_DIED);
    assert_eq!(held[2].word, 42);
    assert_eq!(out[0].woken, 1);
    assert_eq!(out[1].woken, 0);
    assert!(ftable.is_empty());
    assert!(rtable.is_empty());
}

#[test]
fn pi_futex_boosts_owner_and_transfers_to_highest_priority_waiter() {
    let mut pi = PiFutexTable::new();
    let k = FutexKey::private(Pid(1), VirtAddr(0x3000));

    // Owner acquires at priority 20 (lower numeric value = higher priority).
    assert_eq!(pi.lock_pi(k, Pid(1), 20), Ok(None));
    assert_eq!(pi.lock_pi(k, Pid(1), 20), Err(Errno::Ebusy));
    assert_eq!(pi.trylock_pi(k, Pid(2), 10), Err(Errno::Eagain));
    assert_eq!(pi.unlock_pi(k, Pid(2)), Err(Errno::Eperm));

    // Waiter 2 at prio 15 boosts owner to 15; waiter 3 at prio 5 boosts to 5.
    assert_eq!(pi.lock_pi(k, Pid(2), 15), Ok(Some(15)));
    assert_eq!(pi.lock_pi(k, Pid(3), 5), Ok(Some(5)));
    assert_eq!(pi.lock_pi(k, Pid(4), 5), Ok(Some(5))); // tie on prio 5, queued after Pid(3)

    let state = pi.get(k).expect("pi state");
    assert_eq!(state.owner_base_prio, 20);
    assert_eq!(state.owner_effective_prio, 5);
    assert_eq!(state.waiter_count(), 3);

    // Unlock transfers to Pid(3) (prio 5, FIFO tie-break before Pid(4)).
    assert_eq!(pi.unlock_pi(k, Pid(1)), Ok(Some(Pid(3))));
    assert_eq!(pi.unlock_pi(k, Pid(3)), Ok(Some(Pid(4))));
    assert_eq!(pi.unlock_pi(k, Pid(4)), Ok(Some(Pid(2))));
    assert_eq!(pi.unlock_pi(k, Pid(2)), Ok(None));
    assert!(pi.is_empty());

    let mut h1 = DeterministicHasher::new();
    let mut h2 = DeterministicHasher::new();
    pi.hash_state(&mut h1);
    PiFutexTable::new().hash_state(&mut h2);
    assert_ne!(h1.finish(), 0);
}

#[test]
fn futex_waitv_validates_atomically_and_cancels_cleanly() {
    let mut ft = FutexTable::new();
    let k1 = FutexKey::shared(2, 0x00);
    let k2 = FutexKey::shared(2, 0x04);
    let bad_align = FutexKey::shared(2, 0x02);

    assert_eq!(futex_waitv(&mut ft, Pid(1), &[]), Err(Errno::Einval));
    assert_eq!(
        futex_waitv(
            &mut ft,
            Pid(1),
            &[FutexWaitvEntry {
                key: bad_align,
                current_val: 0,
                expected_val: 0,
                flags: 0,
            }]
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        futex_waitv(
            &mut ft,
            Pid(1),
            &[FutexWaitvEntry {
                key: k1,
                current_val: 0,
                expected_val: 0,
                flags: 1,
            }]
        ),
        Err(Errno::Einval)
    );

    // Mismatch on second entry leaves zero partial waiter state.
    let mismatch = [
        FutexWaitvEntry {
            key: k1,
            current_val: 1,
            expected_val: 1,
            flags: 0,
        },
        FutexWaitvEntry {
            key: k2,
            current_val: 2,
            expected_val: 9,
            flags: 0,
        },
    ];
    assert_eq!(futex_waitv(&mut ft, Pid(1), &mismatch), Err(Errno::Eagain));
    assert!(ft.is_empty());

    let matched = [
        FutexWaitvEntry {
            key: k1,
            current_val: 1,
            expected_val: 1,
            flags: 0,
        },
        FutexWaitvEntry {
            key: k2,
            current_val: 2,
            expected_val: 2,
            flags: 0,
        },
    ];
    assert_eq!(futex_waitv(&mut ft, Pid(1), &matched), Ok(2));
    assert_eq!(ft.len(), 1);
    assert!(cancel_waitv(&mut ft, Pid(1)));
    assert!(ft.is_empty());

    let too_many = [FutexWaitvEntry {
        key: k1,
        current_val: 0,
        expected_val: 0,
        flags: 0,
    }; FUTEX_WAITV_MAX + 1];
    assert_eq!(futex_waitv(&mut ft, Pid(1), &too_many), Err(Errno::Einval));
    assert_eq!(ft.verify_invariants(), Ok(()));
}
