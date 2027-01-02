use ferrux_fs_extras::flock::{
    ByteRange, EWOULDBLOCK, F_GETLK, F_SETLK, FlockTable, InodeId, LOCK_EX, LOCK_NB, LOCK_SH,
    LOCK_UN, LockKind, OfdId, PosixLock, PosixLockType,
};
use ferrux_types::{Errno, Pid};

fn range(start: u64, end: u64) -> ByteRange {
    match ByteRange::new(start, end) {
        Ok(r) => r,
        Err(_) => unreachable!("valid test range"),
    }
}

#[test]
fn flock_shared_exclusive_upgrade_downgrade() {
    let mut tbl: FlockTable = FlockTable::new();
    let ino = InodeId(10);
    let ofd1 = OfdId(1);
    let ofd2 = OfdId(2);

    // Two OFDs can hold LOCK_SH concurrently.
    assert_eq!(tbl.flock(ino, ofd1, LOCK_SH), Ok(()));
    assert_eq!(tbl.flock(ino, ofd2, LOCK_SH), Ok(()));
    assert_eq!(tbl.flock_count(), 2);

    // Upgrading ofd1 to LOCK_EX fails while ofd2 holds LOCK_SH.
    assert_eq!(tbl.flock(ino, ofd1, LOCK_EX | LOCK_NB), Err(EWOULDBLOCK));
    assert_eq!(tbl.flock_for(ino, ofd1), Some(LockKind::Shared));

    // Once ofd2 unlocks, ofd1 upgrades to LOCK_EX cleanly.
    assert_eq!(tbl.flock(ino, ofd2, LOCK_UN), Ok(()));
    assert_eq!(tbl.flock(ino, ofd1, LOCK_EX | LOCK_NB), Ok(()));
    assert_eq!(tbl.flock_for(ino, ofd1), Some(LockKind::Exclusive));

    // ofd2 cannot acquire LOCK_SH or LOCK_EX while ofd1 holds LOCK_EX.
    assert_eq!(tbl.flock(ino, ofd2, LOCK_SH | LOCK_NB), Err(EWOULDBLOCK));
    assert_eq!(tbl.flock(ino, ofd2, LOCK_EX | LOCK_NB), Err(EWOULDBLOCK));

    // Downgrade ofd1 back to LOCK_SH allows ofd2 to take LOCK_SH.
    assert_eq!(tbl.flock(ino, ofd1, LOCK_SH), Ok(()));
    assert_eq!(tbl.flock_for(ino, ofd1), Some(LockKind::Shared));
    assert_eq!(tbl.flock(ino, ofd2, LOCK_SH | LOCK_NB), Ok(()));

    // Closing ofd1 releases only ofd1's lock.
    assert_eq!(tbl.flock_release_ofd(ofd1), 1);
    assert_eq!(tbl.flock_for(ino, ofd1), None);
    assert_eq!(tbl.flock_for(ino, ofd2), Some(LockKind::Shared));

    // Reject invalid flag combinations.
    assert_eq!(tbl.flock(ino, ofd1, LOCK_SH | LOCK_EX), Err(Errno::Einval));
    assert_eq!(tbl.flock(ino, ofd1, 0), Err(Errno::Einval));
}

#[test]
fn posix_range_splitting_and_coalescing() {
    let mut tbl: FlockTable = FlockTable::new();
    let ino = InodeId(42);
    let p1 = Pid(100);

    // Lock [0, 100) exclusive.
    assert_eq!(
        tbl.fcntl_setlk(
            ino,
            &PosixLock::new(PosixLockType::Write, range(0, 100), p1)
        ),
        Ok(())
    );
    assert_eq!(tbl.posix_lock_count(), 1);

    // Unlock middle [30, 60) -> splits into [0, 30) and [60, 100).
    assert_eq!(
        tbl.fcntl_setlk(
            ino,
            &PosixLock::new(PosixLockType::Unlock, range(30, 60), p1)
        ),
        Ok(())
    );
    assert_eq!(tbl.posix_lock_count(), 2);

    let got: Vec<(u64, u64, LockKind)> = tbl
        .posix_locks()
        .map(|e| (e.range.start, e.range.end, e.kind))
        .collect();
    assert_eq!(
        got,
        vec![(0, 30, LockKind::Exclusive), (60, 100, LockKind::Exclusive),]
    );

    // Re-lock middle [30, 60) exclusive -> coalesces back into [0, 100).
    assert_eq!(
        tbl.fcntl_setlk(
            ino,
            &PosixLock::new(PosixLockType::Write, range(30, 60), p1)
        ),
        Ok(())
    );
    assert_eq!(tbl.posix_lock_count(), 1);
    let got: Vec<(u64, u64, LockKind)> = tbl
        .posix_locks()
        .map(|e| (e.range.start, e.range.end, e.kind))
        .collect();
    assert_eq!(got, vec![(0, 100, LockKind::Exclusive)]);

    // Downgrade middle [20, 80) to shared -> splits into W[0,20), R[20,80), W[80,100).
    assert_eq!(
        tbl.fcntl_setlk(ino, &PosixLock::new(PosixLockType::Read, range(20, 80), p1)),
        Ok(())
    );
    let got: Vec<(u64, u64, LockKind)> = tbl
        .posix_locks()
        .map(|e| (e.range.start, e.range.end, e.kind))
        .collect();
    assert_eq!(
        got,
        vec![
            (0, 20, LockKind::Exclusive),
            (20, 80, LockKind::Shared),
            (80, 100, LockKind::Exclusive),
        ]
    );
}

#[test]
fn posix_getlk_conflict_reporting_and_owner_isolation() {
    let mut tbl: FlockTable = FlockTable::new();
    let ino = InodeId(7);
    let p1 = Pid(1);
    let p2 = Pid(2);

    let req1 = PosixLock::new(PosixLockType::Write, range(10, 50), p1);
    assert_eq!(tbl.fcntl_cmd(ino, F_SETLK, &req1), Ok(req1));

    // Same owner probing own lock sees F_UNLCK.
    let self_probe = PosixLock::new(PosixLockType::Write, range(20, 30), p1);
    let res = tbl.fcntl_cmd(ino, F_GETLK, &self_probe);
    assert_eq!(
        res,
        Ok(PosixLock::new(PosixLockType::Unlock, range(20, 30), p1))
    );

    // Other owner probing overlapping range gets p1's conflicting lock.
    let other_read = PosixLock::new(PosixLockType::Read, range(40, 60), p2);
    let res = tbl.fcntl_cmd(ino, F_GETLK, &other_read);
    assert_eq!(
        res,
        Ok(PosixLock::new(PosixLockType::Write, range(10, 50), p1))
    );
    assert_eq!(tbl.fcntl_setlk(ino, &other_read), Err(EWOULDBLOCK));

    // Non-overlapping adjacent range [50, 80) succeeds for p2.
    let adjacent = PosixLock::new(PosixLockType::Write, range(50, 80), p2);
    assert_eq!(tbl.fcntl_setlk(ino, &adjacent), Ok(()));

    // Owner close cleanup releases all locks for p1 across inodes.
    let ino2 = InodeId(8);
    assert_eq!(
        tbl.fcntl_setlk(ino2, &PosixLock::new(PosixLockType::Read, range(0, 16), p1)),
        Ok(())
    );
    assert_eq!(tbl.release_owner(p1), 2);
    assert_eq!(tbl.posix_lock_count(), 1);

    // Now p2's probe on [10, 50) sees F_UNLCK.
    let probe_after = PosixLock::new(PosixLockType::Write, range(10, 50), p2);
    assert_eq!(
        tbl.fcntl_cmd(ino, F_GETLK, &probe_after),
        Ok(PosixLock::new(PosixLockType::Unlock, range(10, 50), p2))
    );
}

#[test]
fn deterministic_state_hash_independent_of_insertion_order() {
    let mut t1: FlockTable = FlockTable::new();
    let mut t2: FlockTable = FlockTable::new();

    let ino = InodeId(99);
    let p1 = Pid(11);
    let p2 = Pid(22);

    assert_eq!(t1.flock(ino, OfdId(1), LOCK_SH), Ok(()));
    assert_eq!(t1.flock(ino, OfdId(2), LOCK_SH), Ok(()));
    assert_eq!(
        t1.fcntl_setlk(ino, &PosixLock::new(PosixLockType::Read, range(0, 10), p1)),
        Ok(())
    );
    assert_eq!(
        t1.fcntl_setlk(ino, &PosixLock::new(PosixLockType::Read, range(20, 30), p2)),
        Ok(())
    );

    assert_eq!(t2.flock(ino, OfdId(2), LOCK_SH), Ok(()));
    assert_eq!(t2.flock(ino, OfdId(1), LOCK_SH), Ok(()));
    assert_eq!(
        t2.fcntl_setlk(ino, &PosixLock::new(PosixLockType::Read, range(20, 30), p2)),
        Ok(())
    );
    assert_eq!(
        t2.fcntl_setlk(ino, &PosixLock::new(PosixLockType::Read, range(0, 10), p1)),
        Ok(())
    );

    assert_eq!(t1.state_hash(), t2.state_hash());
}
