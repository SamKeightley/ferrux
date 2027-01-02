// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-sem`.

use ferrux_sysv_ipc::sem::{
    IPC_CREAT, IPC_EXCL, IPC_NOWAIT, IPC_PRIVATE, SEM_MAX_OPS_PER_CALL, SEM_MAX_PER_SET,
    SEM_MAX_SETS, SEM_MAX_UNDO_PIDS, SEM_UNDO, SEMVMX, SemBuf, SemCmd, SemCtlResult, SemOpOutcome,
    SemTable,
};
use ferrux_types::{Errno, LogicalTick, Pid};

#[test]
fn semget_private_creat_excl_and_stat_rmid() {
    let mut table = SemTable::new();
    let t1 = LogicalTick(100);
    let t2 = LogicalTick(200);

    // IPC_PRIVATE always creates a distinct set.
    let p1 = table.semget(IPC_PRIVATE, 2, 0o600, t1).unwrap();
    let p2 = table.semget(IPC_PRIVATE, 2, 0o600, t1).unwrap();
    assert_ne!(p1, p2);

    // Named key missing without IPC_CREAT -> ENOENT.
    assert_eq!(table.semget(42, 3, 0o644, t1), Err(Errno::Enoent));

    // Create named key with IPC_CREAT | IPC_EXCL.
    let k1 = table
        .semget(42, 3, IPC_CREAT | IPC_EXCL | 0o640, t1)
        .unwrap();
    // Repeating with IPC_CREAT | IPC_EXCL -> EEXIST.
    assert_eq!(
        table.semget(42, 3, IPC_CREAT | IPC_EXCL | 0o640, t1),
        Err(Errno::Eexist)
    );
    // Lookup without IPC_EXCL returns the same handle.
    assert_eq!(table.semget(42, 2, IPC_CREAT | 0o640, t2), Ok(k1));
    // Requesting more semaphores than created -> EINVAL.
    assert_eq!(table.semget(42, 4, 0o640, t2), Err(Errno::Einval));

    // IPC_STAT reflects key, mode, nsems, and timestamps.
    match table.semctl(k1, SemCmd::IpcStat, t2).unwrap() {
        SemCtlResult::Stat(st) => {
            assert_eq!(st.key, 42);
            assert_eq!(st.mode, 0o640);
            assert_eq!(st.nsems, 3);
            assert_eq!(st.otime, LogicalTick(0));
            assert_eq!(st.ctime, t1);
        }
        other => panic!("unexpected result: {other:?}"),
    }

    // IPC_RMID removes the set and invalidates stale handles.
    assert_eq!(table.semctl(k1, SemCmd::IpcRmid, t2), Ok(SemCtlResult::Ok));
    assert_eq!(table.semctl(k1, SemCmd::IpcStat, t2), Err(Errno::Einval));
    assert_eq!(table.verify_invariants(), Ok(()));
}

#[test]
fn atomic_multi_op_rollback_on_block_and_errors() {
    let mut table = SemTable::new();
    let id = table.semget(IPC_PRIVATE, 3, 0o600, LogicalTick(1)).unwrap();
    assert_eq!(
        table.semctl(id, SemCmd::SetAll(&[5, 2, 0]), LogicalTick(2)),
        Ok(SemCtlResult::Ok)
    );
    let hash_before = table.hash_state();

    // First op succeeds (+3 on sem 0), second op blocks (-5 on sem 1).
    let ops_block = [SemBuf::new(0, 3, 0), SemBuf::new(1, -5, 0)];
    assert_eq!(
        table.semop(id, Pid(10), &ops_block, LogicalTick(3)),
        Ok(SemOpOutcome::WouldBlock)
    );
    assert_eq!(table.hash_state(), hash_before);

    // Same batch with IPC_NOWAIT on the blocking op -> EAGAIN and full rollback.
    let ops_nowait = [SemBuf::new(0, 3, 0), SemBuf::new(1, -5, IPC_NOWAIT)];
    assert_eq!(
        table.semop(id, Pid(10), &ops_nowait, LogicalTick(4)),
        Err(Errno::Eagain)
    );
    assert_eq!(table.hash_state(), hash_before);

    // Overflow beyond SEMVMX on the second op -> ERANGE and full rollback.
    assert_eq!(
        table.semctl(
            id,
            SemCmd::SetVal {
                semnum: 2,
                val: SEMVMX
            },
            LogicalTick(5)
        ),
        Ok(SemCtlResult::Ok)
    );
    let hash_before_overflow = table.hash_state();
    let ops_overflow = [SemBuf::new(0, 1, 0), SemBuf::new(2, 1, 0)];
    assert_eq!(
        table.semop(id, Pid(10), &ops_overflow, LogicalTick(6)),
        Err(Errno::Erange)
    );
    assert_eq!(table.hash_state(), hash_before_overflow);

    // Invalid sem_num on second op -> EINVAL and full rollback.
    let ops_bad_idx = [SemBuf::new(0, 1, 0), SemBuf::new(9, 1, 0)];
    assert_eq!(
        table.semop(id, Pid(10), &ops_bad_idx, LogicalTick(7)),
        Err(Errno::Einval)
    );
    assert_eq!(table.hash_state(), hash_before_overflow);

    // Valid atomic multi-op batch commits all operations together.
    let ops_ok = [SemBuf::new(0, -2, 0), SemBuf::new(1, 4, 0)];
    assert_eq!(
        table.semop(id, Pid(10), &ops_ok, LogicalTick(8)),
        Ok(SemOpOutcome::Completed)
    );
    match table.semctl(id, SemCmd::GetAll, LogicalTick(8)).unwrap() {
        SemCtlResult::All { values, nsems } => {
            assert_eq!(nsems, 3);
            assert_eq!(values.get(..nsems), Some(&[3, 6, SEMVMX][..]));
        }
        other => panic!("unexpected result: {other:?}"),
    }
    assert_eq!(table.verify_invariants(), Ok(()));
}

#[test]
fn sem_undo_tracks_per_pid_and_rolls_back_on_exit() {
    let mut table = SemTable::new();
    let id = table.semget(IPC_PRIVATE, 2, 0o600, LogicalTick(1)).unwrap();
    assert_eq!(
        table.semctl(id, SemCmd::SetAll(&[10, 1]), LogicalTick(2)),
        Ok(SemCtlResult::Ok)
    );

    // PID 1 takes 4 from sem 0 and adds 2 to sem 1 with SEM_UNDO.
    let p1_ops = [SemBuf::new(0, -4, SEM_UNDO), SemBuf::new(1, 2, SEM_UNDO)];
    assert_eq!(
        table.semop(id, Pid(1), &p1_ops, LogicalTick(3)),
        Ok(SemOpOutcome::Completed)
    );

    // PID 2 takes 3 from sem 0 with SEM_UNDO.
    let p2_ops = [SemBuf::new(0, -3, SEM_UNDO)];
    assert_eq!(
        table.semop(id, Pid(2), &p2_ops, LogicalTick(4)),
        Ok(SemOpOutcome::Completed)
    );

    assert_eq!(
        table.semctl(id, SemCmd::GetVal { semnum: 0 }, LogicalTick(4)),
        Ok(SemCtlResult::Val(3))
    );
    assert_eq!(
        table.semctl(id, SemCmd::GetVal { semnum: 1 }, LogicalTick(4)),
        Ok(SemCtlResult::Val(3))
    );

    // PID 1 exits -> sem 0 restored by +4 (to 7), sem 1 restored by -2 (to 1).
    table.exit_process(Pid(1));
    assert_eq!(
        table.semctl(id, SemCmd::GetVal { semnum: 0 }, LogicalTick(5)),
        Ok(SemCtlResult::Val(7))
    );
    assert_eq!(
        table.semctl(id, SemCmd::GetVal { semnum: 1 }, LogicalTick(5)),
        Ok(SemCtlResult::Val(1))
    );

    // Exiting PID 1 a second time is a no-op.
    table.exit_process(Pid(1));
    assert_eq!(
        table.semctl(id, SemCmd::GetVal { semnum: 0 }, LogicalTick(6)),
        Ok(SemCtlResult::Val(7))
    );

    // SETVAL clears remaining SEM_UNDO adjustment for sem 0 so PID 2 exit does not shift it.
    assert_eq!(
        table.semctl(id, SemCmd::SetVal { semnum: 0, val: 20 }, LogicalTick(7)),
        Ok(SemCtlResult::Ok)
    );
    table.exit_process(Pid(2));
    assert_eq!(
        table.semctl(id, SemCmd::GetVal { semnum: 0 }, LogicalTick(8)),
        Ok(SemCtlResult::Val(20))
    );
    assert_eq!(table.verify_invariants(), Ok(()));
}

#[test]
fn wait_for_zero_semantics() {
    let mut table = SemTable::new();
    let id = table.semget(IPC_PRIVATE, 1, 0o600, LogicalTick(1)).unwrap();

    // Initially zero: wait-for-zero succeeds immediately.
    assert_eq!(
        table.semop(id, Pid(5), &[SemBuf::new(0, 0, IPC_NOWAIT)], LogicalTick(2)),
        Ok(SemOpOutcome::Completed)
    );

    // Raise to 1: wait-for-zero blocks (WouldBlock or EAGAIN with IPC_NOWAIT).
    assert_eq!(
        table.semop(id, Pid(5), &[SemBuf::new(0, 1, 0)], LogicalTick(3)),
        Ok(SemOpOutcome::Completed)
    );
    assert_eq!(
        table.semop(id, Pid(5), &[SemBuf::new(0, 0, 0)], LogicalTick(4)),
        Ok(SemOpOutcome::WouldBlock)
    );
    assert_eq!(
        table.semop(id, Pid(5), &[SemBuf::new(0, 0, IPC_NOWAIT)], LogicalTick(5)),
        Err(Errno::Eagain)
    );

    // Decrement back to 0 and wait-for-zero in the same atomic batch succeeds.
    let batch = [SemBuf::new(0, -1, 0), SemBuf::new(0, 0, IPC_NOWAIT)];
    assert_eq!(
        table.semop(id, Pid(5), &batch, LogicalTick(6)),
        Ok(SemOpOutcome::Completed)
    );
    assert_eq!(table.verify_invariants(), Ok(()));
}

#[test]
fn capacity_errors_and_deterministic_hash() {
    let mut t1 = SemTable::new();
    let mut t2 = SemTable::new();

    // nsems out of bounds.
    assert_eq!(
        t1.semget(IPC_PRIVATE, 0, 0o600, LogicalTick(0)),
        Err(Errno::Einval)
    );
    assert_eq!(
        t1.semget(IPC_PRIVATE, SEM_MAX_PER_SET + 1, 0o600, LogicalTick(0)),
        Err(Errno::Einval)
    );

    // Fill SemTable to SEM_MAX_SETS -> ENOSPC on next allocation.
    let mut first_id = None;
    for i in 0..SEM_MAX_SETS {
        let tick = LogicalTick(i as u64);
        let id1 = t1
            .semget(i as i32 + 100, 1, IPC_CREAT | 0o600, tick)
            .unwrap();
        let id2 = t2
            .semget(i as i32 + 100, 1, IPC_CREAT | 0o600, tick)
            .unwrap();
        assert_eq!(id1, id2);
        if first_id.is_none() {
            first_id = Some(id1);
        }
    }
    assert_eq!(
        t1.semget(IPC_PRIVATE, 1, 0o600, LogicalTick(999)),
        Err(Errno::Enospc)
    );
    assert_eq!(t1.hash_state(), t2.hash_state());

    // Too many ops in a single semop -> E2BIG.
    let id = first_id.unwrap();
    let too_many = [SemBuf::new(0, 0, 0); SEM_MAX_OPS_PER_CALL + 1];
    assert_eq!(
        t1.semop(id, Pid(1), &too_many, LogicalTick(1000)),
        Err(Errno::E2big)
    );

    // Exhaust SEM_MAX_UNDO_PIDS -> ENOSPC (with clean rollback).
    for pid in 0..SEM_MAX_UNDO_PIDS {
        assert_eq!(
            t1.semop(
                id,
                Pid(pid as u32 + 1),
                &[SemBuf::new(0, 1, SEM_UNDO)],
                LogicalTick(1001 + pid as u64),
            ),
            Ok(SemOpOutcome::Completed)
        );
    }
    let hash_before_undo_full = t1.hash_state();
    assert_eq!(
        t1.semop(
            id,
            Pid(999),
            &[SemBuf::new(0, 1, SEM_UNDO)],
            LogicalTick(2000),
        ),
        Err(Errno::Enospc)
    );
    assert_eq!(t1.hash_state(), hash_before_undo_full);
    assert_eq!(t1.verify_invariants(), Ok(()));
}
