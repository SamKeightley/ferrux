// SPDX-License-Identifier: GPL-2.0-only

use ferrux_msg::{
    IPC_CREAT, IPC_EXCL, IPC_NOWAIT, IPC_PRIVATE, IPC_RMID, IPC_STAT, MSG_EXCEPT,
    MSG_MAX_PER_QUEUE, MSG_NOERROR, MSGMAX, MSGMNI, MsgError, MsgTable,
};
use ferrux_types::{LogicalTick, Pid};

#[test]
fn msgget_private_creat_excl_semantics() {
    let mut table = MsgTable::new();
    let t0 = LogicalTick(10);

    // Non-existent key without IPC_CREAT -> Enoent
    assert_eq!(table.msgget(42, 0o600, t0), Err(MsgError::Enoent));

    // Create with IPC_CREAT
    let q1 = table.msgget(42, IPC_CREAT | 0o640, t0);
    assert!(q1.is_ok());
    let q1 = q1.unwrap_or(-1);

    // Reopen existing key succeeds
    assert_eq!(table.msgget(42, 0o600, t0), Ok(q1));
    assert_eq!(table.msgget(42, IPC_CREAT | 0o600, t0), Ok(q1));

    // IPC_CREAT | IPC_EXCL on existing key -> Eexist
    assert_eq!(
        table.msgget(42, IPC_CREAT | IPC_EXCL | 0o600, t0),
        Err(MsgError::Eexist)
    );

    // IPC_PRIVATE always allocates a fresh queue
    let p1 = table.msgget(IPC_PRIVATE, 0o600, t0).unwrap_or(-1);
    let p2 = table.msgget(IPC_PRIVATE, 0o600, t0).unwrap_or(-1);
    assert_ne!(p1, q1);
    assert_ne!(p2, p1);

    // IPC_STAT preserves key and permission mode
    let ds = table.msgctl(q1, IPC_STAT, t0).unwrap_or(None);
    assert!(ds.is_some());
    if let Some(ds) = ds {
        assert_eq!(ds.key, 42);
        assert_eq!(ds.mode, 0o640);
        assert_eq!(ds.msg_qnum, 0);
        assert_eq!(ds.msg_cbytes, 0);
        assert_eq!(ds.msg_ctime, t0);
    }

    assert!(table.verify_invariants());
}

#[test]
fn mtype_selection_rules_fifo_exact_and_negative_range() {
    let mut table = MsgTable::new();
    let q = table
        .msgget(100, IPC_CREAT | 0o600, LogicalTick(1))
        .unwrap_or(-1);
    let sender = Pid(7);
    let receiver = Pid(8);

    // Enqueue: (5, "a"), (2, "b"), (4, "c"), (2, "d"), (9, "e")
    assert_eq!(
        table.msgsnd(q, 5, b"a", 0, sender, LogicalTick(2)),
        Ok(())
    );
    assert_eq!(
        table.msgsnd(q, 2, b"b", 0, sender, LogicalTick(3)),
        Ok(())
    );
    assert_eq!(
        table.msgsnd(q, 4, b"c", 0, sender, LogicalTick(4)),
        Ok(())
    );
    assert_eq!(
        table.msgsnd(q, 2, b"d", 0, sender, LogicalTick(5)),
        Ok(())
    );
    assert_eq!(
        table.msgsnd(q, 9, b"e", 0, sender, LogicalTick(6)),
        Ok(())
    );

    let mut buf = [0u8; 32];

    // msgtyp < 0: lowest mtype <= |msgtyp| (<= 4) -> first mtype=2 ("b")
    let r = table.msgrcv(q, -4, &mut buf, 0, receiver, LogicalTick(7));
    assert_eq!(r, Ok((2, 1)));
    assert_eq!(buf.get(..1), Some(b"b".as_slice()));

    // msgtyp < 0 again: next lowest mtype <= 4 -> second mtype=2 ("d", FIFO tie-break)
    let r = table.msgrcv(q, -4, &mut buf, 0, receiver, LogicalTick(8));
    assert_eq!(r, Ok((2, 1)));
    assert_eq!(buf.get(..1), Some(b"d".as_slice()));

    // msgtyp > 0: exact match for 9 ("e")
    let r = table.msgrcv(q, 9, &mut buf, 0, receiver, LogicalTick(9));
    assert_eq!(r, Ok((9, 1)));
    assert_eq!(buf.get(..1), Some(b"e".as_slice()));

    // No message with mtype == 99 -> Enomsg
    assert_eq!(
        table.msgrcv(q, 99, &mut buf, IPC_NOWAIT, receiver, LogicalTick(10)),
        Err(MsgError::Enomsg)
    );

    // msgtyp == 0: first remaining message in FIFO order -> (5, "a")
    let r = table.msgrcv(q, 0, &mut buf, 0, receiver, LogicalTick(11));
    assert_eq!(r, Ok((5, 1)));
    assert_eq!(buf.get(..1), Some(b"a".as_slice()));

    // Last remaining message -> (4, "c")
    let r = table.msgrcv(q, 0, &mut buf, 0, receiver, LogicalTick(12));
    assert_eq!(r, Ok((4, 1)));
    assert_eq!(buf.get(..1), Some(b"c".as_slice()));

    // Empty queue -> Enomsg
    assert_eq!(
        table.msgrcv(q, 0, &mut buf, IPC_NOWAIT, receiver, LogicalTick(13)),
        Err(MsgError::Enomsg)
    );

    let ds = table.msgctl(q, IPC_STAT, LogicalTick(13)).unwrap_or(None);
    if let Some(ds) = ds {
        assert_eq!(ds.msg_lspid, sender);
        assert_eq!(ds.msg_lrpid, receiver);
        assert_eq!(ds.msg_stime, LogicalTick(6));
        assert_eq!(ds.msg_rtime, LogicalTick(12));
        assert_eq!(ds.msg_qnum, 0);
        assert_eq!(ds.msg_cbytes, 0);
    }

    assert!(table.verify_invariants());
}

#[test]
fn msg_except_skips_matching_mtype() {
    let mut table = MsgTable::new();
    let q = table
        .msgget(200, IPC_CREAT | 0o600, LogicalTick(1))
        .unwrap_or(-1);

    assert_eq!(
        table.msgsnd(q, 1, b"skip-1", 0, Pid(1), LogicalTick(2)),
        Ok(())
    );
    assert_eq!(
        table.msgsnd(q, 1, b"skip-2", 0, Pid(1), LogicalTick(3)),
        Ok(())
    );
    assert_eq!(
        table.msgsnd(q, 3, b"take-me", 0, Pid(1), LogicalTick(4)),
        Ok(())
    );

    let mut buf = [0u8; 32];
    let r = table.msgrcv(
        q,
        1,
        &mut buf,
        MSG_EXCEPT | IPC_NOWAIT,
        Pid(2),
        LogicalTick(5),
    );
    assert_eq!(r, Ok((3, 7)));
    assert_eq!(buf.get(..7), Some(b"take-me".as_slice()));

    // Only mtype=1 remains, so MSG_EXCEPT for 1 returns Enomsg
    assert_eq!(
        table.msgrcv(
            q,
            1,
            &mut buf,
            MSG_EXCEPT | IPC_NOWAIT,
            Pid(2),
            LogicalTick(6)
        ),
        Err(MsgError::Enomsg)
    );

    assert!(table.verify_invariants());
}

#[test]
fn msg_noerror_truncates_otherwise_e2big_keeps_message() {
    let mut table = MsgTable::new();
    let q = table
        .msgget(300, IPC_CREAT | 0o600, LogicalTick(1))
        .unwrap_or(-1);

    assert_eq!(
        table.msgsnd(q, 10, b"hello world", 0, Pid(1), LogicalTick(2)),
        Ok(())
    );

    let mut small = [0u8; 5];

    // Without MSG_NOERROR -> E2big and message remains queued
    assert_eq!(
        table.msgrcv(q, 10, &mut small, IPC_NOWAIT, Pid(2), LogicalTick(3)),
        Err(MsgError::E2big)
    );
    let ds = table.msgctl(q, IPC_STAT, LogicalTick(3)).unwrap_or(None);
    assert_eq!(ds.map(|d| (d.msg_qnum, d.msg_cbytes)), Some((1, 11)));

    // With MSG_NOERROR -> truncates to buffer length and removes message
    assert_eq!(
        table.msgrcv(
            q,
            10,
            &mut small,
            MSG_NOERROR | IPC_NOWAIT,
            Pid(2),
            LogicalTick(4)
        ),
        Ok((10, 5))
    );
    assert_eq!(&small, b"hello");

    let ds = table.msgctl(q, IPC_STAT, LogicalTick(4)).unwrap_or(None);
    assert_eq!(ds.map(|d| (d.msg_qnum, d.msg_cbytes)), Some((0, 0)));
    assert!(table.verify_invariants());
}

#[test]
fn byte_limit_and_queue_capacity_enforcement() {
    let mut table = MsgTable::with_qbytes(16);
    let q = table
        .msgget(400, IPC_CREAT | 0o600, LogicalTick(1))
        .unwrap_or(-1);

    // Invalid mtype and oversized single message -> Einval
    assert_eq!(
        table.msgsnd(q, 0, b"bad", 0, Pid(1), LogicalTick(2)),
        Err(MsgError::Einval)
    );
    assert_eq!(
        table.msgsnd(q, -5, b"bad", 0, Pid(1), LogicalTick(2)),
        Err(MsgError::Einval)
    );
    let huge = [0xABu8; MSGMAX + 1];
    assert_eq!(
        table.msgsnd(q, 1, &huge, 0, Pid(1), LogicalTick(2)),
        Err(MsgError::Einval)
    );

    // Fill up to 16 bytes
    assert_eq!(
        table.msgsnd(q, 1, b"0123456789", 0, Pid(1), LogicalTick(3)),
        Ok(())
    );
    assert_eq!(
        table.msgsnd(q, 1, b"abcdef", 0, Pid(1), LogicalTick(4)),
        Ok(())
    );

    // Even 1 extra byte exceeds msg_qbytes=16 -> Eagain
    assert_eq!(
        table.msgsnd(q, 1, b"x", IPC_NOWAIT, Pid(1), LogicalTick(5)),
        Err(MsgError::Eagain)
    );

    // Zero-byte message still allowed while under MSG_MAX_PER_QUEUE
    assert_eq!(
        table.msgsnd(q, 1, b"", IPC_NOWAIT, Pid(1), LogicalTick(6)),
        Ok(())
    );

    // Fill remaining count slots with zero-byte messages
    for _ in 3..MSG_MAX_PER_QUEUE {
        assert_eq!(
            table.msgsnd(q, 1, b"", IPC_NOWAIT, Pid(1), LogicalTick(7)),
            Ok(())
        );
    }
    assert_eq!(
        table.msgsnd(q, 1, b"", IPC_NOWAIT, Pid(1), LogicalTick(8)),
        Err(MsgError::Eagain)
    );

    // Queue table limit (MSGMNI)
    for idx in 1..MSGMNI {
        let key = i32::try_from(400 + idx).unwrap_or(500);
        assert!(
            table
                .msgget(key, IPC_CREAT | 0o600, LogicalTick(9))
                .is_ok()
        );
    }
    assert_eq!(
        table.msgget(999, IPC_CREAT | 0o600, LogicalTick(10)),
        Err(MsgError::Enospc)
    );
    assert!(table.verify_invariants());
}

#[test]
fn ipc_rmid_returns_eidrm_and_hash_state_is_deterministic() {
    let run = || {
        let mut t = MsgTable::new();
        let q = t
            .msgget(777, IPC_CREAT | 0o600, LogicalTick(1))
            .unwrap_or(-1);
        let _ = t.msgsnd(q, 3, b"alpha", 0, Pid(10), LogicalTick(2));
        let _ = t.msgsnd(q, 1, b"beta", 0, Pid(10), LogicalTick(3));
        let h_before = t.hash_state();
        let _ = t.msgctl(q, IPC_RMID, LogicalTick(4));
        let h_after = t.hash_state();
        (t, q, h_before, h_after)
    };

    let (mut t1, q1, h1_before, h1_after) = run();
    let (t2, _q2, h2_before, h2_after) = run();

    assert_eq!(h1_before, h2_before);
    assert_eq!(h1_after, h2_after);
    assert_ne!(h1_before, h1_after);
    assert_eq!(t1, t2);

    // Removed queue returns Eidrm for all operations
    let mut buf = [0u8; 16];
    assert_eq!(t1.msgctl(q1, IPC_STAT, LogicalTick(5)), Err(MsgError::Eidrm));
    assert_eq!(t1.msgctl(q1, IPC_RMID, LogicalTick(5)), Err(MsgError::Eidrm));
    assert_eq!(
        t1.msgsnd(q1, 1, b"x", IPC_NOWAIT, Pid(1), LogicalTick(5)),
        Err(MsgError::Eidrm)
    );
    assert_eq!(
        t1.msgrcv(q1, 0, &mut buf, IPC_NOWAIT, Pid(1), LogicalTick(5)),
        Err(MsgError::Eidrm)
    );

    // Never-allocated id returns Einval
    assert_eq!(
        t1.msgctl(9999, IPC_STAT, LogicalTick(5)),
        Err(MsgError::Einval)
    );

    // Re-creating the same key allocates a fresh distinct id; old id remains Eidrm
    let q_new = t1
        .msgget(777, IPC_CREAT | 0o600, LogicalTick(6))
        .unwrap_or(-1);
    assert_ne!(q_new, q1);
    assert_eq!(t1.msgctl(q1, IPC_STAT, LogicalTick(6)), Err(MsgError::Eidrm));
    assert!(table_verify_helper(&t1));
}

fn table_verify_helper(t: &MsgTable) -> bool {
    t.verify_invariants()
}
