use ferrux_sysv_ipc::mqueue::{
    MQ_PRIO_MAX, MqAttr, MqError, MqTable, O_CREAT, O_EXCL, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY,
};
use ferrux_types::{LogicalTick, Pid};

#[test]
fn priority_ordering_and_fifo_tie_breaking() -> Result<(), MqError> {
    let mut mq: MqTable<4, 8, 8, 32> = MqTable::new();
    let d = mq.mq_open(
        b"/prio",
        O_CREAT | O_EXCL | O_RDWR | O_NONBLOCK,
        Some(MqAttr::new(8, 32)),
        Pid(1),
        LogicalTick(10),
    )?;

    mq.mq_send(d, b"low-1", 1, LogicalTick(11))?;
    mq.mq_send(d, b"high-1", 10, LogicalTick(12))?;
    mq.mq_send(d, b"mid-1", 5, LogicalTick(13))?;
    mq.mq_send(d, b"high-2", 10, LogicalTick(14))?;
    mq.mq_send(d, b"low-2", 1, LogicalTick(15))?;
    mq.mq_send(d, b"max-1", MQ_PRIO_MAX, LogicalTick(16))?;
    mq.mq_send(d, b"mid-2", 5, LogicalTick(17))?;

    let mut buf = [0u8; 32];
    let expected: [(&[u8], u32); 7] = [
        (b"max-1", MQ_PRIO_MAX),
        (b"high-1", 10),
        (b"high-2", 10),
        (b"mid-1", 5),
        (b"mid-2", 5),
        (b"low-1", 1),
        (b"low-2", 1),
    ];

    for (exp_bytes, exp_prio) in expected {
        let (len, prio) = mq.mq_receive(d, &mut buf, LogicalTick(20))?;
        assert_eq!(prio, exp_prio);
        assert_eq!(buf.get(..len), Some(exp_bytes));
    }

    assert_eq!(
        mq.mq_receive(d, &mut buf, LogicalTick(21)),
        Err(MqError::Eagain)
    );
    assert!(mq.verify_invariants());
    Ok(())
}

#[test]
fn unlink_while_open_defers_reclamation_and_allows_recreate() -> Result<(), MqError> {
    let mut mq: MqTable<4, 8, 4, 16> = MqTable::new();
    let d1 = mq.mq_open(
        b"/jobs",
        O_CREAT | O_EXCL | O_RDWR,
        Some(MqAttr::new(4, 16)),
        Pid(10),
        LogicalTick(1),
    )?;
    let d2 = mq.mq_open(b"/jobs", O_RDONLY, None, Pid(11), LogicalTick(2))?;

    mq.mq_send(d1, b"old-msg", 3, LogicalTick(3))?;
    mq.mq_unlink(b"/jobs")?;

    // Unlinked name is no longer visible in the namespace.
    assert_eq!(
        mq.mq_open(b"/jobs", O_RDONLY, None, Pid(12), LogicalTick(4)),
        Err(MqError::Enoent)
    );
    assert_eq!(mq.mq_unlink(b"/jobs"), Err(MqError::Enoent));
    assert_eq!(mq.linked_queue_count(), 0);
    assert_eq!(mq.queue_count(), 1);
    assert!(mq.verify_invariants());

    // Recreating the same name produces a distinct queue while the old one stays alive.
    let d_new = mq.mq_open(
        b"/jobs",
        O_CREAT | O_EXCL | O_RDWR,
        Some(MqAttr::new(4, 16)),
        Pid(13),
        LogicalTick(5),
    )?;
    mq.mq_send(d_new, b"new-msg", 7, LogicalTick(6))?;
    assert_eq!(mq.linked_queue_count(), 1);
    assert_eq!(mq.queue_count(), 2);

    // Existing open descriptor still reads from the unlinked queue.
    let mut buf = [0u8; 16];
    let (n_old, p_old) = mq.mq_receive(d2, &mut buf, LogicalTick(7))?;
    assert_eq!((buf.get(..n_old), p_old), (Some(b"old-msg".as_slice()), 3));

    // Closing one of the two descriptors keeps the unlinked queue alive.
    mq.mq_close(d1)?;
    assert_eq!(mq.queue_count(), 2);
    assert_eq!(
        mq.mq_receive(d2, &mut buf, LogicalTick(8)),
        Err(MqError::Eagain)
    );
    assert!(mq.verify_invariants());

    // Closing the last descriptor reclaims the unlinked queue immediately.
    mq.mq_close(d2)?;
    assert_eq!(mq.queue_count(), 1);
    assert_eq!(mq.linked_queue_count(), 1);
    assert!(mq.verify_invariants());

    // The recreated queue is untouched.
    let (n_new, p_new) = mq.mq_receive(d_new, &mut buf, LogicalTick(9))?;
    assert_eq!((buf.get(..n_new), p_new), (Some(b"new-msg".as_slice()), 7));
    mq.mq_close(d_new)?;
    assert_eq!(mq.open_descriptor_count(), 0);
    assert!(mq.verify_invariants());
    Ok(())
}

#[test]
fn limit_errors_and_validation() -> Result<(), MqError> {
    let mut mq: MqTable<2, 3, 2, 8> = MqTable::new();

    // Missing queue without O_CREAT -> ENOENT.
    assert_eq!(
        mq.mq_open(b"/missing", O_RDONLY, None, Pid(1), LogicalTick(1)),
        Err(MqError::Enoent)
    );

    // Invalid names -> EINVAL.
    assert_eq!(
        mq.mq_open(b"noslash", O_CREAT | O_RDWR, None, Pid(1), LogicalTick(1)),
        Err(MqError::Einval)
    );
    assert_eq!(
        mq.mq_open(b"/", O_CREAT | O_RDWR, None, Pid(1), LogicalTick(1)),
        Err(MqError::Einval)
    );
    assert_eq!(
        mq.mq_open(b"/a/b", O_CREAT | O_RDWR, None, Pid(1), LogicalTick(1)),
        Err(MqError::Einval)
    );

    let q1 = mq.mq_open(
        b"/q1",
        O_CREAT | O_EXCL | O_RDWR | O_NONBLOCK,
        Some(MqAttr::new(2, 8)),
        Pid(1),
        LogicalTick(2),
    )?;
    // Duplicate with O_CREAT | O_EXCL -> EEXIST.
    assert_eq!(
        mq.mq_open(
            b"/q1",
            O_CREAT | O_EXCL | O_RDWR,
            None,
            Pid(1),
            LogicalTick(3),
        ),
        Err(MqError::Eexist)
    );

    // Queue table capacity -> ENOSPC.
    let q2 = mq.mq_open(
        b"/q2",
        O_CREAT | O_EXCL | O_WRONLY,
        Some(MqAttr::new(2, 8)),
        Pid(1),
        LogicalTick(4),
    )?;
    assert_eq!(
        mq.mq_open(b"/q3", O_CREAT | O_RDWR, None, Pid(1), LogicalTick(5)),
        Err(MqError::Enospc)
    );

    // Descriptor table capacity -> EMFILE.
    let q1_ro = mq.mq_open(b"/q1", O_RDONLY, None, Pid(2), LogicalTick(6))?;
    assert_eq!(
        mq.mq_open(b"/q1", O_RDONLY, None, Pid(3), LogicalTick(7)),
        Err(MqError::Emfile)
    );

    // EMSGSIZE on oversized send and undersized receive buffer (checked before EAGAIN).
    assert_eq!(
        mq.mq_send(q1, b"123456789", 0, LogicalTick(8)),
        Err(MqError::Emsgsize)
    );
    let mut small = [0u8; 4];
    assert_eq!(
        mq.mq_receive(q1, &mut small, LogicalTick(9)),
        Err(MqError::Emsgsize)
    );

    // Priority bounds -> EINVAL.
    assert_eq!(
        mq.mq_send(q1, b"ok", MQ_PRIO_MAX.saturating_add(1), LogicalTick(10)),
        Err(MqError::Einval)
    );

    // Full queue -> EAGAIN.
    mq.mq_send(q1, b"one", 0, LogicalTick(11))?;
    mq.mq_send(q1, b"two", 0, LogicalTick(12))?;
    assert_eq!(
        mq.mq_send(q1, b"three", 0, LogicalTick(13)),
        Err(MqError::Eagain)
    );

    // Access mode enforcement -> EBADF.
    assert_eq!(
        mq.mq_send(q1_ro, b"nope", 0, LogicalTick(14)),
        Err(MqError::Ebadf)
    );
    let mut buf = [0u8; 8];
    assert_eq!(
        mq.mq_receive(q2, &mut buf, LogicalTick(15)),
        Err(MqError::Ebadf)
    );

    // Zero-length message round-trip after draining one slot.
    let (n, _) = mq.mq_receive(q1_ro, &mut buf, LogicalTick(16))?;
    assert_eq!(n, 3);
    mq.mq_send(q1, b"", 5, LogicalTick(17))?;
    let (n0, p0) = mq.mq_receive(q1_ro, &mut buf, LogicalTick(18))?;
    assert_eq!((n0, p0), (0, 5));

    // Stale descriptor after close -> EBADF.
    mq.mq_close(q1_ro)?;
    assert_eq!(mq.mq_getattr(q1_ro), Err(MqError::Ebadf));
    assert!(mq.verify_invariants());
    Ok(())
}

#[test]
fn getattr_setattr_and_deterministic_hash_state() -> Result<(), MqError> {
    fn run_scenario() -> Result<u64, MqError> {
        let mut mq: MqTable<4, 4, 4, 16> = MqTable::new();
        let d = mq.mq_open(
            b"/events",
            O_CREAT | O_RDWR,
            Some(MqAttr::new(4, 16)),
            Pid(42),
            LogicalTick(100),
        )?;
        let initial = mq.mq_getattr(d)?;
        assert_eq!(initial.mq_flags, 0);
        assert_eq!(initial.mq_maxmsg, 4);
        assert_eq!(initial.mq_msgsize, 16);
        assert_eq!(initial.mq_curmsgs, 0);

        let prev = mq.mq_setattr(
            d,
            MqAttr {
                mq_flags: O_NONBLOCK,
                ..initial
            },
        )?;
        assert_eq!(prev.mq_flags, 0);
        assert_eq!(mq.mq_getattr(d)?.mq_flags, O_NONBLOCK);
        assert_eq!(
            mq.mq_setattr(
                d,
                MqAttr {
                    mq_flags: O_CREAT,
                    ..initial
                },
            ),
            Err(MqError::Einval)
        );

        mq.mq_send(d, b"alpha", 2, LogicalTick(101))?;
        mq.mq_send(d, b"beta", 4, LogicalTick(102))?;
        assert_eq!(mq.mq_getattr(d)?.mq_curmsgs, 2);
        assert!(mq.verify_invariants());
        Ok(mq.hash_state())
    }

    let h1 = run_scenario()?;
    let h2 = run_scenario()?;
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    Ok(())
}
