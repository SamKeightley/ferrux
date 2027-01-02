// SPDX-License-Identifier: GPL-2.0-only
use ferrux_shm::{
    FIFO_BUF_SIZE, FifoTable, IPC_PRIVATE, IpcExtrasState, MQ_MAX_MSG_SIZE, MQ_MAX_MSGS,
    MQ_MAX_PRIO, MqTable, SHM_MAX_SEG_SIZE, ShmTable,
};
use ferrux_types::{Errno, LogicalTick, Pid};

#[test]
fn shm_posix_lifecycle_refcount_and_deferred_destroy() {
    let mut shm: ShmTable = ShmTable::new();
    let p1 = Pid(10);
    let p2 = Pid(20);

    let id = shm
        .create_posix(b"/demo", 64, p1, true, LogicalTick(1))
        .unwrap();
    assert_eq!(shm.len(), 1);
    assert_eq!(
        shm.create_posix(b"/demo", 64, p1, true, LogicalTick(2)),
        Err(Errno::Eexist)
    );
    assert_eq!(shm.open_posix(b"/demo"), Ok(id));

    shm.attach(id, p1, true, LogicalTick(3)).unwrap();
    shm.attach(id, p2, false, LogicalTick(4)).unwrap();
    assert_eq!(shm.attach(id, p1, true, LogicalTick(5)), Err(Errno::Eexist));
    assert_eq!(shm.get(id).unwrap().nattch(), 2);

    // Writer writes; reader reads; read-only attachment cannot write.
    assert_eq!(shm.write(id, p1, 0, b"hello shm").unwrap(), 9);
    assert_eq!(shm.write(id, p2, 0, b"nope"), Err(Errno::Eacces));
    let mut buf = [0u8; 16];
    assert_eq!(shm.read(id, p2, 0, &mut buf).unwrap(), 16);
    assert_eq!(buf.get(..9), Some(&b"hello shm"[..]));

    // Deferred destroy while nattch > 0.
    assert_eq!(shm.destroy(id), Ok(false));
    assert!(shm.get(id).unwrap().is_marked_for_destroy());
    assert_eq!(
        shm.attach(id, Pid(30), false, LogicalTick(6)),
        Err(Errno::Enoent)
    );
    assert_eq!(shm.detach(id, p1, LogicalTick(7)), Ok(false));
    assert_eq!(shm.get(id).unwrap().nattch(), 1);
    assert_eq!(shm.detach(id, p2, LogicalTick(8)), Ok(true));
    assert!(shm.is_empty());
    assert!(shm.verify_invariants());
}

#[test]
fn shm_sysv_private_and_bounds() {
    let mut shm: ShmTable = ShmTable::new();
    let p = Pid(1);
    let id1 = shm
        .create_sysv(IPC_PRIVATE, 128, p, false, LogicalTick(1))
        .unwrap();
    let id2 = shm
        .create_sysv(IPC_PRIVATE, 128, p, false, LogicalTick(2))
        .unwrap();
    assert_ne!(id1, id2);
    assert_eq!(
        shm.create_sysv(42, 0, p, true, LogicalTick(3)),
        Err(Errno::Einval)
    );
    assert_eq!(
        shm.create_sysv(
            42,
            SHM_MAX_SEG_SIZE.saturating_add(1),
            p,
            true,
            LogicalTick(3)
        ),
        Err(Errno::Einval)
    );
    let named = shm.create_sysv(42, 32, p, true, LogicalTick(4)).unwrap();
    assert_eq!(shm.open_sysv(42), Ok(named));
    assert_eq!(shm.destroy(named), Ok(true));
    assert_eq!(shm.open_sysv(42), Err(Errno::Enoent));
    assert!(shm.verify_invariants());
}

#[test]
fn fifo_ring_wraparound_eof_and_epipe() {
    let mut fifos: FifoTable = FifoTable::new();
    let id = fifos.mkfifo(b"/tmp/pipe0").unwrap();
    assert_eq!(fifos.mkfifo(b"/tmp/pipe0"), Err(Errno::Eexist));

    // Write without readers => Epipe.
    let w = fifos.open(b"/tmp/pipe0", false, true).unwrap();
    assert_eq!(w, id);
    assert_eq!(fifos.write(w, b"abc", true), Err(Errno::Epipe));

    // Open reader, fill ring buffer completely, test Eagain, wrap around.
    let r = fifos.open(b"/tmp/pipe0", true, false).unwrap();
    assert_eq!(r, id);
    let chunk = [0x5Au8; FIFO_BUF_SIZE];
    assert_eq!(fifos.write(w, &chunk, true), Ok(FIFO_BUF_SIZE));
    assert_eq!(fifos.write(w, b"x", true), Err(Errno::Eagain));

    let mut out = [0u8; 64];
    assert_eq!(fifos.read(r, &mut out, true), Ok(64));
    assert_eq!(fifos.write(w, b"wrap!", true), Ok(5));
    assert!(fifos.verify_invariants());

    // Close writer, drain remaining bytes, then observe EOF (Ok(0)).
    assert_eq!(fifos.close(w, false, true), Ok(false));
    let mut drain = [0u8; FIFO_BUF_SIZE];
    let n = fifos.read(r, &mut drain, true).unwrap();
    assert_eq!(n, FIFO_BUF_SIZE.saturating_sub(64).saturating_add(5));
    assert_eq!(drain.get(n.saturating_sub(5)..n), Some(&b"wrap!"[..]));
    assert_eq!(fifos.read(r, &mut out, true), Ok(0));

    // Unlink while reader still open, then close reader => reclaimed.
    assert_eq!(fifos.unlink(b"/tmp/pipe0"), Ok(false));
    assert_eq!(fifos.close(r, true, false), Ok(true));
    assert!(fifos.is_empty());
    assert!(fifos.verify_invariants());
}

#[test]
fn mq_priority_order_fifo_tie_break_and_limits() {
    let mut mqs: MqTable = MqTable::new();
    let id = mqs.create(b"/jobs", 4, 32, true).unwrap();
    assert_eq!(mqs.create(b"/jobs", 4, 32, true), Err(Errno::Eexist));

    // Invalid prio / oversize payload.
    assert_eq!(
        mqs.mq_send(
            id,
            Pid(1),
            b"x",
            MQ_MAX_PRIO.saturating_add(1),
            LogicalTick(1)
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        mqs.mq_send(id, Pid(1), &[0u8; MQ_MAX_MSG_SIZE], 1, LogicalTick(2)),
        Err(Errno::E2big)
    );

    // Enqueue mixed priorities with ties.
    mqs.mq_send(id, Pid(1), b"low", 1, LogicalTick(1)).unwrap();
    mqs.mq_send(id, Pid(2), b"hi-1", 10, LogicalTick(2))
        .unwrap();
    mqs.mq_send(id, Pid(3), b"med", 5, LogicalTick(3)).unwrap();
    mqs.mq_send(id, Pid(4), b"hi-2", 10, LogicalTick(4))
        .unwrap();
    assert_eq!(
        mqs.mq_send(id, Pid(5), b"full", 31, LogicalTick(5)),
        Err(Errno::Eagain)
    );
    assert!(mqs.verify_invariants());

    let mut dst = [0u8; 32];
    let (n, prio, sender) = mqs.mq_receive(id, &mut dst).unwrap();
    assert_eq!(
        (dst.get(..n), prio, sender),
        (Some(&b"hi-1"[..]), 10, Pid(2))
    );
    let (n, prio, sender) = mqs.mq_receive(id, &mut dst).unwrap();
    assert_eq!(
        (dst.get(..n), prio, sender),
        (Some(&b"hi-2"[..]), 10, Pid(4))
    );
    let (n, prio, sender) = mqs.mq_receive(id, &mut dst).unwrap();
    assert_eq!((dst.get(..n), prio, sender), (Some(&b"med"[..]), 5, Pid(3)));
    let (n, prio, sender) = mqs.mq_receive(id, &mut dst).unwrap();
    assert_eq!((dst.get(..n), prio, sender), (Some(&b"low"[..]), 1, Pid(1)));
    assert_eq!(mqs.mq_receive(id, &mut dst), Err(Errno::Eagain));

    // Reject invalid queue parameters.
    assert_eq!(mqs.create(b"/bad", 0, 16, true), Err(Errno::Einval));
    assert_eq!(
        mqs.create(b"/bad", MQ_MAX_MSGS.saturating_add(1), 16, true),
        Err(Errno::Einval)
    );
    assert_eq!(mqs.unlink(b"/jobs"), Ok(false));
    assert_eq!(mqs.close(id), Ok(true));
    assert!(mqs.is_empty());
    assert!(mqs.verify_invariants());
}

#[test]
fn deterministic_state_hash_matches_identical_replay() {
    fn run_trace() -> (u64, bool) {
        let mut s = IpcExtrasState::new();
        let seg = s
            .shm
            .create_posix(b"/s", 64, Pid(1), true, LogicalTick(10))
            .unwrap();
        s.shm.attach(seg, Pid(1), true, LogicalTick(11)).unwrap();
        s.shm.write(seg, Pid(1), 4, b"det").unwrap();

        let fifo = s.fifos.mkfifo(b"/f").unwrap();
        let _ = s.fifos.open(b"/f", true, true).unwrap();
        s.fifos.write(fifo, b"ring", true).unwrap();

        let mq = s.mqs.create(b"/q", 4, 16, true).unwrap();
        s.mqs
            .mq_send(mq, Pid(2), b"msg", 7, LogicalTick(12))
            .unwrap();

        (s.hash_state(), s.verify_invariants())
    }

    let (h1, ok1) = run_trace();
    let (h2, ok2) = run_trace();
    assert!(ok1 && ok2);
    assert_eq!(h1, h2);
}
