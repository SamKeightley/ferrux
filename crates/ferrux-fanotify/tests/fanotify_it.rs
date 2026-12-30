use ferrux_fanotify::{
    FAN_ACCESS, FAN_ACCESS_PERM, FAN_CLOSE_NOWRITE, FAN_CLOSE_WRITE, FAN_MODIFY, FAN_OPEN,
    FAN_OPEN_PERM, FAN_Q_OVERFLOW, FanotifyClass, FanotifyGroup, FanotifyMarkOp,
    FanotifyResponse,
};
use ferrux_types::{DeterministicHasher, Errno, Pid};

#[test]
fn class_and_mark_filtering_rules() {
    let mut notif: FanotifyGroup<8, 8, 4> = FanotifyGroup::new(FanotifyClass::Notif);
    assert_eq!(notif.class(), FanotifyClass::Notif);

    // Permission masks rejected on FAN_CLASS_NOTIF
    assert_eq!(
        notif.mark(FanotifyMarkOp::Add, 10, FAN_OPEN_PERM),
        Err(Errno::Einval)
    );
    assert_eq!(
        notif.mark(FanotifyMarkOp::Add, 10, FAN_ACCESS_PERM),
        Err(Errno::Einval)
    );
    // Empty or unknown mask rejected
    assert_eq!(notif.mark(FanotifyMarkOp::Add, 10, 0), Err(Errno::Einval));
    assert_eq!(
        notif.mark(FanotifyMarkOp::Add, 10, 1u64 << 63),
        Err(Errno::Einval)
    );

    // Add marks for inode 10
    assert_eq!(
        notif.mark(FanotifyMarkOp::Add, 10, FAN_OPEN | FAN_MODIFY),
        Ok(())
    );
    assert_eq!(
        notif.mark(FanotifyMarkOp::Add, 10, FAN_CLOSE_WRITE),
        Ok(())
    );
    assert_eq!(notif.mark_count(), 1);

    // Unmarked inode or unmasked event is filtered out
    assert_eq!(notif.notify(99, FAN_OPEN, Pid(1)), Ok(None));
    assert_eq!(notif.notify(10, FAN_ACCESS, Pid(1)), Ok(None));
    assert_eq!(notif.notify(10, FAN_CLOSE_NOWRITE, Pid(1)), Ok(None));

    // Matched event is queued with intersection mask
    let seq = notif.notify(10, FAN_OPEN | FAN_ACCESS, Pid(42));
    assert_eq!(seq, Ok(Some(1)));
    let ev = notif.read_event();
    assert!(ev.is_some());
    if let Some(e) = ev {
        assert_eq!(e.inode, 10);
        assert_eq!(e.mask, FAN_OPEN);
        assert_eq!(e.pid, Pid(42));
        assert_eq!(e.seq, 1);
        assert!(!e.is_overflow());
        assert!(!e.is_permission());
    }

    // Partial remove clears only FAN_OPEN; remaining bits still trigger
    assert_eq!(notif.mark(FanotifyMarkOp::Remove, 10, FAN_OPEN), Ok(()));
    assert_eq!(notif.mark_count(), 1);
    assert_eq!(notif.notify(10, FAN_OPEN, Pid(1)), Ok(None));
    assert_eq!(notif.notify(10, FAN_MODIFY, Pid(2)), Ok(Some(2)));

    // Removing remaining bits drops the mark entry
    assert_eq!(
        notif.mark(FanotifyMarkOp::Remove, 10, FAN_MODIFY | FAN_CLOSE_WRITE),
        Ok(())
    );
    assert_eq!(notif.mark_count(), 0);
    assert_eq!(
        notif.mark(FanotifyMarkOp::Remove, 10, FAN_OPEN),
        Err(Errno::Enoent)
    );
}

#[test]
fn permission_events_allow_and_deny_responses() {
    let mut group: FanotifyGroup<8, 8, 4> = FanotifyGroup::new(FanotifyClass::Content);
    assert_eq!(
        group.mark(FanotifyMarkOp::Add, 7, FAN_OPEN_PERM | FAN_ACCESS_PERM),
        Ok(())
    );

    let s1 = group.notify(7, FAN_OPEN_PERM, Pid(100));
    let s2 = group.notify(7, FAN_ACCESS_PERM, Pid(101));
    assert_eq!(s1, Ok(Some(1)));
    assert_eq!(s2, Ok(Some(2)));
    assert_eq!(group.pending_count(), 2);

    // Pop events and verify permission flag
    if let Some(e1) = group.read_event() {
        assert!(e1.is_permission());
        assert_eq!(e1.mask, FAN_OPEN_PERM);
        assert_eq!(
            group.respond(e1.seq, FanotifyResponse::Allow),
            Ok(FanotifyResponse::Allow)
        );
    }
    if let Some(e2) = group.read_event() {
        assert!(e2.is_permission());
        assert_eq!(e2.mask, FAN_ACCESS_PERM);
        assert_eq!(
            group.respond(e2.seq, FanotifyResponse::Deny),
            Ok(FanotifyResponse::Deny)
        );
    }
    assert_eq!(group.pending_count(), 0);

    // Double response or unknown seq returns ENOENT
    assert_eq!(
        group.respond(1, FanotifyResponse::Allow),
        Err(Errno::Enoent)
    );
    assert_eq!(
        group.respond(999, FanotifyResponse::Deny),
        Err(Errno::Enoent)
    );

    // PreContent class also accepts permission marks
    let mut pre: FanotifyGroup<4, 4, 2> = FanotifyGroup::new(FanotifyClass::PreContent);
    assert_eq!(pre.mark(FanotifyMarkOp::Add, 1, FAN_OPEN_PERM), Ok(()));
}

#[test]
fn bounded_queue_emits_deduplicated_overflow() {
    let mut group: FanotifyGroup<4, 2, 2> = FanotifyGroup::new(FanotifyClass::Notif);
    assert_eq!(group.mark(FanotifyMarkOp::Add, 1, FAN_MODIFY), Ok(()));

    assert_eq!(group.notify(1, FAN_MODIFY, Pid(1)), Ok(Some(1)));
    assert_eq!(group.notify(1, FAN_MODIFY, Pid(2)), Ok(Some(2)));
    assert_eq!(group.queue_len(), 2);
    assert!(!group.has_overflow());

    // Next two events overflow the queue; FAN_Q_OVERFLOW is recorded once
    assert_eq!(group.notify(1, FAN_MODIFY, Pid(3)), Ok(None));
    assert_eq!(group.notify(1, FAN_MODIFY, Pid(4)), Ok(None));
    assert!(group.has_overflow());

    // Drain the two queued events first (FIFO)
    assert_eq!(group.read_event().map(|e| e.seq), Some(1));
    assert_eq!(group.read_event().map(|e| e.seq), Some(2));

    // Next read emits synthetic FAN_Q_OVERFLOW event
    let ov = group.read_event();
    assert!(ov.is_some());
    if let Some(e) = ov {
        assert!(e.is_overflow());
        assert_eq!(e.mask, FAN_Q_OVERFLOW);
        assert_eq!(e.seq, 0);
    }
    assert!(!group.has_overflow());
    assert_eq!(group.read_event(), None);
}

#[test]
fn flush_clears_all_marks_and_hash_state_is_canonical() {
    let mut g1: FanotifyGroup<8, 8, 4> = FanotifyGroup::new(FanotifyClass::Content);
    assert_eq!(g1.mark(FanotifyMarkOp::Add, 20, FAN_OPEN), Ok(()));
    assert_eq!(g1.mark(FanotifyMarkOp::Add, 5, FAN_MODIFY), Ok(()));

    let mut g2: FanotifyGroup<8, 8, 4> = FanotifyGroup::new(FanotifyClass::Content);
    assert_eq!(g2.mark(FanotifyMarkOp::Add, 5, FAN_MODIFY), Ok(()));
    assert_eq!(g2.mark(FanotifyMarkOp::Add, 20, FAN_OPEN), Ok(()));

    let mut h1 = DeterministicHasher::new();
    g1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    g2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    // Flush removes every mark
    assert_eq!(g1.mark(FanotifyMarkOp::Flush, 0, 0), Ok(()));
    assert_eq!(g1.mark_count(), 0);
    assert_eq!(g1.notify(5, FAN_MODIFY, Pid(1)), Ok(None));
    assert_eq!(g1.notify(20, FAN_OPEN, Pid(1)), Ok(None));

    let mut h3 = DeterministicHasher::new();
    g1.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
