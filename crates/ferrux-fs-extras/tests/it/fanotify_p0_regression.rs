use ferrux_fs_extras::fanotify::{
    FAN_ACCESS_PERM, FAN_MODIFY, FAN_OPEN, FAN_OPEN_PERM, FAN_Q_OVERFLOW, FanotifyClass,
    FanotifyGroup, FanotifyMarkOp, FanotifyResponse,
};
use ferrux_types::{Errno, Pid};

#[test]
fn queue_flood_never_drops_permission_events_and_fails_closed() -> Result<(), Errno> {
    let mut group: FanotifyGroup<4, 2, 4> = FanotifyGroup::new(FanotifyClass::Content);
    group.mark(
        FanotifyMarkOp::Add,
        10,
        FAN_OPEN | FAN_MODIFY | FAN_OPEN_PERM | FAN_ACCESS_PERM,
    )?;

    // Flood the 2-slot queue with async non-permission notifications.
    assert_eq!(group.notify(10, FAN_OPEN, Pid(1)), Ok(Some(1)));
    assert_eq!(group.notify(10, FAN_MODIFY, Pid(2)), Ok(Some(2)));
    assert_eq!(group.queue_len(), 2);

    // Extra async notification overflows and returns Ok(None).
    assert_eq!(group.notify(10, FAN_MODIFY, Pid(3)), Ok(None));
    assert!(group.has_overflow());

    // Permission event MUST NOT be dropped: it evicts oldest non-perm notification.
    let perm_seq1 = group.notify(10, FAN_OPEN_PERM, Pid(4))?;
    assert_eq!(perm_seq1, Some(3));
    assert_eq!(group.pending_count(), 1);

    // Second permission event evicts the remaining non-perm notification.
    let perm_seq2 = group.notify(10, FAN_ACCESS_PERM, Pid(5))?;
    assert_eq!(perm_seq2, Some(4));
    assert_eq!(group.pending_count(), 2);

    // Third permission event when queue is 100% full of permission events MUST fail closed!
    assert_eq!(group.notify(10, FAN_OPEN_PERM, Pid(6)), Err(Errno::Enospc));
    assert_eq!(group.pending_count(), 2);

    // Reading drains both preserved permission events in FIFO order, followed by FAN_Q_OVERFLOW.
    let e1 = group.read_event().ok_or(Errno::Enoent)?;
    assert_eq!(e1.seq, 3);
    assert_eq!(e1.mask, FAN_OPEN_PERM);
    assert_eq!(
        group.respond(e1.seq, FanotifyResponse::Deny),
        Ok(FanotifyResponse::Deny)
    );

    let e2 = group.read_event().ok_or(Errno::Enoent)?;
    assert_eq!(e2.seq, 4);
    assert_eq!(e2.mask, FAN_ACCESS_PERM);
    assert_eq!(
        group.respond(e2.seq, FanotifyResponse::Allow),
        Ok(FanotifyResponse::Allow)
    );

    let ov = group.read_event().ok_or(Errno::Enoent)?;
    assert_eq!(ov.mask, FAN_Q_OVERFLOW);
    Ok(())
}
