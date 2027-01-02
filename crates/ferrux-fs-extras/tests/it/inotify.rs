use ferrux_fs_extras::inotify::{
    EventName, IN_ACCESS, IN_ATTRIB, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE,
    IN_DELETE_SELF, IN_IGNORED, IN_MASK_ADD, IN_MASK_CREATE, IN_MODIFY, IN_MOVED_FROM, IN_MOVED_TO,
    IN_ONESHOT, IN_OPEN, IN_Q_OVERFLOW, Inotify, InotifyMask, WatchDescriptor,
};
use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

#[test]
fn watch_lifecycle_add_update_mask_add_and_remove() -> Result<(), Errno> {
    let mut ino: Inotify<4, 8> = Inotify::new();
    assert_eq!(ino.watch_count(), 0);
    assert!(ino.is_empty());

    // Invalid masks rejected.
    assert_eq!(ino.add_watch(10, 0), Err(Errno::Einval));
    assert_eq!(ino.add_watch(10, IN_ONESHOT), Err(Errno::Einval));
    assert_eq!(
        ino.add_watch(10, IN_OPEN | IN_MASK_ADD | IN_MASK_CREATE),
        Err(Errno::Einval)
    );

    // Add initial watch.
    let wd = ino.add_watch(10, IN_OPEN | IN_CLOSE_WRITE)?;
    assert_eq!(wd, WatchDescriptor(1));
    assert_eq!(ino.watch_count(), 1);

    // IN_MASK_CREATE rejects duplicate inode.
    assert_eq!(
        ino.add_watch(10, IN_MODIFY | IN_MASK_CREATE),
        Err(Errno::Eexist)
    );

    // IN_MASK_ADD unions new bits into existing watch.
    let wd2 = ino.add_watch(10, IN_MODIFY | IN_ATTRIB | IN_MASK_ADD)?;
    assert_eq!(wd2, wd);
    let watch = ino.get_watch(wd).ok_or(Errno::Enoent)?;
    let mask = InotifyMask::from_bits(watch.mask);
    assert!(mask.contains(IN_OPEN | IN_CLOSE_WRITE | IN_MODIFY | IN_ATTRIB));
    assert!(!mask.is_mask_add());

    // Replace without IN_MASK_ADD overwrites mask.
    let wd3 = ino.add_watch(10, IN_DELETE)?;
    assert_eq!(wd3, wd);
    let replaced = ino.get_watch(wd).ok_or(Errno::Enoent)?;
    assert_eq!(replaced.mask, IN_DELETE);

    // Remove watch emits IN_IGNORED.
    ino.remove_watch(wd, LogicalTick(5))?;
    assert_eq!(ino.watch_count(), 0);
    assert_eq!(ino.ignored_count(), 1);
    let ev = ino.read_event()?;
    assert_eq!(ev.wd, wd);
    assert_eq!(ev.mask, IN_IGNORED);
    assert_eq!(ev.tick, LogicalTick(5));

    // Removing again returns EINVAL.
    assert_eq!(ino.remove_watch(wd, LogicalTick(6)), Err(Errno::Einval));
    assert_eq!(ino.read_event(), Err(Errno::Eagain));
    ino.verify_invariants()?;
    Ok(())
}

#[test]
fn adjacent_duplicate_coalescing_preserves_distinct_events() -> Result<(), Errno> {
    let mut ino: Inotify<4, 8> = Inotify::new();
    let wd = ino.add_watch(42, IN_ACCESS | IN_MODIFY | IN_MOVED_FROM | IN_MOVED_TO)?;
    let name_a = EventName::from_bytes(b"alpha.txt")?;
    let name_b = EventName::from_bytes(b"beta.txt")?;

    // Three adjacent identical MODIFY events coalesce into one.
    assert!(ino.notify(42, IN_MODIFY, 0, name_a, LogicalTick(1))?);
    assert!(ino.notify(42, IN_MODIFY, 0, name_a, LogicalTick(2))?);
    assert!(ino.notify(42, IN_MODIFY, 0, name_a, LogicalTick(3))?);
    assert_eq!(ino.pending_len(), 1);
    assert_eq!(ino.coalesced_count(), 2);

    // Different name does NOT coalesce.
    assert!(ino.notify(42, IN_MODIFY, 0, name_b, LogicalTick(4))?);
    assert_eq!(ino.pending_len(), 2);

    // Same name again after intervening event does NOT coalesce.
    assert!(ino.notify(42, IN_MODIFY, 0, name_a, LogicalTick(5))?);
    assert_eq!(ino.pending_len(), 3);

    // Different cookie prevents coalescing for move events.
    let c1 = ino.alloc_cookie();
    let c2 = ino.alloc_cookie();
    assert_ne!(c1, c2);
    assert!(ino.notify(42, IN_MOVED_FROM, c1, name_a, LogicalTick(6))?);
    assert!(ino.notify(42, IN_MOVED_FROM, c2, name_a, LogicalTick(7))?);
    assert_eq!(ino.pending_len(), 5);
    assert_eq!(ino.coalesced_count(), 2);

    let first = ino.read_event()?;
    assert_eq!(first.wd, wd);
    assert_eq!(first.mask, IN_MODIFY);
    assert_eq!(first.name.as_bytes(), b"alpha.txt");
    assert_eq!(first.tick, LogicalTick(1));

    let second = ino.read_event()?;
    assert_eq!(second.name.as_bytes(), b"beta.txt");
    assert_eq!(ino.read_event()?.name.as_bytes(), b"alpha.txt");
    assert_eq!(ino.read_event()?.cookie, c1);
    assert_eq!(ino.read_event()?.cookie, c2);
    ino.verify_invariants()?;
    Ok(())
}

#[test]
fn oneshot_and_delete_self_auto_remove_with_ignored() -> Result<(), Errno> {
    let mut ino: Inotify<4, 8> = Inotify::new();
    let wd_once = ino.add_watch(100, IN_CREATE | IN_ONESHOT)?;
    let wd_del = ino.add_watch(200, IN_DELETE_SELF | IN_CLOSE_NOWRITE)?;

    // Non-matching event does not trigger oneshot removal.
    assert!(!ino.notify(100, IN_OPEN, 0, EventName::EMPTY, LogicalTick(1))?);
    assert_eq!(ino.watch_count(), 2);

    // Matching event fires and immediately auto-removes with IN_IGNORED.
    let file_name = EventName::from_bytes(b"created")?;
    assert!(ino.notify(100, IN_CREATE, 0, file_name, LogicalTick(2))?);
    assert_eq!(ino.watch_count(), 1);
    assert!(ino.get_watch(wd_once).is_none());

    let e1 = ino.read_event()?;
    let e2 = ino.read_event()?;
    assert_eq!((e1.wd, e1.mask), (wd_once, IN_CREATE));
    assert_eq!((e2.wd, e2.mask), (wd_once, IN_IGNORED));

    // IN_DELETE_SELF also auto-removes watch and emits IN_IGNORED.
    assert!(ino.notify(200, IN_DELETE_SELF, 0, EventName::EMPTY, LogicalTick(3))?);
    assert_eq!(ino.watch_count(), 0);
    let e3 = ino.read_event()?;
    let e4 = ino.read_event()?;
    assert_eq!((e3.wd, e3.mask), (wd_del, IN_DELETE_SELF));
    assert_eq!((e4.wd, e4.mask), (wd_del, IN_IGNORED));
    ino.verify_invariants()?;
    Ok(())
}

#[test]
fn queue_overflow_emits_explicit_q_overflow_and_recovers_after_drain() -> Result<(), Errno> {
    // QUEUE_CAP = 4 => effective_event_cap = 3 + 1 reserved IN_Q_OVERFLOW slot.
    let mut ino: Inotify<2, 4> = Inotify::new();
    assert_eq!(Inotify::<2, 4>::effective_event_cap(), 3);
    let wd = ino.add_watch(7, IN_OPEN | IN_ACCESS | IN_MODIFY | IN_ATTRIB)?;

    assert!(ino.notify(7, IN_OPEN, 0, EventName::EMPTY, LogicalTick(1))?);
    assert!(ino.notify(7, IN_ACCESS, 0, EventName::EMPTY, LogicalTick(2))?);
    assert!(ino.notify(7, IN_MODIFY, 0, EventName::EMPTY, LogicalTick(3))?);
    assert_eq!(ino.pending_len(), 3);
    assert!(!ino.has_overflowed());

    // Adjacent duplicate at capacity coalesces without triggering overflow.
    assert!(ino.notify(7, IN_MODIFY, 0, EventName::EMPTY, LogicalTick(4))?);
    assert!(!ino.has_overflowed());
    assert_eq!(ino.overflow_count(), 0);
    assert_eq!(ino.coalesced_count(), 1);

    // Next distinct event triggers a single IN_Q_OVERFLOW.
    assert!(ino.notify(7, IN_ATTRIB, 0, EventName::EMPTY, LogicalTick(5))?);
    assert!(ino.has_overflowed());
    assert_eq!(ino.overflow_count(), 1);
    assert_eq!(ino.pending_len(), 4);

    // Subsequent distinct event increments overflow_count without duplicating IN_Q_OVERFLOW.
    assert!(ino.notify(7, IN_OPEN, 0, EventName::EMPTY, LogicalTick(6))?);
    assert_eq!(ino.overflow_count(), 2);
    assert_eq!(ino.pending_len(), 4);

    // Drain in FIFO order; previously queued events are intact.
    assert_eq!(ino.read_event()?.mask, IN_OPEN);
    assert_eq!(ino.read_event()?.mask, IN_ACCESS);
    assert_eq!(ino.read_event()?.mask, IN_MODIFY);
    let ov = ino.read_event()?;
    assert_eq!(ov.wd, WatchDescriptor::OVERFLOW);
    assert_eq!(ov.mask, IN_Q_OVERFLOW);
    assert!(!ino.has_overflowed());

    // Watch table capacity enforced with ENOSPC.
    let _ = ino.add_watch(8, IN_OPEN)?;
    assert_eq!(ino.add_watch(9, IN_OPEN), Err(Errno::Enospc));
    assert!(ino.get_watch(wd).is_some());
    ino.verify_invariants()?;
    Ok(())
}

#[test]
fn deterministic_hash_state_matches_identical_replays() -> Result<(), Errno> {
    fn run_trace() -> Result<u64, Errno> {
        let mut ino: Inotify<4, 8> = Inotify::new();
        let _ = ino.add_watch(1, IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_MODIFY)?;
        let _ = ino.add_watch(2, IN_OPEN | IN_ONESHOT)?;
        let n = EventName::from_bytes(b"log.db")?;
        let _ = ino.notify(1, IN_CREATE, 0, n, LogicalTick(10))?;
        let _ = ino.notify(1, IN_MODIFY, 0, n, LogicalTick(11))?;
        let _ = ino.notify(1, IN_MODIFY, 0, n, LogicalTick(12))?;
        let _ = ino.notify(2, IN_OPEN, 0, EventName::EMPTY, LogicalTick(13))?;
        let mut hasher = DeterministicHasher::new();
        ino.hash_state(&mut hasher);
        Ok(hasher.finish())
    }

    let h1 = run_trace()?;
    let h2 = run_trace()?;
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    Ok(())
}
