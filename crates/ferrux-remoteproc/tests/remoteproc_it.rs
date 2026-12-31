use ferrux_remoteproc::{RprocState, RprocTable};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn boot_shutdown_attach_detach_lifecycle() {
    let mut table = RprocTable::<4>::new();
    assert!(table.is_empty());

    assert_eq!(table.register(1, RprocState::Offline, true), Ok(()));
    assert_eq!(table.register(2, RprocState::Detached, false), Ok(()));
    assert_eq!(table.len(), 2);

    // Boot -> Shutdown cycle
    assert_eq!(table.boot(1), Ok(()));
    assert_eq!(table.get(1).map(|e| e.state), Some(RprocState::Running));
    assert_eq!(table.get(1).map(|e| e.power_count), Some(1));
    assert_eq!(table.boot(1), Err(Errno::Ebusy));

    assert_eq!(table.shutdown(1), Ok(()));
    assert_eq!(table.get(1).map(|e| e.state), Some(RprocState::Offline));
    assert_eq!(table.get(1).map(|e| e.power_count), Some(0));

    // Attach -> Detach -> Boot cycle
    assert_eq!(table.attach(2), Ok(()));
    assert_eq!(table.get(2).map(|e| e.state), Some(RprocState::Attached));
    assert_eq!(table.get(2).map(|e| e.power_count), Some(1));
    assert_eq!(table.attach(2), Err(Errno::Ebusy));

    assert_eq!(table.detach(2), Ok(()));
    assert_eq!(table.get(2).map(|e| e.state), Some(RprocState::Detached));
    assert_eq!(table.get(2).map(|e| e.power_count), Some(0));

    assert_eq!(table.boot(2), Ok(()));
    assert_eq!(table.get(2).map(|e| e.state), Some(RprocState::Running));
}

#[test]
fn crash_and_recovery_transitions() {
    let mut table = RprocTable::<4>::new();
    assert_eq!(table.register(10, RprocState::Offline, true), Ok(()));
    assert_eq!(table.register(20, RprocState::Detached, false), Ok(()));

    assert_eq!(table.boot(10), Ok(()));
    assert_eq!(table.report_crash(10), Ok(()));
    assert_eq!(table.get(10).map(|e| e.state), Some(RprocState::Crashed));
    assert_eq!(table.get(10).map(|e| e.crash_count), Some(1));

    assert_eq!(table.recover(10), Ok(()));
    assert_eq!(table.get(10).map(|e| e.state), Some(RprocState::Running));

    // Recovery disabled rejects recover()
    assert_eq!(table.attach(20), Ok(()));
    assert_eq!(table.report_crash(20), Ok(()));
    assert_eq!(table.get(20).map(|e| e.crash_count), Some(1));
    assert_eq!(table.recover(20), Err(Errno::Einval));
}

#[test]
fn invalid_transitions_and_id_errors() {
    let mut table = RprocTable::<1>::new();
    assert_eq!(
        table.register(1, RprocState::Running, false),
        Err(Errno::Einval)
    );
    assert_eq!(table.register(1, RprocState::Offline, false), Ok(()));
    assert_eq!(
        table.register(1, RprocState::Offline, false),
        Err(Errno::Eexist)
    );
    assert_eq!(
        table.register(2, RprocState::Offline, false),
        Err(Errno::Enospc)
    );

    assert_eq!(table.shutdown(1), Err(Errno::Einval));
    assert_eq!(table.attach(1), Err(Errno::Einval));
    assert_eq!(table.detach(1), Err(Errno::Einval));
    assert_eq!(table.report_crash(1), Err(Errno::Einval));
    assert_eq!(table.recover(1), Err(Errno::Einval));

    // Missing IDs return ENOENT
    assert_eq!(table.boot(99), Err(Errno::Enoent));
    assert_eq!(table.shutdown(99), Err(Errno::Enoent));
    assert_eq!(table.attach(99), Err(Errno::Enoent));
    assert_eq!(table.detach(99), Err(Errno::Enoent));
    assert_eq!(table.report_crash(99), Err(Errno::Enoent));
    assert_eq!(table.recover(99), Err(Errno::Enoent));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let mut t1 = RprocTable::<2>::new();
    let mut t2 = RprocTable::<2>::new();
    assert_eq!(t1.register(1, RprocState::Offline, true), Ok(()));
    assert_eq!(t2.register(1, RprocState::Offline, true), Ok(()));

    let mut h1 = DeterministicHasher::new();
    t1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    t2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    assert_eq!(t2.boot(1), Ok(()));
    let mut h3 = DeterministicHasher::new();
    t2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
