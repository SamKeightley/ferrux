// SPDX-License-Identifier: GPL-2.0-only
use ferrux_sysv_ipc::shm::{IPC_PRIVATE, SHM_MAX_SEG_SIZE, ShmTable};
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
fn deterministic_state_hash_matches_identical_replay() {
    fn run_trace() -> (u64, bool) {
        let mut shm: ShmTable = ShmTable::new();
        let seg = shm
            .create_posix(b"/s", 64, Pid(1), true, LogicalTick(10))
            .unwrap();
        shm.attach(seg, Pid(1), true, LogicalTick(11)).unwrap();
        shm.write(seg, Pid(1), 4, b"det").unwrap();
        (shm.hash_state(), shm.verify_invariants())
    }

    let (h1, ok1) = run_trace();
    let (h2, ok2) = run_trace();
    assert!(ok1 && ok2);
    assert_eq!(h1, h2);
}
