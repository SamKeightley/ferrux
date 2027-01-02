use ferrux_eventfd::{
    EFD_CLOEXEC, EFD_COUNTER_MAX, EFD_NONBLOCK, EFD_SEMAPHORE, EventTable, Eventfd, EventfdFlags,
    POLLIN, POLLOUT,
};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn eventfd_counter_and_nonblock_semantics() -> Result<(), Errno> {
    let mut efd = Eventfd::from_raw_flags(5, EFD_NONBLOCK | EFD_CLOEXEC)?;
    assert_eq!(efd.poll_events(), POLLIN | POLLOUT);
    assert!(efd.flags().is_nonblock());
    assert!(efd.flags().is_cloexec());
    assert_eq!(efd.verify_invariants(), Ok(()));

    assert_eq!(efd.write(3), Ok(()));
    assert_eq!(efd.counter(), 8);
    assert_eq!(efd.read(), Ok(8));
    assert_eq!(efd.counter(), 0);
    assert_eq!(efd.poll_events(), POLLOUT);
    assert_eq!(efd.read(), Err(Errno::Eagain));

    assert_eq!(efd.write(u64::MAX), Err(Errno::Einval));
    assert_eq!(efd.write(EFD_COUNTER_MAX), Ok(()));
    assert_eq!(efd.poll_events(), POLLIN);
    assert_eq!(efd.write(1), Err(Errno::Eagain));
    assert_eq!(efd.counter(), EFD_COUNTER_MAX);
    Ok(())
}

#[test]
fn eventfd_semaphore_mode_drains_one_per_read() -> Result<(), Errno> {
    let flags = EventfdFlags::from_raw(EFD_SEMAPHORE | EFD_NONBLOCK)?;
    let mut efd = Eventfd::new(3, flags);
    assert_eq!(efd.read(), Ok(1));
    assert_eq!(efd.read(), Ok(1));
    assert_eq!(efd.read(), Ok(1));
    assert_eq!(efd.read(), Err(Errno::Eagain));
    assert_eq!(efd.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn eventfd_rejects_unknown_flags() {
    assert_eq!(EventfdFlags::from_raw(0x1234), Err(Errno::Einval));
}

#[test]
fn deterministic_state_hash_and_table_integration() -> Result<(), Errno> {
    let run = || -> Result<u64, Errno> {
        let mut table: EventTable<8> = EventTable::new();
        let e1 = table.insert(Eventfd::new(2, EventfdFlags::default()))?;
        let e2 = table.create_eventfd(1, EFD_SEMAPHORE | EFD_NONBLOCK)?;

        if let Some(e) = table.get_mut(e1) {
            e.write(5)?;
        }
        assert_eq!(table.eventfd_read(e2), Ok(1));

        assert_eq!(table.verify_invariants(), Ok(()));
        let mut hasher = DeterministicHasher::new();
        table.hash_state(&mut hasher);
        Ok(hasher.finish())
    };

    assert_eq!(run()?, run()?);
    Ok(())
}

#[test]
fn write_u64_requires_exact_len_8() -> Result<(), Errno> {
    let mut tbl: EventTable<4> = EventTable::new();
    let eid = tbl.create_eventfd(0, EFD_NONBLOCK)?;
    assert_eq!(tbl.write_u64_bytes(eid, &[1u8; 7]), Err(Errno::Einval));
    assert_eq!(tbl.write_u64_bytes(eid, &[1u8; 9]), Err(Errno::Einval));
    assert_eq!(tbl.write_u64_bytes(eid, &[1u8; 16]), Err(Errno::Einval));
    assert_eq!(tbl.write_u64_bytes(eid, &5u64.to_le_bytes()), Ok(8));
    assert_eq!(tbl.eventfd_read(eid), Ok(5));
    Ok(())
}
