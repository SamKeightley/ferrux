use ferrux_block::loopdev::{
    BackingId, LO_FLAGS_AUTOCLEAR, LO_FLAGS_READ_ONLY, LoopInfo64, LoopTable, SECTOR_SIZE,
};
use ferrux_types::Errno;

#[test]
fn attach_detach_lifecycle_and_ebusy() {
    let mut tbl: LoopTable<2> = LoopTable::new();

    let d0 = tbl.get_free();
    assert_eq!(d0, Ok(0));
    assert_eq!(tbl.set_fd(0, BackingId(101), 4096), Ok(()));
    assert_eq!(tbl.set_fd(0, BackingId(102), 4096), Err(Errno::Ebusy));

    let d1 = tbl.get_free();
    assert_eq!(d1, Ok(1));
    assert_eq!(tbl.set_fd(1, BackingId(103), 4096), Ok(()));
    assert_eq!(tbl.get_free(), Err(Errno::Enospc));

    // Active ref blocks LOOP_CLR_FD without LO_FLAGS_AUTOCLEAR.
    assert_eq!(tbl.acquire_ref(0), Ok(()));
    assert_eq!(tbl.clr_fd(0), Err(Errno::Ebusy));
    assert_eq!(tbl.release_ref(0), Ok(false));
    assert_eq!(tbl.clr_fd(0), Ok(()));
    assert_eq!(tbl.get_free(), Ok(0));
}

#[test]
fn offset_sizelimit_bounds_and_alignment() {
    let mut tbl: LoopTable = LoopTable::new();
    let mut backing = vec![0u8; SECTOR_SIZE * 8];
    assert_eq!(tbl.set_fd(0, BackingId(7), backing.len() as u64), Ok(()));

    // Reject unaligned offset and sizelimit.
    assert_eq!(
        tbl.set_status64(0, &LoopInfo64::new(100, 0, 0)),
        Err(Errno::Einval)
    );
    assert_eq!(
        tbl.set_status64(0, &LoopInfo64::new(0, 256, 0)),
        Err(Errno::Einval)
    );
    // Reject out-of-bounds sizelimit.
    assert_eq!(
        tbl.set_status64(
            0,
            &LoopInfo64::new((SECTOR_SIZE * 6) as u64, (SECTOR_SIZE * 4) as u64, 0)
        ),
        Err(Errno::Einval)
    );

    // Expose slice: sectors [2..5) of backing (offset = 2 sectors, sizelimit = 3 sectors).
    let info = LoopInfo64::new((SECTOR_SIZE * 2) as u64, (SECTOR_SIZE * 3) as u64, 0);
    assert_eq!(tbl.set_status64(0, &info), Ok(()));
    assert_eq!(
        tbl.get_status64(0),
        Ok(LoopInfo64 {
            offset: (SECTOR_SIZE * 2) as u64,
            sizelimit: (SECTOR_SIZE * 3) as u64,
            flags: 0,
            backing_inode: 7,
        })
    );

    // Write sector 1 of the loop device -> lands at sector 3 of backing.
    let payload = vec![0xABu8; SECTOR_SIZE];
    assert_eq!(
        tbl.write_sectors(0, 1, &payload, &mut backing),
        Ok(SECTOR_SIZE)
    );
    assert_eq!(
        backing.get(SECTOR_SIZE * 3..SECTOR_SIZE * 4),
        Some(payload.as_slice())
    );

    // Unaligned read/write length rejected.
    let mut short_buf = [0u8; 128];
    assert_eq!(
        tbl.read_sectors(0, 0, &mut short_buf, &backing),
        Err(Errno::Einval)
    );

    // Out-of-slice read/write (sector 3 exceeds 3-sector sizelimit) rejected.
    let mut read_buf = vec![0u8; SECTOR_SIZE];
    assert_eq!(
        tbl.read_sectors(0, 3, &mut read_buf, &backing),
        Err(Errno::Einval)
    );
    assert_eq!(
        tbl.read_sectors(0, 1, &mut read_buf, &backing),
        Ok(SECTOR_SIZE)
    );
    assert_eq!(read_buf, payload);
}

#[test]
fn read_only_rejection_and_autoclear() {
    let mut tbl: LoopTable = LoopTable::new();
    let mut backing = vec![0x55u8; SECTOR_SIZE * 4];
    assert_eq!(tbl.set_fd(0, BackingId(55), backing.len() as u64), Ok(()));

    let info = LoopInfo64::new(0, 0, LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR);
    assert_eq!(tbl.set_status64(0, &info), Ok(()));

    // Write rejected with EROFS; read succeeds.
    let data = vec![0xFFu8; SECTOR_SIZE];
    assert_eq!(
        tbl.write_sectors(0, 0, &data, &mut backing),
        Err(Errno::Erofs)
    );
    let mut out = vec![0u8; SECTOR_SIZE];
    assert_eq!(tbl.read_sectors(0, 0, &mut out, &backing), Ok(SECTOR_SIZE));
    assert!(out.iter().all(|&b| b == 0x55));

    // Autoclear defers detach until the last active reference closes.
    assert_eq!(tbl.acquire_ref(0), Ok(()));
    assert_eq!(tbl.acquire_ref(0), Ok(()));
    assert_eq!(tbl.clr_fd(0), Ok(()));
    assert_eq!(tbl.device(0).map(|d| d.is_pending_autoclear()), Some(true));
    assert_eq!(tbl.release_ref(0), Ok(false));
    assert_eq!(tbl.device(0).map(|d| d.is_attached()), Some(true));
    assert_eq!(tbl.release_ref(0), Ok(true));
    assert_eq!(tbl.device(0).map(|d| d.is_attached()), Some(false));
}

#[test]
fn hash_state_is_deterministic() {
    let mut t1: LoopTable<4> = LoopTable::new();
    let mut t2: LoopTable<4> = LoopTable::new();

    assert_eq!(t1.set_fd(0, BackingId(10), 4096), Ok(()));
    assert_eq!(
        t1.set_status64(0, &LoopInfo64::new(512, 1024, LO_FLAGS_READ_ONLY)),
        Ok(())
    );
    assert_eq!(t2.set_fd(0, BackingId(10), 4096), Ok(()));
    assert_eq!(
        t2.set_status64(0, &LoopInfo64::new(512, 1024, LO_FLAGS_READ_ONLY)),
        Ok(())
    );

    assert_eq!(t1.state_hash(), t2.state_hash());
}
