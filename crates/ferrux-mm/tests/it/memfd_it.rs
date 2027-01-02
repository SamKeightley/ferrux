use ferrux_mm::memfd::{
    F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE, MFD_ALLOW_SEALING,
    MFD_CLOEXEC, MFD_EXEC, MFD_NOEXEC_SEAL, Memfd, MemfdTable,
};
use ferrux_types::{Errno, LogicalTick, Pid};

#[test]
fn creation_flags_and_validation() -> Result<(), Errno> {
    let mfd: Memfd<64> = Memfd::memfd_create(
        b"buf",
        MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL,
        Pid(7),
        LogicalTick(1),
    )?;
    assert!(mfd.flags().cloexec);
    assert!(mfd.flags().allow_sealing);
    assert!(mfd.flags().noexec_seal);
    assert!(!mfd.flags().exec);
    assert_eq!(mfd.size(), 0);
    assert_eq!(mfd.capacity(), 64);
    assert_eq!(mfd.f_get_seals(), 0);
    assert!(mfd.verify_invariants());

    // Mutually exclusive MFD_NOEXEC_SEAL | MFD_EXEC -> EINVAL.
    assert_eq!(
        Memfd::<64>::memfd_create(b"bad", MFD_NOEXEC_SEAL | MFD_EXEC, Pid(7), LogicalTick(2)).err(),
        Some(Errno::Einval)
    );
    // Unknown flag bit -> EINVAL.
    assert_eq!(
        Memfd::<64>::memfd_create(b"bad", 0x8000, Pid(7), LogicalTick(3)).err(),
        Some(Errno::Einval)
    );
    // Empty or NUL-containing name -> EINVAL.
    assert_eq!(
        Memfd::<64>::memfd_create(b"", MFD_CLOEXEC, Pid(7), LogicalTick(4)).err(),
        Some(Errno::Einval)
    );
    assert_eq!(
        Memfd::<64>::memfd_create(b"a\0b", MFD_CLOEXEC, Pid(7), LogicalTick(5)).err(),
        Some(Errno::Einval)
    );
    Ok(())
}

#[test]
fn seal_enforcement_on_write_shrink_grow_and_lock() -> Result<(), Errno> {
    // Sealing disabled without MFD_ALLOW_SEALING -> EPERM.
    let mut unsealable: Memfd<32> =
        Memfd::memfd_create(b"noseal", MFD_CLOEXEC | MFD_EXEC, Pid(1), LogicalTick(1))?;
    assert_eq!(unsealable.f_add_seals(F_SEAL_WRITE), Err(Errno::Eperm));

    let mut mfd: Memfd<32> =
        Memfd::memfd_create(b"sealed", MFD_ALLOW_SEALING, Pid(2), LogicalTick(2))?;
    assert_eq!(mfd.write(0, b"hello world"), Ok(11));
    assert_eq!(mfd.size(), 11);

    // Unknown seal bit -> EINVAL.
    assert_eq!(mfd.f_add_seals(0x1000), Err(Errno::Einval));

    // F_SEAL_SHRINK blocks shrinking, permits growing and overwriting.
    assert_eq!(mfd.f_add_seals(F_SEAL_SHRINK), Ok(F_SEAL_SHRINK));
    assert_eq!(mfd.truncate(5), Err(Errno::Eperm));
    assert_eq!(mfd.truncate(16), Ok(()));
    assert_eq!(mfd.size(), 16);

    // F_SEAL_GROW blocks extending via truncate or write, permits in-bounds overwrite.
    assert_eq!(
        mfd.f_add_seals(F_SEAL_GROW),
        Ok(F_SEAL_SHRINK | F_SEAL_GROW)
    );
    assert_eq!(mfd.truncate(20), Err(Errno::Eperm));
    assert_eq!(mfd.write(12, b"12345"), Err(Errno::Eperm));
    assert_eq!(mfd.write(12, b"1234"), Ok(4));

    // F_SEAL_WRITE blocks all writes and new writable mappings.
    assert_eq!(
        mfd.f_add_seals(F_SEAL_WRITE),
        Ok(F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)
    );
    assert_eq!(mfd.write(0, b"X"), Err(Errno::Eperm));
    assert_eq!(mfd.map_writable(), Err(Errno::Eperm));

    // Existing contents remain readable.
    let mut out = [0u8; 16];
    assert_eq!(mfd.read(0, &mut out), Ok(16));
    assert_eq!(out.get(..11), Some(b"hello world".as_slice()));
    assert_eq!(out.get(12..16), Some(b"1234".as_slice()));

    // F_SEAL_SEAL permanently locks the seal mask.
    assert_eq!(
        mfd.f_add_seals(F_SEAL_SEAL),
        Ok(F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL)
    );
    assert_eq!(mfd.f_add_seals(F_SEAL_FUTURE_WRITE), Err(Errno::Eperm));
    assert_eq!(mfd.f_add_seals(0), Err(Errno::Eperm));
    assert!(mfd.verify_invariants());
    Ok(())
}

#[test]
fn writable_mapping_ebusy_and_future_write() -> Result<(), Errno> {
    let mut mfd: Memfd<64> =
        Memfd::memfd_create(b"shared", MFD_ALLOW_SEALING, Pid(5), LogicalTick(10))?;
    assert_eq!(mfd.write(0, b"payload"), Ok(7));
    assert_eq!(mfd.map_writable(), Ok(1));
    assert_eq!(mfd.writable_mapping_count(), 1);

    // F_SEAL_WRITE must fail with EBUSY while writable mapping is active.
    assert_eq!(mfd.f_add_seals(F_SEAL_WRITE), Err(Errno::Ebusy));
    assert_eq!(mfd.f_get_seals(), 0);

    // F_SEAL_FUTURE_WRITE is allowed while a writable mapping exists, and blocks future writes/maps.
    assert_eq!(
        mfd.f_add_seals(F_SEAL_FUTURE_WRITE),
        Ok(F_SEAL_FUTURE_WRITE)
    );
    assert_eq!(mfd.write(0, b"Z"), Err(Errno::Eperm));
    assert_eq!(mfd.map_writable(), Err(Errno::Eperm));

    // Once all writable mappings are released, F_SEAL_WRITE succeeds.
    assert_eq!(mfd.unmap_writable(), Ok(0));
    assert_eq!(mfd.unmap_writable(), Err(Errno::Einval));
    assert_eq!(
        mfd.f_add_seals(F_SEAL_WRITE),
        Ok(F_SEAL_FUTURE_WRITE | F_SEAL_WRITE)
    );
    assert!(mfd.verify_invariants());
    Ok(())
}

#[test]
fn truncate_zeroes_tail_and_table_hash_is_deterministic() -> Result<(), Errno> {
    fn run() -> Result<u64, Errno> {
        let mut table: MemfdTable<4, 32> = MemfdTable::new();
        let id = table.memfd_create(
            b"ipc",
            MFD_CLOEXEC | MFD_ALLOW_SEALING,
            Pid(9),
            LogicalTick(50),
        )?;
        assert_eq!(table.write(id, 0, b"abcdefgh"), Ok(8));
        table.truncate(id, 4)?;
        table.truncate(id, 8)?;
        let mut buf = [0xFFu8; 8];
        assert_eq!(table.read(id, 0, &mut buf), Ok(8));
        assert_eq!(&buf, b"abcd\0\0\0\0");

        // Overflow past inline capacity -> ENOSPC.
        assert_eq!(table.truncate(id, 33), Err(Errno::Enospc));
        assert_eq!(table.write(id, 30, b"123"), Err(Errno::Enospc));

        assert_eq!(
            table.f_add_seals(id, F_SEAL_GROW | F_SEAL_SHRINK)?,
            F_SEAL_GROW | F_SEAL_SHRINK
        );
        assert!(table.verify_invariants());
        let digest = table.hash_state();
        table.close(id)?;
        assert_eq!(table.f_get_seals(id), Err(Errno::Ebadf));
        assert!(table.is_empty());
        Ok(digest)
    }

    let h1 = run()?;
    let h2 = run()?;
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    Ok(())
}
