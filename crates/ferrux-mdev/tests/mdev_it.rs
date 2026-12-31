use ferrux_mdev::{MDEV_MAX_NAME_LEN, MdevTable};
use ferrux_types::Errno;

#[test]
fn register_type_and_name_validation() -> Result<(), Errno> {
    let mut table: MdevTable<4, 8> = MdevTable::new();
    table.register_type(1, b"i915-GVTg_V5_4", 2)?;
    assert_eq!(table.available(1)?, 2);
    assert_eq!(table.available(99), Err(Errno::Enoent));

    // Duplicate type_id rejected.
    assert_eq!(table.register_type(1, b"dup", 1), Err(Errno::Eexist));
    // Invalid names / zero quota rejected.
    assert_eq!(table.register_type(2, b"", 1), Err(Errno::Einval));
    assert_eq!(
        table.register_type(2, &[b'a'; MDEV_MAX_NAME_LEN + 1], 1),
        Err(Errno::Einval)
    );
    assert_eq!(table.register_type(2, b"bad name!", 1), Err(Errno::Einval));
    assert_eq!(table.register_type(2, b"zero", 0), Err(Errno::Einval));
    assert!(table.verify_invariants());
    Ok(())
}

#[test]
fn create_remove_quota_and_error_handling() -> Result<(), Errno> {
    let mut table: MdevTable<4, 8> = MdevTable::new();
    table.register_type(7, b"vfio-gpu.small", 2)?;

    let u1 = [1u8; 16];
    let u2 = [2u8; 16];
    let u3 = [3u8; 16];

    // Missing type rejected.
    assert_eq!(table.create(u1, 99), Err(Errno::Enoent));

    table.create(u1, 7)?;
    assert_eq!(table.available(7)?, 1);
    assert!(table.get_instance(u1).is_some());

    // Duplicate UUID rejected.
    assert_eq!(table.create(u1, 7), Err(Errno::Eexist));
    assert_eq!(table.available(7)?, 1);

    table.create(u2, 7)?;
    assert_eq!(table.available(7)?, 0);

    // Exhausted quota rejected.
    assert_eq!(table.create(u3, 7), Err(Errno::Enospc));
    assert_eq!(table.available(7)?, 0);

    // Removing restores quota; double remove fails.
    table.remove(u1)?;
    assert_eq!(table.available(7)?, 1);
    assert!(table.get_instance(u1).is_none());
    assert_eq!(table.remove(u1), Err(Errno::Enoent));

    // Slot can now be reused.
    table.create(u3, 7)?;
    assert_eq!(table.available(7)?, 0);
    assert!(table.verify_invariants());
    Ok(())
}

#[test]
fn hash_state_is_deterministic() -> Result<(), Errno> {
    fn run() -> Result<u64, Errno> {
        let mut table: MdevTable<4, 8> = MdevTable::new();
        table.register_type(1, b"mdev0", 2)?;
        table.create([0xAAu8; 16], 1)?;
        assert!(table.verify_invariants());
        Ok(table.hash_state())
    }
    let h1 = run()?;
    let h2 = run()?;
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    Ok(())
}
