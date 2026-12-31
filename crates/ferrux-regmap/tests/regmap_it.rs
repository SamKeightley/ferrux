use ferrux_regmap::{RegFlags, Regmap};
use ferrux_types::Errno;

#[test]
fn read_write_update_bits_and_stride_checks() {
    assert_eq!(Regmap::<4>::new(0), Err(Errno::Einval));

    let mut map: Regmap<4> = Regmap::new(4).unwrap_or_default();
    assert_eq!(map.stride(), 4);
    assert_eq!(map.len(), 4);

    // Unaligned and out-of-bounds offsets rejected with EINVAL.
    assert_eq!(map.read(1), Err(Errno::Einval));
    assert_eq!(map.write(2, 0x1234), Err(Errno::Einval));
    assert_eq!(map.read(16), Err(Errno::Einval));
    assert_eq!(map.update_bits(16, 0xF, 0x1), Err(Errno::Einval));

    assert_eq!(map.write(0, 0xAA00_00F0), Ok(()));
    assert_eq!(map.read(0), Ok(0xAA00_00F0));
    assert_eq!(map.update_bits(0, 0x0000_00FF, 0x0000_003C), Ok(0xAA00_003C));
    assert_eq!(map.read(0), Ok(0xAA00_003C));
}

#[test]
fn volatile_ro_wo_access_enforcement() {
    let mut map: Regmap<4> = Regmap::with_default_stride();

    assert_eq!(map.configure(0, RegFlags::READ_ONLY), Ok(()));
    assert_eq!(map.seed_hardware(0, 0xDEAD_BEEF), Ok(()));
    assert_eq!(map.read(0), Ok(0xDEAD_BEEF));
    assert_eq!(map.write(0, 1), Err(Errno::Eacces));
    assert_eq!(map.update_bits(0, 1, 1), Err(Errno::Eacces));

    assert_eq!(map.configure(4, RegFlags::WRITE_ONLY), Ok(()));
    assert_eq!(map.write(4, 0x55AA), Ok(()));
    assert_eq!(map.read(4), Err(Errno::Eacces));
    assert_eq!(map.update_bits(4, 0xFF, 0x11), Err(Errno::Eacces));

    assert_eq!(map.configure(8, RegFlags::VOLATILE), Ok(()));
    assert_eq!(map.set_hardware_value(8, 0x1111), Ok(()));
    assert_eq!(map.read(8), Ok(0x1111));
    assert_eq!(map.write(8, 0x2222), Ok(()));
    assert_eq!(map.backed_value(8), Ok(0x2222));
    assert_eq!(map.is_dirty(8), Ok(false));
    assert_eq!(map.set_hardware_value(8, 0x3333), Ok(()));
    assert_eq!(map.read(8), Ok(0x3333));
}

#[test]
fn dirty_tracking_and_sync_dirty() {
    let mut map: Regmap<4> = Regmap::with_default_stride();
    assert_eq!(map.configure(8, RegFlags::VOLATILE), Ok(()));

    assert_eq!(map.dirty_count(), 0);
    assert_eq!(map.write(0, 10), Ok(()));
    assert_eq!(map.write(4, 20), Ok(()));
    assert_eq!(map.write(8, 30), Ok(())); // volatile writes through immediately

    assert_eq!(map.dirty_count(), 2);
    assert_eq!(map.is_dirty(0), Ok(true));
    assert_eq!(map.is_dirty(4), Ok(true));
    assert_eq!(map.is_dirty(8), Ok(false));
    assert_eq!(map.backed_value(0), Ok(0));
    assert_eq!(map.backed_value(4), Ok(0));
    assert_eq!(map.backed_value(8), Ok(30));

    assert_eq!(map.sync_dirty(), 2);
    assert_eq!(map.dirty_count(), 0);
    assert_eq!(map.backed_value(0), Ok(10));
    assert_eq!(map.backed_value(4), Ok(20));
    assert_eq!(map.sync_dirty(), 0);
}

#[test]
fn bulk_bounds_and_atomic_permission_checks() {
    let mut map: Regmap<4> = Regmap::with_default_stride();
    assert_eq!(map.bulk_write(0, &[1, 2, 3, 4]), Ok(()));

    let mut out = [0u32; 4];
    assert_eq!(map.bulk_read(0, &mut out), Ok(()));
    assert_eq!(out, [1, 2, 3, 4]);

    // Out-of-bounds and unaligned bulk operations fail with EINVAL.
    assert_eq!(map.bulk_write(8, &[10, 20, 30]), Err(Errno::Einval));
    assert_eq!(map.bulk_read(12, &mut [0u32; 2]), Err(Errno::Einval));
    assert_eq!(map.bulk_read(2, &mut [0u32; 1]), Err(Errno::Einval));

    // Permission failure leaves destination / register bank untouched.
    assert_eq!(map.configure(4, RegFlags::WRITE_ONLY), Ok(()));
    let mut untouched = [99u32; 2];
    assert_eq!(map.bulk_read(0, &mut untouched), Err(Errno::Eacces));
    assert_eq!(untouched, [99, 99]);

    assert_eq!(map.configure(8, RegFlags::READ_ONLY), Ok(()));
    assert_eq!(map.bulk_write(4, &[77, 88]), Err(Errno::Eacces));
    assert_eq!(map.backed_value(4), Ok(0));
}

#[test]
fn hash_state_is_deterministic() {
    let mut m1: Regmap<4> = Regmap::with_default_stride();
    let mut m2: Regmap<4> = Regmap::with_default_stride();

    for m in [&mut m1, &mut m2] {
        let _ = m.configure(0, RegFlags::VOLATILE);
        let _ = m.write(0, 0x1234);
        let _ = m.write(4, 0x5678);
    }
    assert_eq!(m1.state_hash(), m2.state_hash());

    let _ = m2.sync_dirty();
    assert_ne!(m1.state_hash(), m2.state_hash());
}
