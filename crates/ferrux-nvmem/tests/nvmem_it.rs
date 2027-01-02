use ferrux_nvmem::{NvmemCellId, NvmemDevice};
use ferrux_types::Errno;

#[test]
fn cell_read_write_and_read_only_enforcement() -> Result<(), Errno> {
    let mut factory = [0u8; 32];
    if let Some(slice) = factory.get_mut(0..4) {
        slice.copy_from_slice(b"SN01");
    }
    let mut dev: NvmemDevice<32, 8> = NvmemDevice::with_initial(factory);

    let serial = dev.define_cell(0, 4, true, false)?;
    let scratch = dev.define_cell(8, 6, false, false)?;

    let mut sbuf = [0u8; 4];
    assert_eq!(dev.read_cell(serial, &mut sbuf)?, 4);
    assert_eq!(&sbuf, b"SN01");

    // Read-only cell rejects writes with EACCES.
    assert_eq!(dev.write_cell(serial, b"XXXX"), Err(Errno::Eacces));
    assert_eq!(dev.read_cell(serial, &mut sbuf)?, 4);
    assert_eq!(&sbuf, b"SN01");

    // Read-write cell supports repeated overwrites.
    assert_eq!(dev.write_cell(scratch, b"abcdef")?, 6);
    assert_eq!(dev.write_cell(scratch, b"123456")?, 6);
    let mut buf = [0u8; 6];
    assert_eq!(dev.read_cell(scratch, &mut buf)?, 6);
    assert_eq!(&buf, b"123456");

    // Wrong write length or short read buffer -> EINVAL.
    assert_eq!(dev.write_cell(scratch, b"short"), Err(Errno::Einval));
    assert_eq!(dev.read_cell(scratch, &mut [0u8; 3]), Err(Errno::Einval));
    assert!(dev.verify_invariants());
    Ok(())
}

#[test]
fn otp_write_once_and_explicit_lock() -> Result<(), Errno> {
    let mut dev: NvmemDevice<32, 8> = NvmemDevice::new();
    let otp_auto = dev.define_cell(0, 4, false, true)?;
    let otp_prelocked = dev.define_cell(4, 4, false, true)?;
    let rw = dev.define_cell(8, 4, false, false)?;

    // First write to OTP succeeds and locks permanently.
    assert!(!dev.get_cell(otp_auto)?.otp_locked);
    assert_eq!(dev.write_cell(otp_auto, b"KEY1")?, 4);
    assert!(dev.get_cell(otp_auto)?.otp_locked);
    assert_eq!(dev.write_cell(otp_auto, b"KEY2"), Err(Errno::Eperm));

    let mut out = [0u8; 4];
    assert_eq!(dev.read_cell(otp_auto, &mut out)?, 4);
    assert_eq!(&out, b"KEY1");

    // Explicit lock before writing blocks even the first write.
    dev.lock_otp_cell(otp_prelocked)?;
    assert!(dev.get_cell(otp_prelocked)?.otp_locked);
    assert_eq!(dev.write_cell(otp_prelocked, b"NOPE"), Err(Errno::Eperm));

    // Locking a non-OTP cell returns EINVAL.
    assert_eq!(dev.lock_otp_cell(rw), Err(Errno::Einval));
    assert!(dev.verify_invariants());
    Ok(())
}

#[test]
fn bounds_overlap_and_table_capacity_checks() -> Result<(), Errno> {
    let mut dev: NvmemDevice<16, 2> = NvmemDevice::new();

    // Zero length or out-of-bounds window -> EINVAL.
    assert_eq!(dev.define_cell(0, 0, false, false), Err(Errno::Einval));
    assert_eq!(dev.define_cell(12, 5, false, false), Err(Errno::Einval));
    assert_eq!(
        dev.define_cell(usize::MAX, 2, false, false),
        Err(Errno::Einval)
    );

    let _c0 = dev.define_cell(4, 4, false, false)?;
    // Overlapping windows -> EINVAL.
    assert_eq!(dev.define_cell(2, 3, false, false), Err(Errno::Einval));
    assert_eq!(dev.define_cell(7, 2, false, false), Err(Errno::Einval));
    assert_eq!(dev.define_cell(5, 2, false, false), Err(Errno::Einval));

    // Adjacent non-overlapping window succeeds.
    let _c1 = dev.define_cell(8, 4, false, false)?;
    // Table capacity full -> ENOSPC.
    assert_eq!(dev.define_cell(0, 4, false, false), Err(Errno::Enospc));

    // Invalid cell ID -> EINVAL.
    assert_eq!(dev.get_cell(NvmemCellId(9)), Err(Errno::Einval));
    assert_eq!(
        dev.read_cell(NvmemCellId(9), &mut [0u8; 4]),
        Err(Errno::Einval)
    );
    assert!(dev.verify_invariants());
    Ok(())
}

#[test]
fn hash_state_is_deterministic_and_tracks_locks() -> Result<(), Errno> {
    fn run(lock: bool) -> Result<u64, Errno> {
        let mut dev: NvmemDevice<16, 4> = NvmemDevice::new();
        let otp = dev.define_cell(0, 4, false, true)?;
        if lock {
            dev.lock_otp_cell(otp)?;
        }
        assert!(dev.verify_invariants());
        Ok(dev.hash_state())
    }

    let h_open_1 = run(false)?;
    let h_open_2 = run(false)?;
    let h_locked = run(true)?;
    assert_eq!(h_open_1, h_open_2);
    assert_ne!(h_open_1, h_locked);
    assert_ne!(h_open_1, 0);
    Ok(())
}
