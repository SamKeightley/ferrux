use ferrux_i3c::{
    CCC_DISEC, CCC_ENEC, CCC_ENTDAA, CCC_GETBCR, CCC_GETDCR, CCC_GETPID, CCC_GETSTATUS, CCC_RSTDAA,
    CCC_SETDASA, CCC_SETNEWDA, I3C_BROADCAST_ADDR, I3C_PID_MASK, I3cBusTable, addr_odd_parity,
    is_valid_dynamic_addr,
};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn reserved_addresses_and_odd_parity() {
    for low in 0x00u8..=0x07 {
        assert!(!is_valid_dynamic_addr(low));
    }
    assert!(!is_valid_dynamic_addr(I3C_BROADCAST_ADDR));
    assert!(!is_valid_dynamic_addr(0x80));
    assert!(is_valid_dynamic_addr(0x08));
    assert!(is_valid_dynamic_addr(0x7D));
    assert!(is_valid_dynamic_addr(0x7F));

    assert_eq!(addr_odd_parity(0x80), Err(Errno::Einval));
    for addr in 0x00u8..=0x7F {
        let encoded = addr_odd_parity(addr);
        assert!(encoded.is_ok());
        if let Ok(byte) = encoded {
            assert_eq!(byte >> 1, addr);
            assert_eq!(byte.count_ones() % 2, 1);
        }
    }
}

#[test]
fn ccc_constants_defined() {
    assert_eq!(CCC_ENEC, 0x00);
    assert_eq!(CCC_DISEC, 0x01);
    assert_eq!(CCC_RSTDAA, 0x06);
    assert_eq!(CCC_ENTDAA, 0x07);
    assert_eq!(CCC_SETDASA, 0x87);
    assert_eq!(CCC_SETNEWDA, 0x88);
    assert_eq!(CCC_GETPID, 0x8D);
    assert_eq!(CCC_GETBCR, 0x8E);
    assert_eq!(CCC_GETDCR, 0x8F);
    assert_eq!(CCC_GETSTATUS, 0x90);
}

#[test]
fn daa_register_reassign_remove_and_errors() {
    let mut bus = I3cBusTable::<2>::new();
    assert!(bus.is_empty());
    assert_eq!(bus.capacity(), 2);

    // Reserved address rejected
    assert_eq!(bus.register(0x1111, 0x07, 0x01, 0x02), Err(Errno::Einval));
    assert_eq!(
        bus.register(0x1111, I3C_BROADCAST_ADDR, 0x01, 0x02),
        Err(Errno::Einval)
    );

    // Register with upper 16 bits set (masked to 48-bit PID)
    let raw_pid = 0xFFFF_0102_0304_0506;
    assert_eq!(bus.register(raw_pid, 0x08, 0x06, 0x44), Ok(()));
    assert_eq!(
        bus.get_by_pid(raw_pid).map(|d| d.pid),
        Some(raw_pid & I3C_PID_MASK)
    );
    assert_eq!(
        bus.get_by_addr(0x08).map(|d| d.pid),
        Some(raw_pid & I3C_PID_MASK)
    );

    // Duplicate PID (after masking) and duplicate address rejected
    assert_eq!(
        bus.register(raw_pid & I3C_PID_MASK, 0x09, 0, 0),
        Err(Errno::Eexist)
    );
    assert_eq!(bus.register(0x2222, 0x08, 0, 0), Err(Errno::Eexist));

    // Fill bus and check ENOSPC
    assert_eq!(bus.register(0x2222, 0x09, 0x07, 0x55), Ok(()));
    assert_eq!(bus.register(0x3333, 0x0A, 0, 0), Err(Errno::Enospc));

    // Reassign address: conflict, reserved, missing, then valid
    assert_eq!(bus.reassign_addr(raw_pid, 0x09), Err(Errno::Eexist));
    assert_eq!(bus.reassign_addr(raw_pid, 0x7E), Err(Errno::Einval));
    assert_eq!(bus.reassign_addr(0x9999, 0x0B), Err(Errno::Enoent));
    assert_eq!(bus.reassign_addr(raw_pid, 0x0B), Ok(()));
    assert_eq!(bus.get_by_addr(0x08), None);
    assert_eq!(
        bus.get_by_addr(0x0B).map(|d| d.pid),
        Some(raw_pid & I3C_PID_MASK)
    );

    // Remove
    assert_eq!(bus.remove(0x9999), Err(Errno::Enoent));
    let removed = bus.remove(raw_pid);
    assert_eq!(removed.map(|d| d.addr), Ok(0x0B));
    assert_eq!(bus.len(), 1);
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let mut b1 = I3cBusTable::<2>::new();
    let mut b2 = I3cBusTable::<2>::new();
    assert_eq!(b1.register(0x100, 0x08, 1, 2), Ok(()));
    assert_eq!(b2.register(0x100, 0x08, 1, 2), Ok(()));

    let mut h1 = DeterministicHasher::new();
    b1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    b2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    assert_eq!(b2.reassign_addr(0x100, 0x09), Ok(()));
    let mut h3 = DeterministicHasher::new();
    b2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
