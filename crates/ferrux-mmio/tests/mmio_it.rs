use ferrux_mmio::{AccessWidth, MmioBank, RegAccess};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn width_alignment_and_bounds_checks() {
    let mut bank: MmioBank<32> = MmioBank::new();

    // Unaligned accesses fail with EINVAL.
    assert_eq!(bank.read_u16(1), Err(Errno::Einval));
    assert_eq!(bank.write_u16(3, 0x1234), Err(Errno::Einval));
    assert_eq!(bank.read_u32(2), Err(Errno::Einval));
    assert_eq!(bank.write_u32(6, 0xdead_beef), Err(Errno::Einval));
    assert_eq!(bank.read_u64(4), Err(Errno::Einval));
    assert_eq!(bank.write_u64(12, 42), Err(Errno::Einval));

    // Out-of-bounds accesses fail with EINVAL.
    assert_eq!(bank.read_u8(32), Err(Errno::Einval));
    assert_eq!(bank.write_u16(32, 1), Err(Errno::Einval));
    assert_eq!(bank.write_u32(32, 1), Err(Errno::Einval));
    assert_eq!(bank.read_u64(32), Err(Errno::Einval));

    // Valid aligned 8/16/32/64-bit little-endian roundtrips.
    assert_eq!(bank.write_u8(0, 0xab), Ok(()));
    assert_eq!(bank.read_u8(0), Ok(0xab));

    assert_eq!(bank.write_u16(2, 0x1234), Ok(()));
    assert_eq!(bank.read_u16(2), Ok(0x1234));

    assert_eq!(bank.write_u32(4, 0x89ab_cdef), Ok(()));
    assert_eq!(bank.read_u32(4), Ok(0x89ab_cdef));

    assert_eq!(bank.write_u64(8, 0x0102_0304_0506_0708), Ok(()));
    assert_eq!(bank.read_u64(8), Ok(0x0102_0304_0506_0708));
}

#[test]
fn ro_wo_and_w1c_access_policies() {
    let mut bank: MmioBank<32> = MmioBank::new();

    // 0x00: RO device ID
    assert_eq!(bank.set_policy(0, AccessWidth::Word, RegAccess::Ro), Ok(()));
    assert_eq!(bank.load_raw(0, &0x1234_5678u32.to_le_bytes()), Ok(()));
    assert_eq!(bank.read_u32(0), Ok(0x1234_5678));
    assert_eq!(bank.write_u32(0, 0), Err(Errno::Eacces));
    assert_eq!(bank.read_u32(0), Ok(0x1234_5678));

    // 0x04: WO doorbell register
    assert_eq!(bank.set_policy(4, AccessWidth::Word, RegAccess::Wo), Ok(()));
    assert_eq!(bank.write_u32(4, 0xcafe_babe), Ok(()));
    assert_eq!(bank.read_u32(4), Err(Errno::Eacces));
    assert_eq!(bank.peek_raw(4, AccessWidth::Word), Ok(0xcafe_babe));

    // 0x08: W1C interrupt status register
    assert_eq!(
        bank.set_policy(8, AccessWidth::Word, RegAccess::W1c),
        Ok(())
    );
    assert_eq!(bank.load_raw(8, &0b1010_1111u32.to_le_bytes()), Ok(()));
    assert_eq!(bank.read_u32(8), Ok(0b1010_1111));
    // Writing 1 bits clears only those bits; 0 bits leave existing bits intact.
    assert_eq!(bank.write_u32(8, 0b0010_0011), Ok(()));
    assert_eq!(bank.read_u32(8), Ok(0b1000_1100));
}

#[test]
fn hash_state_is_deterministic_and_tracks_changes() {
    let mut b1: MmioBank<16> = MmioBank::new();
    let mut b2: MmioBank<16> = MmioBank::new();

    assert_eq!(b1.write_u32(0, 0xdead_beef), Ok(()));
    assert_eq!(b2.write_u32(0, 0xdead_beef), Ok(()));

    let mut h1 = DeterministicHasher::new();
    let mut h2 = DeterministicHasher::new();
    b1.hash_state(&mut h1);
    b2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
    assert_eq!(b1.state_hash(), b2.state_hash());

    assert_eq!(b2.write_u8(4, 1), Ok(()));
    assert_ne!(b1.state_hash(), b2.state_hash());
}
