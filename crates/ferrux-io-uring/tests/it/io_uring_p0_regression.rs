use ferrux_io_uring::{IOSQE_BUFFER_SELECT, IoUring, IoUringOpcode, IoUringSqe};
use ferrux_types::Errno;

#[test]
fn enforces_power_of_two_ring_sizes() {
    assert_eq!(IoUring::<0, 4>::try_new().err(), Some(Errno::Einval));
    assert_eq!(IoUring::<3, 4>::try_new().err(), Some(Errno::Einval));
    assert_eq!(IoUring::<4, 6>::try_new().err(), Some(Errno::Einval));
    assert!(IoUring::<1, 2>::try_new().is_ok());
    assert!(IoUring::<4, 8>::try_new().is_ok());

    let mut non_pow2: IoUring<3, 4> = IoUring::new();
    assert_eq!(non_pow2.verify_invariants(), Err(Errno::Einval));
    assert_eq!(
        non_pow2.submit_sqe(IoUringSqe::new(IoUringOpcode::Nop, 1)),
        Err(Errno::Einval)
    );
}

#[test]
fn handles_iosqe_buffer_select_and_addr_zero_validation() {
    // Read with IOSQE_BUFFER_SELECT and addr == 0 is valid!
    let mut read_bs = IoUringSqe::new(IoUringOpcode::Read, 1);
    read_bs.fd = 3;
    read_bs.flags = IOSQE_BUFFER_SELECT;
    read_bs.addr = 0;
    read_bs.len = 64;
    read_bs.buf_index = 2;
    assert_eq!(read_bs.validate_for_dispatch(), Ok(IoUringOpcode::Read));

    // Read with IOSQE_BUFFER_SELECT and non-zero addr is rejected with EINVAL.
    let mut read_bs_bad_addr = read_bs;
    read_bs_bad_addr.addr = 0x1000;
    assert_eq!(read_bs_bad_addr.validate_for_dispatch(), Err(Errno::Einval));

    // Read without IOSQE_BUFFER_SELECT and addr == 0 with len > 0 is rejected with EFAULT.
    let mut read_null = IoUringSqe::new(IoUringOpcode::Read, 2);
    read_null.fd = 3;
    read_null.addr = 0;
    read_null.len = 64;
    assert_eq!(read_null.validate_for_dispatch(), Err(Errno::Efault));

    // Write with IOSQE_BUFFER_SELECT is rejected with EOPNOTSUPP.
    let mut write_bs = IoUringSqe::new(IoUringOpcode::Write, 3);
    write_bs.fd = 3;
    write_bs.flags = IOSQE_BUFFER_SELECT;
    write_bs.addr = 0;
    write_bs.len = 64;
    assert_eq!(write_bs.validate_for_dispatch(), Err(Errno::Eopnotsupp));
}
