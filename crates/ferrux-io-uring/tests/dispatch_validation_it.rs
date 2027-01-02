#![forbid(unsafe_code)]

use ferrux_io_uring::{
    IOSQE_IO_LINK, IoUring, IoUringCqe, IoUringDispatcher, IoUringOpcode, IoUringSqe,
};
use ferrux_types::Errno;

struct StubKernelDispatcher {
    dispatched: usize,
}

impl IoUringDispatcher for StubKernelDispatcher {
    fn dispatch(&mut self, opcode: IoUringOpcode, sqe: &IoUringSqe) -> Result<(i32, u32), Errno> {
        self.dispatched = self.dispatched.saturating_add(1);
        match opcode {
            IoUringOpcode::Nop => Ok((0, 0)),
            IoUringOpcode::Read => i32::try_from(sqe.len)
                .map(|n| (n, 0))
                .map_err(|_| Errno::Einval),
            IoUringOpcode::Write => Err(Errno::Epipe),
            IoUringOpcode::Fsync | IoUringOpcode::PollAdd | IoUringOpcode::Close => Ok((0, 1)),
        }
    }
}

#[test]
fn validate_for_dispatch_checks_flags_pad_fd_and_buffer() {
    let nop = IoUringSqe::new(IoUringOpcode::Nop, 1);
    assert_eq!(nop.validate_for_dispatch(), Ok(IoUringOpcode::Nop));

    // Unknown IOSQE_* flag bit rejected.
    let mut bad_flag = nop;
    bad_flag.flags = 1 << 7;
    assert_eq!(bad_flag.validate_for_dispatch(), Err(Errno::Einval));

    // Valid IOSQE_* flag accepted.
    let mut ok_flag = nop;
    ok_flag.flags = IOSQE_IO_LINK;
    assert_eq!(ok_flag.validate_for_dispatch(), Ok(IoUringOpcode::Nop));

    // Non-zero reserved pad2 rejected.
    let mut bad_pad = nop;
    bad_pad.pad2 = [0, 1];
    assert_eq!(bad_pad.validate_for_dispatch(), Err(Errno::Einval));

    // fd-bearing opcodes require fd >= 0.
    let mut read = IoUringSqe::new(IoUringOpcode::Read, 2);
    assert_eq!(read.validate_for_dispatch(), Err(Errno::Ebadf));
    read.fd = 3;
    read.addr = 0;
    read.len = 16;
    assert_eq!(read.validate_for_dispatch(), Err(Errno::Efault));
    read.addr = 0x1000;
    assert_eq!(read.validate_for_dispatch(), Ok(IoUringOpcode::Read));
}

#[test]
fn submit_validated_batch_is_atomic_and_preserves_invariants() -> Result<(), Errno> {
    let mut ring: IoUring<4, 4> = IoUring::try_new()?;
    assert!(ring.sq_is_empty());
    assert!(ring.cq_is_empty());
    assert_eq!(ring.sq_capacity(), 4);
    assert_eq!(ring.cq_capacity(), 4);
    ring.verify_invariants()?;

    let good = IoUringSqe::new(IoUringOpcode::Nop, 10);
    let mut bad = IoUringSqe::new(IoUringOpcode::Close, 11);
    bad.fd = -1;

    assert_eq!(ring.submit_validated_batch(&[good, bad]), Err(Errno::Ebadf));
    assert!(ring.sq_is_empty());
    assert!(ring.peek_sqe().is_none());

    let mut read = IoUringSqe::new(IoUringOpcode::Read, 12);
    read.fd = 4;
    read.addr = 0x2000;
    read.len = 64;
    assert_eq!(ring.submit_validated_batch(&[good, read]), Ok(2));
    assert_eq!(ring.peek_sqe().map(|s| s.user_data), Some(10));
    ring.verify_invariants()
}

#[test]
fn dispatch_batch_maps_validation_and_handler_errors_to_negative_cqes() -> Result<(), Errno> {
    let mut ring: IoUring<4, 2> = IoUring::new();
    let mut bad_fd_read = IoUringSqe::new(IoUringOpcode::Read, 1);
    bad_fd_read.fd = -1;
    let mut valid_write = IoUringSqe::new(IoUringOpcode::Write, 2);
    valid_write.fd = 5;
    valid_write.addr = 0x3000;
    valid_write.len = 8;
    let mut valid_read = IoUringSqe::new(IoUringOpcode::Read, 3);
    valid_read.fd = 6;
    valid_read.addr = 0x4000;
    valid_read.len = 128;

    assert_eq!(
        ring.submit_batch(&[bad_fd_read, valid_write, valid_read]),
        Ok(3)
    );

    let mut dispatcher = StubKernelDispatcher { dispatched: 0 };
    // CQ capacity is 2, so only the first 2 SQEs complete.
    assert_eq!(ring.dispatch_batch(&mut dispatcher, 4), 2);
    assert!(ring.cq_is_full());
    assert_eq!(ring.sq_len(), 1);
    // Validation error on SQE 1 prevented handler invocation.
    assert_eq!(dispatcher.dispatched, 1);

    let mut out = [IoUringCqe::default(); 2];
    assert_eq!(ring.drain_cqes(&mut out), 2);
    assert_eq!(
        out.first().copied(),
        Some(IoUringCqe::from_errno(1, Errno::Ebadf))
    );
    assert_eq!(
        out.get(1).copied(),
        Some(IoUringCqe::from_errno(2, Errno::Epipe))
    );

    // Draining CQ allows the remaining valid SQE to dispatch.
    assert_eq!(ring.dispatch_batch(&mut dispatcher, 2), 1);
    assert_eq!(dispatcher.dispatched, 2);
    assert_eq!(ring.peek_cqe(), Some(&IoUringCqe::ok(3, 128, 0)));
    ring.verify_invariants()
}

#[test]
fn zero_capacity_ring_fails_invariant_check() {
    let ring: IoUring<0, 0> = IoUring::new();
    assert_eq!(ring.verify_invariants(), Err(Errno::Einval));
}
