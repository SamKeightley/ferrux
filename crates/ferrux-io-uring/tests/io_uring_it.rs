use ferrux_io_uring::{CQE_SIZE, IoUring, IoUringCqe, IoUringOpcode, IoUringSqe, SQE_SIZE};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn sqe_and_cqe_le_abi_roundtrip() {
    let sqe = IoUringSqe {
        opcode: IoUringOpcode::Write.to_raw(),
        flags: 0x04,
        ioprio: 7,
        fd: 3,
        off: 0x0102_0304_0506_0708,
        addr: 0xDEAD_BEEF_CAFE_BABE,
        len: 4096,
        op_flags: 0x11,
        user_data: 0xABCD_1234_5678_90EF,
        buf_index: 2,
        personality: 5,
        splice_fd_in: -1,
        pad2: [11, 22],
    };

    let raw_sqe = sqe.encode_le();
    assert_eq!(raw_sqe.len(), SQE_SIZE);
    assert_eq!(IoUringSqe::decode_le(&raw_sqe), Ok(sqe));

    // Wrong length or invalid opcode rejected
    assert_eq!(IoUringSqe::decode_le(&[0u8; 63]), Err(Errno::Einval));
    let mut bad_op = raw_sqe;
    if let Some(first) = bad_op.first_mut() {
        *first = 250;
    }
    assert_eq!(IoUringSqe::decode_le(&bad_op), Err(Errno::Einval));

    let cqe = IoUringCqe {
        user_data: 0xABCD_1234_5678_90EF,
        res: -22,
        flags: 0x03,
    };
    let raw_cqe = cqe.encode_le();
    assert_eq!(raw_cqe.len(), CQE_SIZE);
    assert_eq!(IoUringCqe::decode_le(&raw_cqe), Ok(cqe));
    assert_eq!(IoUringCqe::decode_le(&[0u8; 15]), Err(Errno::Einval));
}

#[test]
fn opcode_validation_and_full_ring_eagain() {
    let mut ring: IoUring<2, 2> = IoUring::new();

    // Unknown opcode rejected on submit
    let invalid = IoUringSqe {
        opcode: 99,
        ..IoUringSqe::default()
    };
    assert_eq!(ring.submit_sqe(invalid), Err(Errno::Einval));
    assert_eq!(ring.sq_len(), 0);

    // Fill SQ ring to capacity
    let s1 = IoUringSqe::new(IoUringOpcode::Nop, 1);
    let s2 = IoUringSqe::new(IoUringOpcode::Read, 2);
    let s3 = IoUringSqe::new(IoUringOpcode::Fsync, 3);
    assert_eq!(ring.submit_sqe(s1), Ok(()));
    assert_eq!(ring.submit_sqe(s2), Ok(()));
    assert_eq!(ring.submit_sqe(s3), Err(Errno::Eagain));
    assert_eq!(ring.sq_len(), 2);
    assert_eq!(ring.sq_free(), 0);

    // Batch submit exceeding free space fails atomically
    let mut ring2: IoUring<2, 2> = IoUring::new();
    assert_eq!(ring2.submit_sqe(s1), Ok(()));
    assert_eq!(ring2.submit_batch(&[s2, s3]), Err(Errno::Eagain));
    assert_eq!(ring2.sq_len(), 1);

    // Fill CQ ring to capacity -> EAGAIN on overflow push
    assert_eq!(
        ring.push_cqe(IoUringCqe {
            user_data: 1,
            res: 0,
            flags: 0,
        }),
        Ok(())
    );
    assert_eq!(
        ring.push_cqe(IoUringCqe {
            user_data: 2,
            res: 0,
            flags: 0,
        }),
        Ok(())
    );
    assert_eq!(
        ring.push_cqe(IoUringCqe {
            user_data: 3,
            res: 0,
            flags: 0,
        }),
        Err(Errno::Eagain)
    );
}

#[test]
fn batch_submit_complete_and_ring_wraparound() {
    let mut ring: IoUring<4, 4> = IoUring::new();

    // Perform 3 cycles of 3 ops (9 total > capacity 4) to force wraparound
    for round in 0u64..3 {
        let base = round.saturating_mul(10);
        let batch = [
            IoUringSqe::new(IoUringOpcode::Nop, base.saturating_add(1)),
            IoUringSqe::new(IoUringOpcode::PollAdd, base.saturating_add(2)),
            IoUringSqe::new(IoUringOpcode::Close, base.saturating_add(3)),
        ];
        assert_eq!(ring.submit_batch(&batch), Ok(3));
        assert_eq!(ring.sq_len(), 3);

        let done = ring.complete_batch(
            |sqe| IoUringCqe {
                user_data: sqe.user_data,
                res: 0,
                flags: u32::from(sqe.opcode),
            },
            4,
        );
        assert_eq!(done, 3);
        assert_eq!(ring.sq_len(), 0);
        assert_eq!(ring.cq_len(), 3);

        let mut out = [IoUringCqe::default(); 4];
        let drained = ring.drain_cqes(&mut out);
        assert_eq!(drained, 3);
        assert_eq!(
            out.first().map(|c| c.user_data),
            Some(base.saturating_add(1))
        );
        assert_eq!(
            out.get(1).map(|c| c.user_data),
            Some(base.saturating_add(2))
        );
        assert_eq!(
            out.get(2).map(|c| c.user_data),
            Some(base.saturating_add(3))
        );
    }

    assert_eq!(ring.sq_head(), 9);
    assert_eq!(ring.sq_tail(), 9);
    assert_eq!(ring.cq_head(), 9);
    assert_eq!(ring.cq_tail(), 9);
}

#[test]
fn hash_state_is_deterministic_and_sensitive_to_ring_changes() {
    let mut r1: IoUring<4, 4> = IoUring::new();
    let mut r2: IoUring<4, 4> = IoUring::new();

    let s1 = IoUringSqe::new(IoUringOpcode::Read, 101);
    let s2 = IoUringSqe::new(IoUringOpcode::Write, 202);
    assert_eq!(r1.submit_batch(&[s1, s2]), Ok(2));
    assert_eq!(r2.submit_batch(&[s1, s2]), Ok(2));

    let mut h1 = DeterministicHasher::new();
    r1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    r2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    // Completing one op changes the deterministic state hash
    assert_eq!(
        r2.complete_batch(
            |sqe| IoUringCqe {
                user_data: sqe.user_data,
                res: 128,
                flags: 0,
            },
            1
        ),
        1
    );
    let mut h3 = DeterministicHasher::new();
    r2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
