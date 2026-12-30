use ferrux_aio::{AioRing, Cqe, ECANCELED, Opcode, Sqe};
use ferrux_types::Errno;

#[test]
fn capacity_validation_rejects_non_power_of_two_and_zero() {
    assert_eq!(AioRing::<0, 4>::new(), Err(Errno::Einval));
    assert_eq!(AioRing::<4, 0>::new(), Err(Errno::Einval));
    assert_eq!(AioRing::<3, 4>::new(), Err(Errno::Einval));
    assert_eq!(AioRing::<4, 6>::new(), Err(Errno::Einval));

    let ok = AioRing::<4, 8>::new();
    assert!(ok.is_ok());
}

#[test]
fn ring_wraparound_across_u32_max() {
    let start = u32::MAX - 1;
    let mut ring: AioRing<4, 4> = match AioRing::with_initial_indices(start, start) {
        Ok(r) => r,
        Err(_) => unreachable!("valid power-of-two capacity"),
    };

    for i in 0u64..10 {
        assert_eq!(ring.push_sqe(Sqe::nop(100 + i)), Ok(()));
        assert_eq!(ring.submit(), 1);
        let cqe = ring.drain_cqe();
        assert_eq!(
            cqe,
            Some(Cqe {
                user_data: 100 + i,
                res: 0,
                flags: 0,
            })
        );
    }

    let expected = start.wrapping_add(10);
    assert_eq!(ring.sq_head(), expected);
    assert_eq!(ring.sq_tail(), expected);
    assert_eq!(ring.cq_head(), expected);
    assert_eq!(ring.cq_tail(), expected);
    assert_eq!(ring.cq_overflow(), 0);
}

#[test]
fn cq_overflow_counts_dropped_completions_when_full() {
    let mut ring: AioRing<8, 2> = match AioRing::new() {
        Ok(r) => r,
        Err(_) => unreachable!("valid power-of-two capacity"),
    };

    for i in 0u64..5 {
        assert_eq!(ring.push_sqe(Sqe::nop(i)), Ok(()));
    }
    assert_eq!(ring.submit(), 5);
    assert!(ring.cq_is_full());
    assert_eq!(ring.cq_len(), 2);
    assert_eq!(ring.cq_overflow(), 3);

    let mut out = [Cqe::default(); 4];
    let drained = ring.drain_cqes(&mut out);
    assert_eq!(drained, 2);
    assert_eq!(out[0].user_data, 0);
    assert_eq!(out[1].user_data, 1);
    assert!(ring.cq_is_empty());
}

#[test]
fn linked_sqe_failure_cancels_subsequent_in_flight_entries() {
    let mut ring: AioRing<8, 8> = match AioRing::new() {
        Ok(r) => r,
        Err(_) => unreachable!("valid power-of-two capacity"),
    };

    assert_eq!(
        ring.push_sqe(Sqe::read(3, 0, 0x1000, 64, 1).with_link()),
        Ok(())
    );
    assert_eq!(
        ring.push_sqe(Sqe::write(3, 0, 0x2000, 64, 2).with_link()),
        Ok(())
    );
    assert_eq!(ring.push_sqe(Sqe::fsync(3, 3)), Ok(()));
    // Independent unlinked op after the chain.
    assert_eq!(ring.push_sqe(Sqe::timeout(500, 4)), Ok(()));

    assert_eq!(ring.submit(), 4);
    assert_eq!(ring.in_flight_len(), 4);

    // Fail first op in the chain with -EIO (-5).
    assert_eq!(ring.complete(1, -5), Ok(3));
    assert_eq!(ring.in_flight_len(), 1);

    let mut out = [Cqe::default(); 4];
    assert_eq!(ring.drain_cqes(&mut out), 3);
    assert_eq!(
        out[0],
        Cqe {
            user_data: 1,
            res: -5,
            flags: 0,
        }
    );
    assert_eq!(
        out[1],
        Cqe {
            user_data: 2,
            res: -ECANCELED,
            flags: 0,
        }
    );
    assert_eq!(
        out[2],
        Cqe {
            user_data: 3,
            res: -ECANCELED,
            flags: 0,
        }
    );

    // Independent op 4 is unaffected and completes normally.
    assert_eq!(ring.complete(4, 0), Ok(1));
    assert_eq!(
        ring.drain_cqe(),
        Some(Cqe {
            user_data: 4,
            res: 0,
            flags: 0,
        })
    );
}

#[test]
fn cancel_opcode_cancels_target_and_reports_enoent_for_missing() {
    let mut ring: AioRing<8, 8> = match AioRing::new() {
        Ok(r) => r,
        Err(_) => unreachable!("valid power-of-two capacity"),
    };

    assert_eq!(ring.push_sqe(Sqe::poll_add(5, 0x1, 42)), Ok(()));
    assert_eq!(ring.submit(), 1);
    assert_eq!(ring.in_flight_len(), 1);

    assert_eq!(ring.push_sqe(Sqe::cancel(42, 99)), Ok(()));
    assert_eq!(ring.push_sqe(Sqe::cancel(999, 100)), Ok(()));
    assert_eq!(ring.submit(), 2);
    assert_eq!(ring.in_flight_len(), 0);

    let mut out = [Cqe::default(); 4];
    assert_eq!(ring.drain_cqes(&mut out), 3);
    assert_eq!(
        out[0],
        Cqe {
            user_data: 42,
            res: -ECANCELED,
            flags: 0,
        }
    );
    assert_eq!(
        out[1],
        Cqe {
            user_data: 99,
            res: 0,
            flags: 0,
        }
    );
    assert_eq!(
        out[2],
        Cqe {
            user_data: 100,
            res: -2, // -ENOENT
            flags: 0,
        }
    );
}

#[test]
fn invalid_opcode_and_negative_fd_are_rejected_and_break_links() {
    let mut ring: AioRing<8, 8> = match AioRing::new() {
        Ok(r) => r,
        Err(_) => unreachable!("valid power-of-two capacity"),
    };

    // Invalid opcode followed by a linked Nop.
    let bad_op = Sqe {
        opcode: 0xFE,
        user_data: 10,
        ..Sqe::default()
    }
    .with_link();
    assert_eq!(ring.push_sqe(bad_op), Ok(()));
    assert_eq!(ring.push_sqe(Sqe::nop(11)), Ok(()));

    // Negative fd for Read followed by a linked Fsync.
    assert_eq!(
        ring.push_sqe(Sqe::read(-1, 0, 0, 16, 20).with_link()),
        Ok(())
    );
    assert_eq!(ring.push_sqe(Sqe::fsync(3, 21)), Ok(()));

    assert_eq!(ring.submit(), 4);
    assert_eq!(ring.in_flight_len(), 0);

    let mut out = [Cqe::default(); 4];
    assert_eq!(ring.drain_cqes(&mut out), 4);
    assert_eq!(
        out[0],
        Cqe {
            user_data: 10,
            res: -22, // -EINVAL
            flags: 0,
        }
    );
    assert_eq!(
        out[1],
        Cqe {
            user_data: 11,
            res: -ECANCELED,
            flags: 0,
        }
    );
    assert_eq!(
        out[2],
        Cqe {
            user_data: 20,
            res: -9, // -EBADF
            flags: 0,
        }
    );
    assert_eq!(
        out[3],
        Cqe {
            user_data: 21,
            res: -ECANCELED,
            flags: 0,
        }
    );
}

#[test]
fn opcode_from_raw_and_hash_state_determinism() {
    assert_eq!(Opcode::from_raw(0), Ok(Opcode::Nop));
    assert_eq!(Opcode::from_raw(1), Ok(Opcode::Read));
    assert_eq!(Opcode::from_raw(2), Ok(Opcode::Write));
    assert_eq!(Opcode::from_raw(3), Ok(Opcode::Fsync));
    assert_eq!(Opcode::from_raw(4), Ok(Opcode::PollAdd));
    assert_eq!(Opcode::from_raw(5), Ok(Opcode::Cancel));
    assert_eq!(Opcode::from_raw(6), Ok(Opcode::Timeout));
    assert_eq!(Opcode::from_raw(7), Err(Errno::Einval));

    let mut a: AioRing<8, 8> = match AioRing::new() {
        Ok(r) => r,
        Err(_) => unreachable!("valid capacity"),
    };
    let mut b: AioRing<8, 8> = match AioRing::new() {
        Ok(r) => r,
        Err(_) => unreachable!("valid capacity"),
    };

    for ring in [&mut a, &mut b] {
        assert_eq!(ring.push_sqe(Sqe::read(3, 8, 0x4000, 128, 7)), Ok(()));
        assert_eq!(ring.push_sqe(Sqe::nop(8)), Ok(()));
        assert_eq!(ring.submit(), 2);
    }

    assert_eq!(a.hash_state(), b.hash_state());
    assert_eq!(a.complete(7, 128), Ok(1));
    assert_ne!(a.hash_state(), b.hash_state());
}
