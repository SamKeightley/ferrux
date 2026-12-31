// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-virtio-rng`.

use ferrux_types::{Errno, LogicalTick};
use ferrux_virtio_rng::{RNG_MAX_REQ_BYTES, RngRequest, VirtioRng};

#[test]
fn reproducible_output_and_hash_from_same_seed() {
    let mut r1: VirtioRng<8> = VirtioRng::new(0xDEAD_BEEF_CAFE_BABE, 1024, 1_000).unwrap();
    let mut r2: VirtioRng<8> = VirtioRng::new(0xDEAD_BEEF_CAFE_BABE, 1024, 1_000).unwrap();
    assert_eq!(r1.hash_state(), r2.hash_state());

    let mut b1 = [0u8; 32];
    let mut b2 = [0u8; 32];
    assert_eq!(r1.fill_direct(LogicalTick(0), &mut b1), Ok(32));
    assert_eq!(r2.fill_direct(LogicalTick(0), &mut b2), Ok(32));
    assert_eq!(b1, b2);
    assert_eq!(r1.hash_state(), r2.hash_state());
    assert_eq!(r1.total_bytes_served(), 32);

    // Different seed produces distinct stream and state hash.
    let mut r3: VirtioRng<8> = VirtioRng::new(0x1234, 1024, 1_000).unwrap();
    let mut b3 = [0u8; 32];
    assert_eq!(r3.fill_direct(LogicalTick(0), &mut b3), Ok(32));
    assert_ne!(b1, b3);
    assert_ne!(r1.hash_state(), r3.hash_state());
}

#[test]
fn quota_enforcement_window_refill_and_queue_lifecycle() {
    let mut rng: VirtioRng<2> = VirtioRng::new(42, 24, 1_000).unwrap();
    let req1 = RngRequest::new(1, 16).unwrap();
    let req2 = RngRequest::new(2, 16).unwrap();
    let req3 = RngRequest::new(3, 8).unwrap();

    assert_eq!(rng.enqueue(req1), Ok(()));
    assert_eq!(rng.enqueue(req2), Ok(()));
    assert_eq!(rng.enqueue(req3), Err(Errno::Enospc));
    assert_eq!(rng.queued_count(), 2);

    let mut buf = [0u8; 32];
    // Undersized output buffer leaves request queued.
    let mut small = [0u8; 8];
    assert_eq!(
        rng.service_next(LogicalTick(10), &mut small),
        Err(Errno::Einval)
    );
    assert_eq!(rng.queued_count(), 2);

    // First 16-byte request succeeds (8 bytes left in window).
    assert_eq!(
        rng.service_next(LogicalTick(10), &mut buf),
        Ok(Some((1, 16)))
    );
    assert_eq!(rng.quota_remaining(), 8);

    // Second 16-byte request exceeds remaining quota -> EAGAIN (still queued).
    assert_eq!(
        rng.service_next(LogicalTick(500), &mut buf),
        Err(Errno::Eagain)
    );
    assert_eq!(rng.rate_limited_count(), 1);
    assert_eq!(rng.queued_count(), 1);

    // Once window_ns (1000) elapses, quota refills and request 2 succeeds.
    assert_eq!(
        rng.service_next(LogicalTick(1_000), &mut buf),
        Ok(Some((2, 16)))
    );
    assert_eq!(rng.total_bytes_served(), 32);
    assert_eq!(rng.service_next(LogicalTick(1_000), &mut buf), Ok(None));
    assert_eq!(rng.verify_invariants(), Ok(()));
}

#[test]
fn zero_and_oversized_validation() {
    assert_eq!(RngRequest::new(0, 0), Err(Errno::Einval));
    assert_eq!(
        RngRequest::new(0, RNG_MAX_REQ_BYTES + 1),
        Err(Errno::Einval)
    );
    assert!(VirtioRng::<4>::new(0, 0, 100).is_err());
    assert!(VirtioRng::<4>::new(0, 100, 0).is_err());

    let mut rng: VirtioRng<4> = VirtioRng::new(7, 512, 100).unwrap();
    let mut empty = [];
    let mut huge = [0u8; RNG_MAX_REQ_BYTES + 1];
    assert_eq!(rng.fill_direct(LogicalTick(0), &mut empty), Err(Errno::Einval));
    assert_eq!(rng.fill_direct(LogicalTick(0), &mut huge), Err(Errno::Einval));
    assert_eq!(rng.verify_invariants(), Ok(()));
}
