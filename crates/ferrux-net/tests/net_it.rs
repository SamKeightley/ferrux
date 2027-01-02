// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-net`.

#![forbid(unsafe_code)]

use ferrux_net::{
    DGRAM_MAX_LEN, DGRAM_QUEUE_CAP, LOOPBACK_MAX_FRAME, LOOPBACK_RING_CAP, MAX_SOCKETS,
    SOCKET_BUF_SIZE, ShutdownHow, Socket, SocketArena, SocketState, SocketType,
};
use ferrux_types::{DeterministicHasher, Errno};

const SOCKET_BUF_SIZE_MINUS_10: usize = SOCKET_BUF_SIZE.saturating_sub(10);

#[test]
fn socket_state_shutdown_transitions_are_monotonic() -> Result<(), Errno> {
    let mut arena = SocketArena::new();
    let (a, b) = arena.socketpair(SocketType::Stream)?;

    assert_eq!(
        arena.get(a).map(Socket::state),
        Some(SocketState::Connected)
    );
    assert!(SocketState::Connected.allows_read());
    assert!(SocketState::Connected.allows_write());
    assert!(!SocketState::Connected.is_closed());
    assert!(SocketState::Closed.is_closed());
    assert!(!SocketState::Closed.allows_read());
    assert!(!SocketState::Closed.allows_write());

    // Read then Write -> ShutdownBoth.
    arena.shutdown(a, ShutdownHow::Read)?;
    assert_eq!(
        arena.get(a).map(Socket::state),
        Some(SocketState::ShutdownRead)
    );
    assert!(!SocketState::ShutdownRead.allows_read());
    assert!(SocketState::ShutdownRead.allows_write());

    // Idempotent repeat.
    arena.shutdown(a, ShutdownHow::Read)?;
    assert_eq!(
        arena.get(a).map(Socket::state),
        Some(SocketState::ShutdownRead)
    );

    arena.shutdown(a, ShutdownHow::Write)?;
    assert_eq!(
        arena.get(a).map(Socket::state),
        Some(SocketState::ShutdownBoth)
    );
    assert!(!SocketState::ShutdownBoth.allows_read());
    assert!(!SocketState::ShutdownBoth.allows_write());

    // Write then Read on peer also converges to ShutdownBoth.
    arena.shutdown(b, ShutdownHow::Write)?;
    assert_eq!(
        arena.get(b).map(Socket::state),
        Some(SocketState::ShutdownWrite)
    );
    assert!(SocketState::ShutdownWrite.allows_read());
    assert!(!SocketState::ShutdownWrite.allows_write());

    arena.shutdown(b, ShutdownHow::Read)?;
    assert_eq!(
        arena.get(b).map(Socket::state),
        Some(SocketState::ShutdownBoth)
    );
    assert!(arena.verify_invariants());
    Ok(())
}

#[test]
fn stream_partial_write_zero_len_and_repeated_wraparound() -> Result<(), Errno> {
    let mut arena = SocketArena::new();
    let (a, b) = arena.socketpair(SocketType::Stream)?;

    // Zero-length send does not alter buffer state.
    assert_eq!(arena.send(a, b"")?, 0);
    assert_eq!(arena.get(b).map(Socket::rx_len), Some(0));
    assert_eq!(arena.get(b).map(Socket::rx_is_empty), Some(true));

    // Leave exactly 10 bytes free, then send 32 bytes -> partial write of 10.
    let almost_full = [0x33u8; SOCKET_BUF_SIZE_MINUS_10];
    assert_eq!(arena.send(a, &almost_full)?, SOCKET_BUF_SIZE_MINUS_10);
    assert_eq!(arena.send(a, &[0x77u8; 32])?, 10);
    assert_eq!(arena.get(b).map(Socket::rx_len), Some(SOCKET_BUF_SIZE));
    assert_eq!(arena.send(a, b"x"), Err(Errno::Eagain));

    // Zero-length recv consumes nothing.
    let mut zero_buf: [u8; 0] = [];
    assert_eq!(arena.recv(b, &mut zero_buf)?, 0);
    assert_eq!(arena.get(b).map(Socket::rx_len), Some(SOCKET_BUF_SIZE));

    // Drain everything, then exercise repeated wrap-around cycles.
    let mut sink = [0u8; SOCKET_BUF_SIZE];
    assert_eq!(arena.recv(b, &mut sink)?, SOCKET_BUF_SIZE);
    assert_eq!(sink.get(..SOCKET_BUF_SIZE_MINUS_10), Some(&almost_full[..]));
    assert_eq!(
        sink.get(SOCKET_BUF_SIZE_MINUS_10..),
        Some(&[0x77u8; 10][..])
    );

    for round in 0u8..8 {
        let mut msg = [0u8; 97];
        for (idx, slot) in msg.iter_mut().enumerate() {
            let offset = u8::try_from(idx).unwrap_or(0);
            *slot = round.wrapping_mul(31).wrapping_add(offset);
        }
        assert_eq!(arena.send(a, &msg)?, msg.len());
        let mut out = [0u8; 97];
        assert_eq!(arena.recv(b, &mut out)?, out.len());
        assert_eq!(out, msg);
    }

    assert!(arena.verify_invariants());
    Ok(())
}

#[test]
fn stream_bidirectional_half_close_and_drain_before_eof() -> Result<(), Errno> {
    let mut arena = SocketArena::new();
    let (a, b) = arena.socketpair(SocketType::Stream)?;

    assert_eq!(arena.send(a, b"from-a")?, 6);
    assert_eq!(arena.send(b, b"from-b")?, 6);

    arena.shutdown(a, ShutdownHow::Write)?;
    assert_eq!(arena.send(a, b"blocked"), Err(Errno::Epipe));

    // A can still read from B even after shutting down its own write end.
    let mut buf = [0u8; 32];
    let n_a = arena.recv(a, &mut buf)?;
    assert_eq!(buf.get(..n_a), Some(&b"from-b"[..]));
    assert_eq!(arena.recv(a, &mut buf), Err(Errno::Eagain));

    // B can still send to A because A only shut down its write end.
    assert_eq!(arena.send(b, b"ok"), Ok(2));
    let n_ok = arena.recv(a, &mut buf)?;
    assert_eq!(buf.get(..n_ok), Some(&b"ok"[..]));

    // Shutting down B's read end still drains buffered data first, then returns EOF.
    arena.shutdown(b, ShutdownHow::Read)?;
    let n_b = arena.recv(b, &mut buf)?;
    assert_eq!(buf.get(..n_b), Some(&b"from-a"[..]));
    assert_eq!(arena.recv(b, &mut buf)?, 0);

    // Sending from a still-connected peer into a read-shut-down socket fails with EPIPE.
    let (c, d) = arena.socketpair(SocketType::Stream)?;
    arena.shutdown(d, ShutdownHow::Read)?;
    assert_eq!(arena.send(c, b"nope"), Err(Errno::Epipe));
    assert!(arena.verify_invariants());
    Ok(())
}

#[test]
fn datagram_bounds_empty_slots_truncation_and_wraparound() -> Result<(), Errno> {
    let mut arena = SocketArena::new();
    let (a, b) = arena.socketpair(SocketType::Datagram)?;

    // Exact maximum payload succeeds.
    let max_payload = [0xABu8; DGRAM_MAX_LEN];
    assert_eq!(arena.send(a, &max_payload)?, DGRAM_MAX_LEN);

    // Oversized datagram fails with EINVAL without consuming a queue slot.
    let oversized = [0xCDu8; DGRAM_MAX_LEN.saturating_add(1)];
    assert_eq!(arena.send(a, &oversized), Err(Errno::Einval));
    assert_eq!(arena.get(b).map(Socket::rx_len), Some(1));

    // Empty datagrams occupy queue slots.
    let remaining = DGRAM_QUEUE_CAP.saturating_sub(1);
    for _ in 0..remaining {
        assert_eq!(arena.send(a, b"")?, 0);
    }
    assert_eq!(arena.get(b).map(Socket::rx_len), Some(DGRAM_QUEUE_CAP));
    assert_eq!(arena.send(a, b"overflow"), Err(Errno::Eagain));

    // Truncated receive still consumes the full max-sized datagram.
    let mut small = [0u8; 8];
    assert_eq!(arena.recv(b, &mut small)?, 8);
    assert_eq!(small, [0xABu8; 8]);

    // Drain empty datagrams, then verify wrap-around FIFO order.
    let mut buf = [0u8; DGRAM_MAX_LEN];
    for _ in 0..remaining {
        assert_eq!(arena.recv(b, &mut buf)?, 0);
    }
    assert_eq!(arena.recv(b, &mut buf), Err(Errno::Eagain));

    for i in 0u8..10 {
        assert_eq!(arena.send(a, &[i, i.wrapping_add(1)])?, 2);
        let n = arena.recv(b, &mut buf)?;
        assert_eq!(buf.get(..n), Some(&[i, i.wrapping_add(1)][..]));
    }

    // Closing sender still lets receiver drain queued datagrams before EOF.
    assert_eq!(arena.send(a, b"one")?, 3);
    assert_eq!(arena.send(a, b"two")?, 3);
    arena.close(a)?;

    let n1 = arena.recv(b, &mut buf)?;
    assert_eq!(buf.get(..n1), Some(&b"one"[..]));
    let n2 = arena.recv(b, &mut buf)?;
    assert_eq!(buf.get(..n2), Some(&b"two"[..]));
    assert_eq!(arena.recv(b, &mut buf)?, 0);
    assert_eq!(arena.send(b, b"gone"), Err(Errno::Epipe));
    assert!(arena.verify_invariants());
    Ok(())
}

#[test]
fn close_stale_handles_and_atomic_socketpair_capacity() -> Result<(), Errno> {
    let mut arena = SocketArena::new();
    let pairs = MAX_SOCKETS / 2;
    let mut first_pair = None;
    for idx in 0..pairs {
        let pair = arena.socketpair(SocketType::Stream)?;
        if idx == 0 {
            first_pair = Some(pair);
        }
    }
    assert_eq!(arena.len(), MAX_SOCKETS);
    assert_eq!(arena.socketpair(SocketType::Datagram), Err(Errno::Enomem));

    let Some((a, b)) = first_pair else {
        return Err(Errno::Eio);
    };

    // Close only one socket so exactly 1 slot is free: socketpair must remain atomic.
    arena.close(a)?;
    assert_eq!(arena.len(), MAX_SOCKETS.saturating_sub(1));
    assert_eq!(arena.get(b).and_then(Socket::peer), None);
    assert_eq!(arena.socketpair(SocketType::Stream), Err(Errno::Enomem));
    assert_eq!(arena.len(), MAX_SOCKETS.saturating_sub(1));

    // Closing the peer frees the second slot and allows a fresh pair.
    arena.close(b)?;
    let (c, d) = arena.socketpair(SocketType::Datagram)?;
    assert_eq!(arena.len(), MAX_SOCKETS);

    // Stale handles must never alias the newly allocated sockets.
    let mut buf = [0u8; 8];
    assert_eq!(arena.close(a), Err(Errno::Ebadf));
    assert_eq!(arena.send(a, b"x"), Err(Errno::Ebadf));
    assert_eq!(arena.recv(a, &mut buf), Err(Errno::Ebadf));
    assert_eq!(arena.shutdown(a, ShutdownHow::Both), Err(Errno::Ebadf));
    assert_ne!(a, c);
    assert_ne!(a, d);
    assert_ne!(b, c);
    assert_ne!(b, d);
    assert!(arena.verify_invariants());
    Ok(())
}

#[test]
fn loopback_bounds_wraparound_dropped_counter_and_hash() -> Result<(), Errno> {
    let mut arena = SocketArena::new();
    let lb = arena.loopback_mut();
    assert!(lb.is_empty());
    assert!(!lb.is_full());
    assert_eq!(lb.dropped(), 0);
    assert!(lb.recv().is_none());

    // Empty frame and exact LOOPBACK_MAX_FRAME frame succeed.
    assert_eq!(lb.send(10, 20, b"")?, 0);
    let max_frame = [0xEEu8; LOOPBACK_MAX_FRAME];
    assert_eq!(lb.send(30, 40, &max_frame)?, LOOPBACK_MAX_FRAME);

    // Oversized frame returns EINVAL and does NOT increment dropped().
    let too_big = [0u8; LOOPBACK_MAX_FRAME.saturating_add(1)];
    assert_eq!(lb.send(1, 2, &too_big), Err(Errno::Einval));
    assert_eq!(lb.dropped(), 0);

    let p0 = lb.recv();
    assert_eq!(p0.as_ref().map(|p| p.is_empty()), Some(true));
    assert_eq!(
        p0.as_ref().map(|p| (p.src_port, p.dst_port, p.len())),
        Some((10, 20, 0))
    );

    let p1 = lb.recv();
    assert_eq!(p1.as_ref().map(|p| p.payload()), Some(&max_frame[..]));
    assert!(lb.is_empty());

    // Wrap around the ring multiple times checking FIFO order.
    for i in 0u16..40 {
        assert_eq!(
            lb.send(i, i.wrapping_add(100), &[u8::try_from(i).unwrap_or(0)])?,
            1
        );
        let pkt = lb.recv();
        assert_eq!(pkt.as_ref().map(|p| p.src_port), Some(i));
        assert_eq!(pkt.as_ref().map(|p| p.dst_port), Some(i.wrapping_add(100)));
        assert_eq!(
            pkt.as_ref().map(|p| p.payload()),
            Some(&[u8::try_from(i).unwrap_or(0)][..])
        );
    }

    // Fill ring and verify dropped() increments on EAGAIN and changes hash.
    for i in 0..LOOPBACK_RING_CAP {
        let port = u16::try_from(i).unwrap_or(0);
        assert_eq!(lb.send(port, 7, b"f")?, 1);
    }
    assert!(lb.is_full());
    let h_before_drop = lb.hash_state();

    assert_eq!(lb.send(100, 7, b"d1"), Err(Errno::Eagain));
    assert_eq!(lb.send(101, 7, b"d2"), Err(Errno::Eagain));
    assert_eq!(lb.dropped(), 2);
    assert_eq!(lb.len(), LOOPBACK_RING_CAP);

    let h_after_drop = lb.hash_state();
    assert_ne!(h_before_drop, h_after_drop);

    // hash_into matches hash_state.
    let mut hasher = DeterministicHasher::new();
    lb.hash_into(&mut hasher);
    assert_eq!(hasher.finish(), h_after_drop);
    assert!(lb.verify_invariants());
    assert!(arena.verify_invariants());
    Ok(())
}

#[test]
fn arena_hash_is_deterministic_and_sensitive_to_state() -> Result<(), Errno> {
    let run = |msg: &[u8]| -> Result<u64, Errno> {
        let mut arena = SocketArena::new();
        let (a, b) = arena.socketpair(SocketType::Stream)?;
        let (c, d) = arena.socketpair(SocketType::Datagram)?;
        let _ = arena.send(a, msg)?;
        let _ = arena.send(c, b"pkt")?;
        arena.shutdown(b, ShutdownHow::Write)?;
        let _ = arena.loopback_mut().send(5000, 80, msg)?;
        let _ = arena.get(d);
        assert!(arena.verify_invariants());
        Ok(arena.hash_state())
    };

    assert_eq!(run(b"deterministic")?, run(b"deterministic")?);
    assert_ne!(run(b"deterministic")?, run(b"divergent")?);
    Ok(())
}
