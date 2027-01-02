// SPDX-License-Identifier: GPL-2.0-only
//! Integration stress tests for `ferrux-ipc` pipes and [`PipeArena`].
//!
//! Exercises repeated ring wrap-around cycles, interleaved partial reads and
//! writes, multi-reader/multi-writer close ordering, POSIX `EPIPE` / `EAGAIN` /
//! `EBADF` / EOF transitions, and generational arena exhaustion/reuse
//! determinism under the strict workspace lint profile.

use ferrux_ipc::{MAX_PIPES, PIPE_BUF, PIPE_BUF_SIZE, Pipe, PipeArena};
use ferrux_types::{DeterministicHasher, Errno, GenId};

/// Generates a deterministic byte from a monotonically increasing stream index.
const fn stream_byte(seq: u64) -> u8 {
    let mixed = seq
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(0xBF58_476D_1CE4_E5B9);
    ((mixed >> 24) ^ mixed) as u8
}

/// Fills `buf` with deterministic stream bytes starting at `seq`.
fn fill_stream(buf: &mut [u8], seq: u64) -> u64 {
    let mut next = seq;
    for slot in buf.iter_mut() {
        *slot = stream_byte(next);
        next = next.wrapping_add(1);
    }
    next
}

/// Verifies `buf` matches deterministic stream bytes starting at `seq`.
fn assert_stream(buf: &[u8], seq: u64) -> u64 {
    let mut next = seq;
    for &actual in buf.iter() {
        let expected = stream_byte(next);
        assert_eq!(actual, expected, "stream mismatch at sequence {next}");
        next = next.wrapping_add(1);
    }
    next
}

/// Computes the deterministic state hash of a single [`Pipe`].
fn hash_pipe(pipe: &Pipe) -> u64 {
    let mut hasher = DeterministicHasher::new();
    pipe.hash_state(&mut hasher);
    hasher.finish()
}

/// Computes the deterministic state hash of a [`PipeArena`].
fn hash_arena<const N: usize>(arena: &PipeArena<N>) -> u64 {
    let mut hasher = DeterministicHasher::new();
    arena.hash_state(&mut hasher);
    hasher.finish()
}

/// Runs a deterministic multi-phase stress workload on an arena and records
/// `hash_state` digests at each checkpoint.
fn run_arena_workload(arena: &mut PipeArena<8>) -> Vec<u64> {
    let mut checkpoints = Vec::new();
    let mut ids: Vec<GenId<Pipe>> = Vec::new();

    // Phase 1: Fill arena to capacity and confirm Enomem.
    for _ in 0..8 {
        let created = arena.create_pipe();
        assert!(created.is_ok());
        if let Ok(id) = created {
            ids.push(id);
        }
    }
    assert_eq!(arena.len(), 8);
    assert_eq!(arena.create_pipe(), Err(Errno::Enomem));
    assert_eq!(arena.verify_invariants(), Ok(()));
    checkpoints.push(hash_arena(arena));

    // Phase 2: Wrap-around writes and partial drains across all live pipes.
    let mut tx = [0u8; 200];
    let mut rx = [0u8; 130];
    for (idx, &id) in ids.iter().enumerate() {
        let base = u64::try_from(idx).unwrap_or(0).wrapping_mul(1000);
        let _ = fill_stream(&mut tx, base);
        assert_eq!(arena.write(id, &tx), Ok(200));
        assert_eq!(arena.read(id, &mut rx), Ok(130));
        let _ = assert_stream(&rx, base);

        let extra_len = 186usize;
        let mut extra = [0u8; 186];
        let _ = fill_stream(&mut extra, base.wrapping_add(200));
        assert_eq!(arena.write(id, &extra), Ok(extra_len));
        // Only 0 bytes remain (70 unread + 186 written == 256).
        assert_eq!(arena.write(id, b"Z"), Err(Errno::Eagain));
        assert_eq!(arena.verify_invariants(), Ok(()));
    }
    checkpoints.push(hash_arena(arena));

    // Phase 3: Reclaim odd-indexed pipes via alternating close orders.
    let mut stale: Vec<GenId<Pipe>> = Vec::new();
    for (idx, &id) in ids.iter().enumerate() {
        if (idx & 1) == 1 {
            if let Some(pipe) = arena.get_mut(id) {
                pipe.open_read();
                pipe.open_write();
            }
            if (idx & 2) == 0 {
                assert_eq!(arena.close_read(id), Ok(()));
                assert_eq!(arena.close_write(id), Ok(()));
                // Still 1 reader and 1 writer open.
                assert!(arena.get(id).is_some());
                assert_eq!(arena.close_read(id), Ok(()));
                assert_eq!(arena.write(id, b"x"), Err(Errno::Epipe));
                assert_eq!(arena.close_write(id), Ok(()));
            } else {
                assert_eq!(arena.close_write(id), Ok(()));
                assert_eq!(arena.close_write(id), Ok(()));
                // Still 2 readers open, 0 writers.
                assert_eq!(arena.write(id, b"x"), Err(Errno::Ebadf));
                assert_eq!(arena.close_read(id), Ok(()));
                assert_eq!(arena.close_read(id), Ok(()));
            }
            stale.push(id);
        }
    }
    assert_eq!(arena.len(), 4);
    for &old in &stale {
        assert!(arena.get(old).is_none());
        assert_eq!(arena.write(old, b"a"), Err(Errno::Ebadf));
        assert_eq!(arena.read(old, &mut rx), Err(Errno::Ebadf));
    }
    assert_eq!(arena.verify_invariants(), Ok(()));
    checkpoints.push(hash_arena(arena));

    // Phase 4: Reallocate all 4 reclaimed slots and verify stale handles remain invalid.
    let mut fresh: Vec<GenId<Pipe>> = Vec::new();
    for slot in 0..4 {
        let created = arena.create_pipe();
        assert!(created.is_ok());
        if let Ok(id) = created {
            let mut payload = [0u8; 64];
            let _ = fill_stream(
                &mut payload,
                u64::try_from(slot).unwrap_or(0).wrapping_add(5000),
            );
            assert_eq!(arena.write(id, &payload), Ok(64));
            fresh.push(id);
        }
    }
    assert_eq!(arena.len(), 8);
    assert_eq!(arena.create_pipe(), Err(Errno::Enomem));
    for &old in &stale {
        assert!(arena.get(old).is_none());
        assert_eq!(arena.close_read(old), Err(Errno::Ebadf));
        assert_eq!(arena.close_write(old), Err(Errno::Ebadf));
    }
    for &id in &fresh {
        assert!(arena.get(id).is_some());
    }
    assert_eq!(arena.verify_invariants(), Ok(()));
    checkpoints.push(hash_arena(arena));

    checkpoints
}

#[test]
fn repeated_ring_wrap_around_cycles_preserve_fifo_integrity() {
    let mut pipe = Pipe::new();
    let write_sizes = [37usize, 73, 193, 256, 61, 127, 19, 255];
    let read_sizes = [29usize, 64, 149, 256, 17, 113, 41, 200];

    let mut write_seq: u64 = 0;
    let mut read_seq: u64 = 0;
    let mut tx = [0u8; PIPE_BUF_SIZE];
    let mut rx = [0u8; PIPE_BUF_SIZE];
    let mut total_written: u64 = 0;
    let mut total_read: u64 = 0;

    for cycle in 0..64usize {
        let w_len = write_sizes.get(cycle & 7).copied().unwrap_or(37);
        let r_len = read_sizes
            .get((cycle.wrapping_mul(3)) & 7)
            .copied()
            .unwrap_or(29);

        if let Some(src) = tx.get_mut(..w_len) {
            let next_after_fill = fill_stream(src, write_seq);
            match pipe.write(src) {
                Ok(n) => {
                    assert!(n > 0 && n <= w_len);
                    write_seq = write_seq.wrapping_add(u64::try_from(n).unwrap_or(0));
                    total_written = total_written.wrapping_add(u64::try_from(n).unwrap_or(0));
                }
                Err(Errno::Eagain) => {
                    assert!(pipe.is_full() || (w_len <= PIPE_BUF && pipe.available() < w_len));
                    let _ = next_after_fill;
                }
                Err(other) => {
                    assert_eq!(other, Errno::Eagain);
                }
            }
        }
        assert_eq!(pipe.verify_invariants(), Ok(()));

        if let Some(dst) = rx.get_mut(..r_len) {
            match pipe.read(dst) {
                Ok(n) => {
                    assert!(n > 0 && n <= r_len);
                    if let Some(read_slice) = dst.get(..n) {
                        read_seq = assert_stream(read_slice, read_seq);
                    }
                    total_read = total_read.wrapping_add(u64::try_from(n).unwrap_or(0));
                }
                Err(Errno::Eagain) => {
                    assert!(pipe.is_empty());
                }
                Err(other) => {
                    assert_eq!(other, Errno::Eagain);
                }
            }
        }
        assert_eq!(pipe.verify_invariants(), Ok(()));
        assert_eq!(
            total_written.saturating_sub(total_read),
            u64::try_from(pipe.len()).unwrap_or(0)
        );
    }

    // Drain any remaining buffered bytes and confirm EOF-free empty EAGAIN.
    while !pipe.is_empty() {
        match pipe.read(&mut rx) {
            Ok(n) => {
                assert!(n > 0);
                if let Some(read_slice) = rx.get(..n) {
                    read_seq = assert_stream(read_slice, read_seq);
                }
                total_read = total_read.wrapping_add(u64::try_from(n).unwrap_or(0));
            }
            Err(other) => {
                assert_eq!(other, Errno::Eagain);
            }
        }
        assert_eq!(pipe.verify_invariants(), Ok(()));
    }
    assert_eq!(total_written, total_read);
    assert_eq!(pipe.read(&mut rx), Err(Errno::Eagain));
}

#[test]
fn full_ring_wrap_alignment_sweep() {
    let offsets = [0usize, 1, 17, 63, 64, 127, 128, 191, 255];

    for &offset in &offsets {
        let mut pipe = Pipe::new();
        if offset > 0 {
            let seed = [0xAAu8; PIPE_BUF_SIZE];
            let mut drain = [0u8; PIPE_BUF_SIZE];
            if let (Some(src), Some(dst)) = (seed.get(..offset), drain.get_mut(..offset)) {
                assert_eq!(pipe.write(src), Ok(offset));
                assert_eq!(pipe.read(dst), Ok(offset));
            }
        }
        assert!(pipe.is_empty());
        assert_eq!(pipe.verify_invariants(), Ok(()));

        // Fill completely across the wrap boundary so read_pos == write_pos.
        let mut payload = [0u8; PIPE_BUF_SIZE];
        let base = u64::try_from(offset).unwrap_or(0).wrapping_mul(17);
        let _ = fill_stream(&mut payload, base);
        assert_eq!(pipe.write(&payload), Ok(PIPE_BUF_SIZE));
        assert!(pipe.is_full());
        assert_eq!(pipe.available(), 0);
        assert_eq!(pipe.verify_invariants(), Ok(()));

        // Drain in two asymmetric chunks that cross the wrap boundary.
        let first_len = PIPE_BUF_SIZE.saturating_sub(offset).clamp(1, 100);
        let second_len = PIPE_BUF_SIZE.saturating_sub(first_len);
        let mut out = [0u8; PIPE_BUF_SIZE];
        let mut seq = base;

        if let Some(first) = out.get_mut(..first_len) {
            assert_eq!(pipe.read(first), Ok(first_len));
            seq = assert_stream(first, seq);
        }
        assert_eq!(pipe.verify_invariants(), Ok(()));

        if let Some(second) = out.get_mut(..second_len).filter(|s| !s.is_empty()) {
            assert_eq!(pipe.read(second), Ok(second_len));
            let _ = assert_stream(second, seq);
        }
        assert!(pipe.is_empty());
        assert_eq!(pipe.verify_invariants(), Ok(()));
    }
}

#[test]
fn interleaved_partial_writes_and_reads_match_stream_model() {
    let mut pipe = Pipe::new();
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut write_seq: u64 = 0;
    let mut read_seq: u64 = 0;
    let mut expected_len: usize = 0;

    let mut tx = [0u8; 320];
    let mut rx = [0u8; 320];

    for _step in 0..512usize {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let do_write = ((state >> 32) & 1) == 0;
        let req = usize::try_from(((state >> 33) & 0x12F).saturating_add(1))
            .unwrap_or(1)
            .min(320);

        if do_write {
            let expected_avail = PIPE_BUF_SIZE.saturating_sub(expected_len);
            assert_eq!(pipe.available(), expected_avail);
            if let Some(src) = tx.get_mut(..req) {
                let _ = fill_stream(src, write_seq);
                if expected_avail == 0 || (req <= PIPE_BUF && req > expected_avail) {
                    assert_eq!(pipe.write(src), Err(Errno::Eagain));
                } else {
                    let expected_n = req.min(expected_avail);
                    assert_eq!(pipe.write(src), Ok(expected_n));
                    write_seq = write_seq.wrapping_add(u64::try_from(expected_n).unwrap_or(0));
                    expected_len = expected_len.saturating_add(expected_n);
                }
            }
        } else if let Some(dst) = rx.get_mut(..req) {
            if expected_len == 0 {
                assert_eq!(pipe.read(dst), Err(Errno::Eagain));
            } else {
                let expected_n = req.min(expected_len);
                assert_eq!(pipe.read(dst), Ok(expected_n));
                if let Some(slice) = dst.get(..expected_n) {
                    read_seq = assert_stream(slice, read_seq);
                }
                expected_len = expected_len.saturating_sub(expected_n);
            }
        }

        assert_eq!(pipe.len(), expected_len);
        assert_eq!(pipe.is_empty(), expected_len == 0);
        assert_eq!(pipe.is_full(), expected_len == PIPE_BUF_SIZE);
        assert_eq!(pipe.verify_invariants(), Ok(()));
    }
}

#[test]
fn zero_length_read_and_write_edge_cases() {
    let mut pipe = Pipe::new();
    let mut empty_dst = [0u8; 0];

    // Open and empty: zero-length write and zero-length read both succeed immediately with Ok(0).
    assert_eq!(pipe.write(&[]), Ok(0));
    assert_eq!(pipe.read(&mut empty_dst), Ok(0));

    // Open and full: zero-length write is still Ok(0), zero-length read does not drain.
    let full = [0x7Eu8; PIPE_BUF_SIZE];
    assert_eq!(pipe.write(&full), Ok(PIPE_BUF_SIZE));
    assert_eq!(pipe.write(&[]), Ok(0));
    assert_eq!(pipe.read(&mut empty_dst), Ok(0));
    assert_eq!(pipe.len(), PIPE_BUF_SIZE);

    // Closed writer with full buffer: write(&[]) returns Ebadf; read(&mut []) is Ok(0).
    pipe.close_write();
    assert_eq!(pipe.write(&[]), Err(Errno::Ebadf));
    assert_eq!(pipe.read(&mut empty_dst), Ok(0));
    assert_eq!(pipe.len(), PIPE_BUF_SIZE);

    // Drain completely, then confirm zero-length read reports Ok(0).
    let mut sink = [0u8; PIPE_BUF_SIZE];
    assert_eq!(pipe.read(&mut sink), Ok(PIPE_BUF_SIZE));
    assert_eq!(pipe.read(&mut empty_dst), Ok(0));

    // Closed reader with open writer: 0-byte write succeeds immediately (Linux fs/pipe.c).
    let mut pipe2 = Pipe::new();
    pipe2.close_read();
    assert_eq!(pipe2.write(&[]), Ok(0));
    assert_eq!(pipe2.write(b"a"), Err(Errno::Epipe));
    assert_eq!(pipe2.verify_invariants(), Ok(()));
    assert_eq!(pipe.verify_invariants(), Ok(()));
}

#[test]
fn multi_reader_close_ordering_defers_epipe_until_last_reader() {
    let mut pipe = Pipe::new();
    pipe.open_read();
    pipe.open_read();
    pipe.open_read();
    pipe.open_write();
    assert_eq!(pipe.readers(), 4);
    assert_eq!(pipe.writers(), 2);

    // Closing the first 3 readers keeps writes succeeding.
    for remaining in [3u32, 2, 1] {
        pipe.close_read();
        assert_eq!(pipe.readers(), remaining);
        assert_eq!(pipe.write(b"ok"), Ok(2));
        assert_eq!(pipe.verify_invariants(), Ok(()));
    }

    // Closing the final reader immediately triggers Epipe.
    pipe.close_read();
    assert_eq!(pipe.readers(), 0);
    assert_eq!(pipe.write(b"fail"), Err(Errno::Epipe));

    // Extra close_read saturates at 0 without underflow.
    pipe.close_read();
    assert_eq!(pipe.readers(), 0);

    // Remaining buffered bytes are still readable if drained directly.
    let mut out = [0u8; 16];
    assert_eq!(pipe.read(&mut out), Ok(6));
    assert_eq!(out.get(..6), Some(b"okokok".as_slice()));
    assert_eq!(pipe.verify_invariants(), Ok(()));
}

#[test]
fn multi_writer_close_ordering_defers_eof_until_last_writer() {
    let mut pipe = Pipe::new();
    pipe.open_read();
    pipe.open_write();
    pipe.open_write();
    pipe.open_write();
    assert_eq!(pipe.readers(), 2);
    assert_eq!(pipe.writers(), 4);

    let mut out = [0u8; 16];
    for remaining in [3u32, 2, 1] {
        pipe.close_write();
        assert_eq!(pipe.writers(), remaining);
        assert_eq!(pipe.read(&mut out), Err(Errno::Eagain));
        assert_eq!(pipe.verify_invariants(), Ok(()));
    }

    // Last writer sends tail bytes and closes.
    assert_eq!(pipe.write(b"final"), Ok(5));
    pipe.close_write();
    assert_eq!(pipe.writers(), 0);

    // Extra close_write saturates at 0 without underflow.
    pipe.close_write();
    assert_eq!(pipe.writers(), 0);

    // Buffered tail drains completely before EOF (Ok(0)).
    assert_eq!(pipe.read(&mut out), Ok(5));
    assert_eq!(out.get(..5), Some(b"final".as_slice()));
    assert_eq!(pipe.read(&mut out), Ok(0));
    assert_eq!(pipe.read(&mut out), Ok(0));
    assert_eq!(pipe.verify_invariants(), Ok(()));
}

#[test]
fn epipe_eagain_ebadf_eof_transition_matrix() {
    // Path 1: open empty -> full -> partial release -> Eagain -> Epipe overrides Eagain -> Epipe overrides Ebadf.
    let mut p = Pipe::new();
    let mut one = [0u8; 1];
    assert_eq!(p.read(&mut one), Err(Errno::Eagain));

    let full = [0x42u8; PIPE_BUF_SIZE];
    assert_eq!(p.write(&full), Ok(PIPE_BUF_SIZE));
    assert_eq!(p.write(b"x"), Err(Errno::Eagain));

    assert_eq!(p.read(&mut one), Ok(1));
    // Only 1 byte free: 2-byte write (<= PIPE_BUF) must fail atomically with EAGAIN.
    assert_eq!(p.write(b"YZ"), Err(Errno::Eagain));
    assert_eq!(p.write(b"Y"), Ok(1));
    assert_eq!(p.write(b"W"), Err(Errno::Eagain));

    p.close_read();
    assert_eq!(p.write(b"W"), Err(Errno::Epipe));
    p.close_write();
    assert_eq!(p.write(b"W"), Err(Errno::Epipe));
    assert!(p.is_closed());
    assert_eq!(p.verify_invariants(), Ok(()));

    // Path 2: full + close_write -> Ebadf on write -> full FIFO drain -> repeated EOF Ok(0).
    let mut p2 = Pipe::new();
    let mut payload = [0u8; PIPE_BUF_SIZE];
    let _ = fill_stream(&mut payload, 77);
    assert_eq!(p2.write(&payload), Ok(PIPE_BUF_SIZE));
    p2.close_write();
    assert_eq!(p2.write(b"no"), Err(Errno::Ebadf));

    let mut rx = [0u8; PIPE_BUF_SIZE];
    assert_eq!(p2.read(&mut rx), Ok(PIPE_BUF_SIZE));
    let _ = assert_stream(&rx, 77);
    assert_eq!(p2.read(&mut rx), Ok(0));
    assert_eq!(p2.read(&mut rx), Ok(0));
    assert_eq!(p2.verify_invariants(), Ok(()));
}

#[test]
fn arena_multi_ref_close_ordering_reclaims_only_at_zero_refs() {
    let mut arena: PipeArena<4> = PipeArena::new();
    let created = arena.create_pipe();
    assert!(created.is_ok());

    if let Ok(id) = created {
        if let Some(pipe) = arena.get_mut(id) {
            pipe.open_read();
            pipe.open_write();
        }
        assert_eq!(arena.len(), 1);
        assert_eq!(arena.write(id, b"hi"), Ok(2));

        // Close one writer and one reader -> still live (1R, 1W).
        assert_eq!(arena.close_write(id), Ok(()));
        assert_eq!(arena.close_read(id), Ok(()));
        assert_eq!(arena.len(), 1);
        assert_eq!(arena.write(id, b"!"), Ok(1));

        // Close final writer -> still live (1R, 0W), drains to EOF.
        assert_eq!(arena.close_write(id), Ok(()));
        assert_eq!(arena.len(), 1);
        assert_eq!(arena.write(id, b"?"), Err(Errno::Ebadf));

        let mut buf = [0u8; 8];
        assert_eq!(arena.read(id, &mut buf), Ok(3));
        assert_eq!(buf.get(..3), Some(b"hi!".as_slice()));
        assert_eq!(arena.read(id, &mut buf), Ok(0));

        // Close final reader -> reclaimed immediately.
        assert_eq!(arena.close_read(id), Ok(()));
        assert!(arena.is_empty());
        assert!(arena.get(id).is_none());
        assert_eq!(arena.read(id, &mut buf), Err(Errno::Ebadf));
        assert_eq!(arena.write(id, b"x"), Err(Errno::Ebadf));
        assert_eq!(arena.close_read(id), Err(Errno::Ebadf));
        assert_eq!(arena.close_write(id), Err(Errno::Ebadf));
        assert_eq!(arena.verify_invariants(), Ok(()));
    }
}

#[test]
fn arena_exhaustion_enomem_and_slot_reuse_determinism() {
    let mut arena: PipeArena<8> = PipeArena::new();
    let mut first_gen: Vec<GenId<Pipe>> = Vec::new();
    for _ in 0..8 {
        let created = arena.create_pipe();
        assert!(created.is_ok());
        if let Ok(id) = created {
            first_gen.push(id);
        }
    }
    assert_eq!(arena.capacity(), 8);
    assert_eq!(arena.len(), 8);
    assert_eq!(arena.create_pipe(), Err(Errno::Enomem));

    // Remove slot 2 unconditionally and close slot 5 via both ends.
    let removed_2 = first_gen.get(2).copied();
    let removed_5 = first_gen.get(5).copied();
    if let Some(id2) = removed_2 {
        assert!(arena.remove(id2).is_some());
        assert!(arena.remove(id2).is_none());
    }
    if let Some(id5) = removed_5 {
        assert_eq!(arena.close_read(id5), Ok(()));
        assert_eq!(arena.close_write(id5), Ok(()));
    }
    assert_eq!(arena.len(), 6);

    // Reallocating 2 pipes refills the arena to capacity with bumped generations.
    let mut recycled: Vec<GenId<Pipe>> = Vec::new();
    for _ in 0..2 {
        let created = arena.create_pipe();
        assert!(created.is_ok());
        if let Ok(id) = created {
            recycled.push(id);
        }
    }
    assert_eq!(arena.len(), 8);
    assert_eq!(arena.create_pipe(), Err(Errno::Enomem));

    for &old in [removed_2, removed_5].iter().flatten() {
        assert!(arena.get(old).is_none());
        assert_eq!(arena.write(old, b"stale"), Err(Errno::Ebadf));
        assert!(
            recycled
                .iter()
                .any(|new_id| new_id.index() == old.index()
                    && new_id.generation() != old.generation())
        );
    }
    assert_eq!(arena.verify_invariants(), Ok(()));
}

#[test]
fn arena_default_max_pipes_capacity_exhaustion_cycle() {
    let mut arena: PipeArena = PipeArena::new();
    assert_eq!(arena.capacity(), MAX_PIPES);

    let mut handles: Vec<GenId<Pipe>> = Vec::new();
    for idx in 0..MAX_PIPES {
        let created = arena.create_pipe();
        assert!(created.is_ok());
        if let Ok(id) = created {
            let tag = u8::try_from(idx & 0xFF).unwrap_or(0);
            assert_eq!(arena.write(id, &[tag]), Ok(1));
            handles.push(id);
        }
    }
    assert_eq!(arena.len(), MAX_PIPES);
    assert_eq!(arena.create_pipe(), Err(Errno::Enomem));

    // Reclaim the first half and verify payloads of the second half remain intact.
    let half = MAX_PIPES >> 1;
    for &id in handles.iter().take(half) {
        assert_eq!(arena.close_read(id), Ok(()));
        assert_eq!(arena.close_write(id), Ok(()));
    }
    assert_eq!(arena.len(), MAX_PIPES.saturating_sub(half));

    for (offset, &id) in handles.iter().skip(half).enumerate() {
        let mut byte = [0u8; 1];
        assert_eq!(arena.read(id, &mut byte), Ok(1));
        let expected = u8::try_from(half.saturating_add(offset) & 0xFF).unwrap_or(0);
        assert_eq!(byte, [expected]);
    }

    // Reallocate half and confirm Enomem again.
    for _ in 0..half {
        assert!(arena.create_pipe().is_ok());
    }
    assert_eq!(arena.len(), MAX_PIPES);
    assert_eq!(arena.create_pipe(), Err(Errno::Enomem));
    assert_eq!(arena.verify_invariants(), Ok(()));
}

#[test]
fn arena_deterministic_hash_replay_across_stress_workload() {
    let mut arena_a: PipeArena<8> = PipeArena::new();
    let mut arena_b: PipeArena<8> = PipeArena::new();

    let checkpoints_a = run_arena_workload(&mut arena_a);
    let checkpoints_b = run_arena_workload(&mut arena_b);
    assert_eq!(checkpoints_a, checkpoints_b);
    assert_eq!(checkpoints_a.len(), 4);

    // Mutating a single byte on one arena must diverge the digest.
    let mut arena_c: PipeArena<8> = PipeArena::new();
    let mut arena_d: PipeArena<8> = PipeArena::new();
    if let (Ok(id_c), Ok(id_d)) = (arena_c.create_pipe(), arena_d.create_pipe()) {
        assert_eq!(arena_c.write(id_c, b"ferrux"), Ok(6));
        assert_eq!(arena_d.write(id_d, b"ferrux"), Ok(6));
        assert_eq!(hash_arena(&arena_c), hash_arena(&arena_d));

        assert_eq!(arena_d.write(id_d, b"!"), Ok(1));
        assert_ne!(hash_arena(&arena_c), hash_arena(&arena_d));
    }
}

#[test]
fn pipe_hash_state_ignores_stale_drained_ring_slots() {
    let mut a = Pipe::new();
    let mut b = Pipe::new();

    let noise_a = [0xAAu8; 96];
    let noise_b = [0x55u8; 96];
    let mut sink = [0u8; 96];

    assert_eq!(a.write(&noise_a), Ok(96));
    assert_eq!(a.read(&mut sink), Ok(96));

    assert_eq!(b.write(&noise_b), Ok(96));
    assert_eq!(b.read(&mut sink), Ok(96));

    // Both pipes now have identical cursors, counts, and empty active ranges.
    assert_eq!(hash_pipe(&a), hash_pipe(&b));

    assert_eq!(a.write(b"payload"), Ok(7));
    assert_eq!(b.write(b"payload"), Ok(7));
    assert_eq!(hash_pipe(&a), hash_pipe(&b));
}
