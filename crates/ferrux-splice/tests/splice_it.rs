#![forbid(unsafe_code)]

use ferrux_splice::{
    SPLICE_F_GIFT, SPLICE_F_MORE, SPLICE_F_MOVE, SPLICE_F_NONBLOCK, SpliceFlags, SpliceSubsystem,
};
use ferrux_types::Errno;

type SmallSplice = SpliceSubsystem<4, 16, 4, 4>;

#[test]
fn tee_zero_copy_isolation_and_refcount_lifecycle() -> Result<(), Errno> {
    let mut sys = SmallSplice::new();
    let src = sys.create_pipe(true)?;
    let dst = sys.create_pipe(true)?;

    let payload = b"hello-ferrux-tee";
    let written = sys.vmsplice_from_slices(src, &[payload], SpliceFlags::NONE)?;
    assert_eq!(written, payload.len());
    assert_eq!(sys.pool().allocated_pages(), 1);
    assert_eq!(sys.pool().total_refs(), 1);

    let src_front = sys.pipe(src)?.peek_front();
    let page_id = match src_front {
        Some(b) => b.page_id,
        None => return Err(Errno::Eio),
    };
    assert_eq!(sys.pool().refcount(page_id)?, 1);

    let teed = sys.tee(src, dst, payload.len(), SpliceFlags::NONE)?;
    assert_eq!(teed, payload.len());
    assert_eq!(sys.pool().allocated_pages(), 1);
    assert_eq!(sys.pool().total_refs(), 2);
    assert_eq!(sys.pool().refcount(page_id)?, 2);

    // Draining dst must leave src completely intact and page still live.
    let mut dst_buf = [0u8; 32];
    let dst_read = sys.read_pipe(dst, &mut dst_buf)?;
    assert_eq!(dst_read, payload.len());
    assert_eq!(dst_buf.get(..dst_read), Some(payload.as_slice()));
    assert_eq!(sys.pipe_bytes(dst)?, 0);
    assert_eq!(sys.pipe_bytes(src)?, payload.len());
    assert_eq!(sys.pool().allocated_pages(), 1);
    assert_eq!(sys.pool().refcount(page_id)?, 1);

    // Draining src drops the final ref and reclaims the page.
    let mut src_buf = [0u8; 32];
    let src_read = sys.read_pipe(src, &mut src_buf)?;
    assert_eq!(src_read, payload.len());
    assert_eq!(src_buf.get(..src_read), Some(payload.as_slice()));
    assert_eq!(sys.pool().refcount(page_id)?, 0);
    assert!(sys.pool().is_clean());

    Ok(())
}

#[test]
fn partial_splice_pipe_to_pipe_and_slice_endpoints() -> Result<(), Errno> {
    let mut sys = SmallSplice::new();
    let p1 = sys.create_pipe(true)?;
    let p2 = sys.create_pipe(true)?;

    let data = b"0123456789abcdef";
    let flags = SpliceFlags::from_raw(SPLICE_F_MOVE | SPLICE_F_MORE | SPLICE_F_NONBLOCK)?;
    assert_eq!(sys.splice_slice_to_pipe(data, p1, 16, flags)?, 16);
    assert_eq!(sys.pool().allocated_pages(), 1);
    assert_eq!(sys.pool().total_refs(), 1);

    // First partial splice splits the BufferRef without allocating a new page.
    assert_eq!(sys.splice_pipe_to_pipe(p1, p2, 6, flags)?, 6);
    assert_eq!(sys.pipe_bytes(p1)?, 10);
    assert_eq!(sys.pipe_bytes(p2)?, 6);
    assert_eq!(sys.pool().allocated_pages(), 1);
    assert_eq!(sys.pool().total_refs(), 2);

    // Second partial splice moves another 4 bytes.
    assert_eq!(sys.splice_pipe_to_pipe(p1, p2, 4, flags)?, 4);
    assert_eq!(sys.pipe_bytes(p1)?, 6);
    assert_eq!(sys.pipe_bytes(p2)?, 10);
    assert_eq!(sys.pool().allocated_pages(), 1);
    assert_eq!(sys.pool().total_refs(), 3);

    // Drain p2 in two partial slice splices.
    let mut out = [0u8; 16];
    let first = sys.splice_pipe_to_slice(p2, &mut out, 5, flags)?;
    assert_eq!(first, 5);
    assert_eq!(out.get(..5), Some(b"01234".as_slice()));
    let second = sys.splice_pipe_to_slice(p2, &mut out, 10, flags)?;
    assert_eq!(second, 5);
    assert_eq!(out.get(..5), Some(b"56789".as_slice()));
    assert_eq!(sys.pool().total_refs(), 1);

    // Final splice moves the remainder and releases p1.
    assert_eq!(sys.splice_pipe_to_pipe(p1, p2, 64, flags)?, 6);
    assert_eq!(sys.pipe_bytes(p1)?, 0);
    assert_eq!(sys.pipe_bytes(p2)?, 6);
    let tail = sys.splice_pipe_to_slice(p2, &mut out, 16, flags)?;
    assert_eq!(tail, 6);
    assert_eq!(out.get(..6), Some(b"abcdef".as_slice()));
    assert!(sys.pool().is_clean());

    Ok(())
}

#[test]
fn pool_exhaustion_ring_full_and_reclamation() -> Result<(), Errno> {
    let mut sys = SmallSplice::new();
    let p1 = sys.create_pipe(true)?;
    let p2 = sys.create_pipe(true)?;

    let gift_flags = SpliceFlags::from_raw(SPLICE_F_GIFT | SPLICE_F_NONBLOCK)?;
    let chunk = b"AAAABBBBCCCCDDDD"; // 16 bytes = 1 full page

    // Fill all 4 pool pages across p1.
    let imported = sys.vmsplice_from_slices(p1, &[chunk, chunk, chunk, chunk], gift_flags)?;
    assert_eq!(imported, 64);
    assert_eq!(sys.pool().allocated_pages(), 4);
    assert_eq!(sys.pool().free_pages(), 0);

    // Next import into p2 hits ENOMEM because the pool is exhausted.
    assert_eq!(
        sys.vmsplice_from_slices(p2, &[b"x"], gift_flags),
        Err(Errno::Enomem)
    );

    // Importing a 5th page into already-full p1 returns EAGAIN (ring full check first).
    assert_eq!(
        sys.vmsplice_from_slices(p1, &[b"x"], gift_flags),
        Err(Errno::Eagain)
    );

    // Closing p1 explicitly releases all 4 refs and reclaims every page.
    let released = sys.close_pipe(p1)?;
    assert_eq!(released, 4);
    assert!(sys.pool().is_clean());
    assert_eq!(sys.pool().free_pages(), 4);

    // Pool is immediately reusable after reclamation.
    assert_eq!(
        sys.vmsplice_from_slices(p2, &[b"reused"], gift_flags)?,
        6
    );
    assert_eq!(sys.pool().allocated_pages(), 1);
    assert_eq!(sys.close_pipe(p2)?, 1);
    assert!(sys.pool().is_clean());

    Ok(())
}

#[test]
fn error_semantics_and_stale_ref_rejection() -> Result<(), Errno> {
    assert_eq!(SpliceFlags::from_raw(0x100), Err(Errno::Einval));

    let mut sys = SmallSplice::new();
    let p1 = sys.create_pipe(true)?;
    let p2 = sys.create_pipe(true)?;
    let p3 = sys.create_pipe(true)?;
    let p4 = sys.create_pipe(true)?;
    assert_eq!(sys.create_pipe(true), Err(Errno::Emfile));

    // Self-splice and self-tee are rejected.
    assert_eq!(
        sys.splice_pipe_to_pipe(p1, p1, 4, SpliceFlags::NONE),
        Err(Errno::Einval)
    );
    assert_eq!(sys.tee(p1, p1, 4, SpliceFlags::NONE), Err(Errno::Einval));

    // Empty open pipe yields EAGAIN.
    let mut buf = [0u8; 8];
    assert_eq!(sys.read_pipe(p1, &mut buf), Err(Errno::Eagain));
    assert_eq!(sys.tee(p1, p2, 4, SpliceFlags::NONE), Err(Errno::Eagain));

    // Closing write end makes empty pipe return EOF (Ok(0)).
    sys.close_write_end(p1)?;
    assert_eq!(sys.read_pipe(p1, &mut buf)?, 0);
    assert_eq!(sys.tee(p1, p2, 4, SpliceFlags::NONE)?, 0);

    // Writing to a pipe with closed read end yields EPIPE.
    let _ = sys.close_read_end(p2)?;
    assert_eq!(
        sys.vmsplice_from_slices(p2, &[b"hi"], SpliceFlags::NONE),
        Err(Errno::Epipe)
    );

    // Closing p3 and p4 returns EBADF on subsequent operations.
    let _ = sys.close_pipe(p3)?;
    let _ = sys.close_pipe(p4)?;
    assert_eq!(sys.pipe_len(p3), Err(Errno::Ebadf));
    assert_eq!(sys.close_pipe(p3), Err(Errno::Ebadf));

    // Stale generation / double-free rejection on PagePool.
    let mut pool = ferrux_splice::PagePool::<2, 16>::new();
    let r = pool.alloc_and_copy(b"abc", false)?;
    assert!(pool.release_ref(r)?);
    assert_eq!(pool.release_ref(r), Err(Errno::Einval));
    assert_eq!(pool.clone_ref(r), Err(Errno::Einval));
    assert_eq!(pool.slice_for(r), Err(Errno::Einval));

    Ok(())
}

#[test]
fn deterministic_hash_state_reproducible_and_sensitive() -> Result<(), Errno> {
    let run = || -> Result<u64, Errno> {
        let mut sys = SmallSplice::new();
        let a = sys.create_pipe(true)?;
        let b = sys.create_pipe(false)?;
        let _ = sys.vmsplice_from_slices(a, &[b"det-", b"state"], SpliceFlags::NONE)?;
        let _ = sys.tee(a, b, 5, SpliceFlags::NONE)?;
        let _ = sys.splice_pipe_to_pipe(a, b, 4, SpliceFlags::NONE)?;
        Ok(sys.hash_state())
    };

    let h1 = run()?;
    let h2 = run()?;
    assert_eq!(h1, h2);

    let mut altered = SmallSplice::new();
    let a = altered.create_pipe(true)?;
    let b = altered.create_pipe(false)?;
    let _ = altered.vmsplice_from_slices(a, &[b"det-", b"statX"], SpliceFlags::NONE)?;
    let _ = altered.tee(a, b, 5, SpliceFlags::NONE)?;
    let _ = altered.splice_pipe_to_pipe(a, b, 4, SpliceFlags::NONE)?;
    assert_ne!(h1, altered.hash_state());

    Ok(())
}
