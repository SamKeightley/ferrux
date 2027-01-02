use ferrux_tty::pty::{
    CharDevice, ConsoleDevice, LineDiscipline, MAX_PTYS, PTY_BUF_SIZE, PtyMux, TtyDevice, Winsize,
    ioctl, poll,
};
use ferrux_types::Errno;

#[test]
fn alloc_unlock_open_lifecycle() {
    let mut mux = PtyMux::new();
    let h = mux.alloc().expect("alloc should succeed");

    // Newly allocated PTY starts locked and exposes its index via TIOCGPTN.
    assert_eq!(mux.ioctl_scalar(h, ioctl::TIOCGPTN, 0), Ok(0));
    assert_eq!(mux.is_locked(h), Ok(true));
    assert_eq!(mux.open_slave(h), Err(Errno::Eio));

    // Unlock via TIOCSPTLCK(0) then open slave.
    assert_eq!(mux.ioctl_scalar(h, ioctl::TIOCSPTLCK, 0), Ok(0));
    assert_eq!(mux.is_locked(h), Ok(false));
    assert_eq!(mux.open_slave(h), Ok(()));
    assert_eq!(mux.active_count(), 1);

    // Releasing invalidates the handle and frees the slot.
    assert_eq!(mux.release(h), Ok(()));
    assert_eq!(mux.active_count(), 0);
    assert_eq!(mux.get_ptn(h), Err(Errno::Ebadf));
}

#[test]
fn bidirectional_io_and_crnl_translation() {
    let mut mux = PtyMux::new();
    let h = mux.alloc().expect("alloc");
    assert_eq!(mux.set_locked(h, false), Ok(()));
    assert_eq!(mux.open_slave(h), Ok(()));

    // Disable canonical buffering to test immediate raw master->slave delivery
    // while keeping echo and ONLCR enabled.
    let ldisc = LineDiscipline {
        icanon: false,
        echo: true,
        icrnl: true,
        onlcr: true,
        ocrnl: false,
    };
    assert_eq!(mux.set_ldisc(h, ldisc), Ok(()));

    assert_eq!(mux.write_master(h, b"hi\r"), Ok(3));
    let mut slave_buf = [0u8; 16];
    let n = mux.read_slave(h, &mut slave_buf).expect("slave read");
    assert_eq!(slave_buf.get(..n), Some(b"hi\n".as_slice()));

    // Echoed bytes should have mapped NL -> CR-NL for master.
    let mut master_buf = [0u8; 16];
    let m = mux
        .read_master(h, &mut master_buf)
        .expect("master echo read");
    assert_eq!(master_buf.get(..m), Some(b"hi\r\n".as_slice()));

    // Slave writes to master with ONLCR.
    assert_eq!(mux.write_slave(h, b"ok\n"), Ok(3));
    let k = mux.read_master(h, &mut master_buf).expect("master read");
    assert_eq!(master_buf.get(..k), Some(b"ok\r\n".as_slice()));
}

#[test]
fn canonical_line_buffering_and_erase() {
    let mut mux = PtyMux::new();
    let h = mux.alloc().expect("alloc");
    assert_eq!(mux.set_locked(h, false), Ok(()));
    assert_eq!(mux.open_slave(h), Ok(()));

    // Partial line stays staged in canonical line buffer until newline.
    assert_eq!(mux.write_master(h, b"abx\x7fc"), Ok(5));
    let mut buf = [0u8; 16];
    assert_eq!(mux.read_slave(h, &mut buf), Err(Errno::Eagain));

    // Newline flushes the edited line ("abc\n") to the slave buffer.
    assert_eq!(mux.write_master(h, b"\n"), Ok(1));
    assert_eq!(mux.ioctl_scalar(h, ioctl::FIONREAD, 0), Ok(4));
    let n = mux.read_slave(h, &mut buf).expect("slave read");
    assert_eq!(buf.get(..n), Some(b"abc\n".as_slice()));
}

#[test]
fn winsize_updates() {
    let mut mux = PtyMux::new();
    let h = mux.alloc().expect("alloc");
    assert_eq!(
        mux.get_winsize(h),
        Ok(Winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        })
    );

    let updated = Winsize {
        ws_row: 40,
        ws_col: 120,
        ws_xpixel: 960,
        ws_ypixel: 640,
    };
    assert_eq!(mux.set_winsize(h, updated), Ok(()));
    assert_eq!(mux.get_winsize(h), Ok(updated));
}

#[test]
fn peer_close_semantics_and_hangup() {
    let mut mux = PtyMux::new();
    let h = mux.alloc().expect("alloc");
    assert_eq!(mux.set_locked(h, false), Ok(()));
    assert_eq!(mux.open_slave(h), Ok(()));
    assert_eq!(mux.set_ldisc(h, LineDiscipline::raw()), Ok(()));

    // Slave writes data then closes: master drains data, then observes EIO + POLLHUP.
    assert_eq!(mux.write_slave(h, b"bye"), Ok(3));
    assert_eq!(mux.close_slave(h), Ok(()));
    assert_ne!(mux.poll_master(h).expect("poll") & poll::POLLHUP, 0);

    let mut buf = [0u8; 8];
    let n = mux.read_master(h, &mut buf).expect("drain master");
    assert_eq!(buf.get(..n), Some(b"bye".as_slice()));
    assert_eq!(mux.read_master(h, &mut buf), Err(Errno::Eio));
    assert_eq!(mux.write_master(h, b"x"), Err(Errno::Eio));

    // Closing the master releases the slot.
    assert_eq!(mux.close_master(h), Ok(()));
    assert_eq!(mux.active_count(), 0);

    // Master close before slave close yields EOF (Ok(0)) on slave read and EIO on write.
    let h2 = mux.alloc().expect("alloc2");
    assert_eq!(mux.set_locked(h2, false), Ok(()));
    assert_eq!(mux.open_slave(h2), Ok(()));
    assert_eq!(mux.close_master(h2), Ok(()));
    assert_ne!(mux.poll_slave(h2).expect("poll2") & poll::POLLHUP, 0);
    assert_eq!(mux.read_slave(h2, &mut buf), Ok(0));
    assert_eq!(mux.write_slave(h2, b"x"), Err(Errno::Eio));
}

#[test]
fn capacity_exhaustion_and_buffer_bound() {
    let mut mux = PtyMux::new();
    let mut handles = Vec::new();
    for i in 0..MAX_PTYS {
        let h = mux.alloc().expect("slot should be available");
        assert_eq!(usize::try_from(h.ptn), Ok(i));
        handles.push(h);
    }
    assert_eq!(mux.alloc(), Err(Errno::Enfile));

    // Release one slot and verify deterministic reallocation with new generation.
    let first = handles.remove(0);
    assert_eq!(mux.release(first), Ok(()));
    let reused = mux.alloc().expect("reused slot");
    assert_eq!(reused.ptn, first.ptn);
    assert_ne!(reused.generation, first.generation);

    // Verify ring buffer capacity bound in raw mode.
    assert_eq!(mux.set_locked(reused, false), Ok(()));
    assert_eq!(mux.open_slave(reused), Ok(()));
    assert_eq!(mux.set_ldisc(reused, LineDiscipline::raw()), Ok(()));
    let payload = [b'A'; PTY_BUF_SIZE.saturating_add(16)];
    assert_eq!(mux.write_master(reused, &payload), Ok(PTY_BUF_SIZE));
    assert_eq!(mux.write_master(reused, b"Z"), Err(Errno::Eagain));
}

#[test]
fn hash_state_is_deterministic() {
    let mut a = PtyMux::new();
    let mut b = PtyMux::new();
    assert_eq!(a.hash_state(), b.hash_state());

    for mux in [&mut a, &mut b] {
        let h = mux.alloc().expect("alloc");
        assert_eq!(mux.set_locked(h, false), Ok(()));
        assert_eq!(mux.open_slave(h), Ok(()));
        assert_eq!(mux.write_master(h, b"hello\n"), Ok(6));
    }
    assert_eq!(a.hash_state(), b.hash_state());
}

#[test]
fn pty_master_and_slave_adapters_implement_unified_traits() -> Result<(), Errno> {
    let mut mux = PtyMux::new();
    let h = mux.alloc()?;
    mux.set_locked(h, false)?;
    mux.open_slave(h)?;

    {
        let mut master = mux.master(h);
        let mut t = master.termios();
        t.make_raw();
        master.set_termios(t);
        assert_eq!(master.char_write(b"ping")?, 4);
    }

    {
        let mut slave = mux.slave(h);
        assert!(slave.is_console_ready());
        let mut buf = [0u8; 8];
        let n = slave.char_read(&mut buf)?;
        assert_eq!(buf.get(..n), Some(b"ping".as_slice()));
        ConsoleDevice::write_byte(&mut slave, b'!')?;
        let ws = ferrux_tty::WinSize::new(50, 120);
        assert_eq!(
            slave.ioctl_char(
                ferrux_tty::ioctl::TIOCSWINSZ,
                ferrux_tty::IoctlArg::WinSize(ws)
            )?,
            ferrux_tty::IoctlResult::Ok
        );
        assert_eq!(slave.winsize(), ws);
    }

    {
        let mut master = mux.master(h);
        let mut buf = [0u8; 8];
        let n = master.char_read(&mut buf)?;
        assert_eq!(buf.get(..n), Some(b"!".as_slice()));
    }
    Ok(())
}
