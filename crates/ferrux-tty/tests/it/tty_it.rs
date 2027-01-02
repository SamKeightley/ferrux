use ferrux_tty::{
    CharDevice, ConsoleDevice, IoctlArg, IoctlResult, MAX_TTYS, RingBuf, TTY_BUF_SIZE, Termios,
    Tty, TtyDevice, TtySignal, TtyTable, WinSize, cc, iflag, ioctl, lflag, oflag, poll,
};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn canonical_mode_buffers_until_newline_and_echoes_crlf() -> Result<(), Errno> {
    let mut tty = Tty::new();
    let (accepted, sig) = tty.master_write(b"hello")?;
    assert_eq!(accepted, 5);
    assert_eq!(sig, None);
    assert_eq!(tty.slave_readable_len(), 0);
    assert_eq!(tty.canon_pending_len(), 5);

    let mut slave_buf = [0u8; 32];
    assert_eq!(tty.slave_read(&mut slave_buf), Err(Errno::Eagain));

    let (accepted_nl, sig_nl) = tty.master_write(b"\r")?;
    assert_eq!(accepted_nl, 1);
    assert_eq!(sig_nl, None);
    assert_eq!(tty.canon_pending_len(), 0);
    assert_eq!(tty.slave_readable_len(), 6);

    let n = tty.slave_read(&mut slave_buf)?;
    assert_eq!(n, 6);
    assert_eq!(slave_buf.get(..n), Some(b"hello\n".as_slice()));

    let mut master_buf = [0u8; 32];
    let mn = tty.master_read(&mut master_buf)?;
    assert_eq!(mn, 7);
    assert_eq!(master_buf.get(..mn), Some(b"hello\r\n".as_slice()));

    tty.verify_invariants()?;
    Ok(())
}

#[test]
fn canonical_erase_and_kill_edit_line_buffer() -> Result<(), Errno> {
    let mut tty = Tty::new();
    let _ = tty.master_write(b"abc\x7fd\n")?;
    let mut buf = [0u8; 16];
    let n = tty.slave_read(&mut buf)?;
    assert_eq!(buf.get(..n), Some(b"abd\n".as_slice()));

    let mut echo = [0u8; 32];
    let en = tty.master_read(&mut echo)?;
    assert_eq!(echo.get(..en), Some(b"abc\x08 \x08d\r\n".as_slice()));

    let _ = tty.master_write(b"discard\x15ok\n")?;
    let n2 = tty.slave_read(&mut buf)?;
    assert_eq!(buf.get(..n2), Some(b"ok\n".as_slice()));

    tty.verify_invariants()?;
    Ok(())
}

#[test]
fn raw_mode_delivers_bytes_immediately_without_translation_or_echo() -> Result<(), Errno> {
    let mut tty = Tty::new();
    let mut t = tty.termios();
    t.make_raw();
    tty.set_termios(t);

    let (accepted, sig) = tty.master_write(b"x\r\x03")?;
    assert_eq!(accepted, 3);
    assert_eq!(sig, None);
    assert_eq!(tty.slave_readable_len(), 3);
    assert_eq!(tty.master_readable_len(), 0);

    let mut buf = [0u8; 8];
    let n = tty.slave_read(&mut buf)?;
    assert_eq!(buf.get(..n), Some(b"x\r\x03".as_slice()));

    let wn = tty.slave_write(b"hi\n")?;
    assert_eq!(wn, 3);
    let mn = tty.master_read(&mut buf)?;
    assert_eq!(buf.get(..mn), Some(b"hi\n".as_slice()));

    tty.verify_invariants()?;
    Ok(())
}

#[test]
fn isig_reports_interrupt_quit_and_suspend() -> Result<(), Errno> {
    let mut tty = Tty::new();
    let (a1, s1) = tty.master_write(&[0x03])?;
    assert_eq!(a1, 1);
    assert_eq!(s1, Some(TtySignal::Interrupt));

    let (a2, s2) = tty.master_write(&[0x1C])?;
    assert_eq!(a2, 1);
    assert_eq!(s2, Some(TtySignal::Quit));

    let (a3, s3) = tty.master_write(&[0x1A])?;
    assert_eq!(a3, 1);
    assert_eq!(s3, Some(TtySignal::Suspend));

    let mut echo = [0u8; 8];
    let en = tty.master_read(&mut echo)?;
    assert_eq!(echo.get(..en), Some(b"^C^\\^Z".as_slice()));

    tty.verify_invariants()?;
    Ok(())
}

#[test]
fn input_and_output_cr_lf_translations() -> Result<(), Errno> {
    let mut tty = Tty::new();
    let mut t = Termios::sane();
    t.c_iflag = iflag::INLCR | iflag::IGNCR;
    t.c_oflag = oflag::OPOST | oflag::OCRNL;
    t.c_lflag = lflag::ECHO;
    tty.set_termios(t);

    let _ = tty.master_write(b"a\rb\nc")?;
    let mut buf = [0u8; 8];
    let n = tty.slave_read(&mut buf)?;
    assert_eq!(buf.get(..n), Some(b"ab\rc".as_slice()));

    let mn = tty.master_read(&mut buf)?;
    assert_eq!(buf.get(..mn), Some(b"ab\nc".as_slice()));

    tty.verify_invariants()?;
    Ok(())
}

#[test]
fn ioctl_tcgets_tcsets_tiocgwinsz_tiocswinsz_fionread() -> Result<(), Errno> {
    let mut tty = Tty::new();
    let got_termios = tty.ioctl(ioctl::TCGETS, IoctlArg::None)?;
    assert_eq!(got_termios, IoctlResult::Termios(Termios::sane()));

    let got_ws = tty.ioctl(ioctl::TIOCGWINSZ, IoctlArg::None)?;
    assert_eq!(got_ws, IoctlResult::WinSize(WinSize::new(24, 80)));

    let resized = WinSize::new(50, 120);
    assert_eq!(
        tty.ioctl(ioctl::TIOCSWINSZ, IoctlArg::WinSize(resized))?,
        IoctlResult::Ok
    );
    assert_eq!(
        tty.ioctl(ioctl::TIOCGWINSZ, IoctlArg::None)?,
        IoctlResult::WinSize(resized)
    );

    let mut raw = Termios::sane();
    raw.make_raw();
    assert_eq!(
        tty.ioctl(ioctl::TCSETS, IoctlArg::Termios(raw))?,
        IoctlResult::Ok
    );
    assert_eq!(
        tty.ioctl(ioctl::TCGETS, IoctlArg::None)?,
        IoctlResult::Termios(raw)
    );

    let _ = tty.master_write(b"abcd")?;
    assert_eq!(
        tty.ioctl(ioctl::FIONREAD, IoctlArg::None)?,
        IoctlResult::ReadableBytes(4)
    );

    assert_eq!(tty.ioctl(0xDEAD, IoctlArg::None), Err(Errno::Enotty));
    assert_eq!(tty.ioctl(ioctl::TCSETS, IoctlArg::None), Err(Errno::Einval));
    assert_eq!(
        tty.ioctl(ioctl::TIOCSWINSZ, IoctlArg::None),
        Err(Errno::Einval)
    );

    tty.verify_invariants()?;
    Ok(())
}

#[test]
fn termios_and_winsize_roundtrip_le_bytes() {
    let mut t = Termios::sane();
    if let Some(slot) = t.c_cc.get_mut(cc::VMIN) {
        *slot = 5;
    }
    let encoded = t.to_le_bytes();
    assert_eq!(Termios::from_le_bytes(&encoded), t);

    let ws = WinSize {
        ws_row: 40,
        ws_col: 132,
        ws_xpixel: 1024,
        ws_ypixel: 768,
    };
    assert_eq!(WinSize::from_le_bytes(ws.to_le_bytes()), ws);
}

#[test]
fn ring_buffer_bounds_and_wraparound() -> Result<(), Errno> {
    let mut rb = RingBuf::new();
    for i in 0..TTY_BUF_SIZE {
        let b = u8::try_from(i & 0xFF).unwrap_or(0);
        assert!(rb.push(b));
    }
    assert!(rb.is_full());
    assert!(!rb.push(0xAA));
    rb.verify_invariants()?;

    for _ in 0..10 {
        let _ = rb.pop();
    }
    assert_eq!(rb.available(), 10);
    for i in 0..10u8 {
        assert!(rb.push(i));
    }
    assert!(rb.is_full());
    rb.verify_invariants()?;
    Ok(())
}

#[test]
fn eof_and_hangup_semantics() -> Result<(), Errno> {
    let mut tty = Tty::new();
    let _ = tty.master_write(&[0x04])?;
    let mut buf = [0u8; 8];
    assert_eq!(tty.slave_read(&mut buf), Ok(0));
    assert_eq!(tty.slave_read(&mut buf), Err(Errno::Eagain));

    tty.close_master();
    assert!(tty.is_hung_up());
    assert_eq!(tty.slave_read(&mut buf), Ok(0));
    assert_eq!(tty.master_write(b"x"), Err(Errno::Eio));
    assert_eq!(tty.slave_write(b"x"), Err(Errno::Eio));

    tty.close_slave();
    assert_eq!(tty.master_read(&mut buf), Ok(0));
    tty.verify_invariants()?;
    Ok(())
}

#[test]
fn tty_table_deterministic_hash_and_stale_handle_rejection() -> Result<(), Errno> {
    let mut t1 = TtyTable::new();
    let mut t2 = TtyTable::new();

    let id1 = t1.allocate()?;
    let id2 = t2.allocate()?;
    assert_eq!(id1, id2);

    if let Some(tty) = t1.get_mut(id1) {
        let _ = tty.master_write(b"ping\n")?;
    }
    if let Some(tty) = t2.get_mut(id2) {
        let _ = tty.master_write(b"ping\n")?;
    }

    let mut h1 = DeterministicHasher::new();
    let mut h2 = DeterministicHasher::new();
    t1.hash_state(&mut h1);
    t2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
    t1.verify_invariants()?;

    assert!(t1.remove(id1).is_some());
    assert!(t1.get(id1).is_none());

    let mut table = TtyTable::new();
    for _ in 0..MAX_TTYS {
        let _ = table.allocate()?;
    }
    assert_eq!(table.allocate(), Err(Errno::Enomem));
    Ok(())
}

#[test]
fn char_and_console_device_traits_drive_tty_deterministically() -> Result<(), Errno> {
    fn write_banner<C: ConsoleDevice>(con: &mut C, msg: &[u8]) -> Result<usize, Errno> {
        assert!(con.is_console_ready());
        let n = con.char_write(msg)?;
        con.flush()?;
        Ok(n)
    }

    let mut tty = Tty::new();
    let written = write_banner(&mut tty, b"boot\n")?;
    assert_eq!(written, 5);
    assert_ne!(tty.poll_master() & poll::POLLIN, 0);

    let mut master_buf = [0u8; 16];
    let n = tty.master_read(&mut master_buf)?;
    assert_eq!(master_buf.get(..n), Some(b"boot\r\n".as_slice()));

    let mut t = TtyDevice::termios(&tty);
    t.make_raw();
    TtyDevice::set_termios(&mut tty, t);
    let _ = tty.master_write(b"ok")?;
    assert_ne!(tty.poll_ready() & poll::POLLIN, 0);

    let mut slave_buf = [0u8; 8];
    let rn = CharDevice::char_read(&mut tty, &mut slave_buf)?;
    assert_eq!(slave_buf.get(..rn), Some(b"ok".as_slice()));
    tty.verify_invariants()?;
    Ok(())
}

#[test]
fn canonical_full_line_no_deadlock_vdisable_caret_echo_and_line_boundaries() -> Result<(), Errno> {
    // 1. Writing 256 regular bytes + '\n' must NOT deadlock (255 data bytes + 1 '\n' = 256).
    let mut tty = Tty::new();
    let payload = [b'a'; TTY_BUF_SIZE];
    let (accepted, sig) = tty.master_write(&payload)?;
    assert_eq!(sig, None);
    assert_eq!(accepted, TTY_BUF_SIZE.saturating_sub(1));
    let (nl_accepted, nl_sig) = tty.master_write(b"\n")?;
    assert_eq!(nl_sig, None);
    assert_eq!(nl_accepted, 1);
    let mut line_out = [0u8; TTY_BUF_SIZE];
    let n = tty.slave_read(&mut line_out)?;
    assert_eq!(n, TTY_BUF_SIZE);
    assert_eq!(line_out.get(TTY_BUF_SIZE.saturating_sub(1)), Some(&b'\n'));
    tty.verify_invariants()?;

    // 2. _POSIX_VDISABLE (0) disables control characters so NUL does not fire signals/EOF/erase.
    let mut tty_vd = Tty::new();
    let mut t = Termios::sane();
    if let Some(slot) = t.c_cc.get_mut(cc::VINTR) {
        *slot = ferrux_tty::POSIX_VDISABLE;
    }
    if let Some(slot) = t.c_cc.get_mut(cc::VEOF) {
        *slot = ferrux_tty::POSIX_VDISABLE;
    }
    if let Some(slot) = t.c_cc.get_mut(cc::VERASE) {
        *slot = ferrux_tty::POSIX_VDISABLE;
    }
    tty_vd.set_termios(t);
    let (acc_nul, sig_nul) = tty_vd.master_write(&[0x00, b'x', b'\n'])?;
    assert_eq!(acc_nul, 3);
    assert_eq!(sig_nul, None);
    let mut nul_out = [0u8; 8];
    let nul_n = tty_vd.slave_read(&mut nul_out)?;
    assert_eq!(nul_out.get(..nul_n), Some(&[0x00, b'x', b'\n'][..]));

    // 3. echo_control_char uses byte ^ 0x40 (DEL 0x7F -> "^?").
    let mut tty_del = Tty::new();
    let mut t_del = Termios::sane();
    if let Some(slot) = t_del.c_cc.get_mut(cc::VINTR) {
        *slot = 0x7F;
    }
    tty_del.set_termios(t_del);
    let (acc_del, sig_del) = tty_del.master_write(&[0x7F])?;
    assert_eq!(acc_del, 1);
    assert_eq!(sig_del, Some(TtySignal::Interrupt));
    let mut echo = [0u8; 8];
    let en = tty_del.master_read(&mut echo)?;
    assert_eq!(echo.get(..en), Some(b"^?".as_slice()));

    // 4. Canonical line boundaries: '\n', VEOF, and VEOL split slave_read calls.
    let mut tty_lines = Tty::new();
    let mut t_eol = Termios::sane();
    if let Some(slot) = t_eol.c_cc.get_mut(cc::VEOL) {
        *slot = b';';
    }
    tty_lines.set_termios(t_eol);
    let _ = tty_lines.master_write(b"one\ntwo\x04three;four\n")?;
    let mut buf = [0u8; 32];
    let n1 = tty_lines.slave_read(&mut buf)?;
    assert_eq!(buf.get(..n1), Some(b"one\n".as_slice()));
    let n2 = tty_lines.slave_read(&mut buf)?;
    assert_eq!(buf.get(..n2), Some(b"two".as_slice()));
    let n3 = tty_lines.slave_read(&mut buf)?;
    assert_eq!(buf.get(..n3), Some(b"three;".as_slice()));
    let n4 = tty_lines.slave_read(&mut buf)?;
    assert_eq!(buf.get(..n4), Some(b"four\n".as_slice()));
    assert_eq!(tty_lines.slave_read(&mut buf), Err(Errno::Eagain));
    tty_lines.verify_invariants()?;
    Ok(())
}
