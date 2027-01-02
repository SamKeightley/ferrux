// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-kmsg`.

use ferrux_diag::kmsg::{
    KMSG_FACILITY_KERN, KMSG_MAX_MSG_LEN, KmsgReader, KmsgRing, SyslogAction, SyslogResult,
};
use ferrux_types::{Errno, LogicalTick};

#[test]
fn kmsg_format_and_small_buffer_handling() {
    let mut ring: KmsgRing<4> = KmsgRing::new();
    let seq = ring
        .printk(KMSG_FACILITY_KERN, 4, LogicalTick(1_500_000), b"boot ok")
        .unwrap();
    assert_eq!(seq, 0);

    let mut reader = KmsgReader::new();
    let mut tiny = [0u8; 4];
    // Buffer too small -> EINVAL without advancing reader cursor.
    assert_eq!(
        ring.read_kmsg_line(&mut reader, &mut tiny),
        Err(Errno::Einval)
    );
    assert_eq!(reader.next_seq(), 0);

    let mut buf = [0u8; 128];
    let n = ring.read_kmsg_line(&mut reader, &mut buf).unwrap().unwrap();
    assert_eq!(buf.get(..n), Some(b"4,0,1500,-;boot ok\n".as_slice()));
    assert_eq!(reader.next_seq(), 1);
    assert_eq!(ring.read_kmsg_line(&mut reader, &mut buf), Ok(None));

    // Non-zero facility shifts priority by 3 bits: (2 << 3) | 6 = 22.
    ring.printk(2, 6, LogicalTick(42_000), b"net up").unwrap();
    let n2 = ring.read_kmsg_line(&mut reader, &mut buf).unwrap().unwrap();
    assert_eq!(buf.get(..n2), Some(b"22,1,42,-;net up\n".as_slice()));
    assert_eq!(ring.verify_invariants(), Ok(()));
}

#[test]
fn ring_wraparound_overwrites_oldest_and_returns_epipe() {
    let mut ring: KmsgRing<4> = KmsgRing::new();
    let mut reader = KmsgReader::new();

    for i in 0..6u64 {
        let msg = [b'a' + (i as u8)];
        let seq = ring
            .printk(KMSG_FACILITY_KERN, 5, LogicalTick(i * 1_000), &msg)
            .unwrap();
        assert_eq!(seq, i);
    }

    assert_eq!(ring.len(), 4);
    assert_eq!(ring.oldest_seq(), Some(2));
    assert_eq!(ring.next_seq(), 6);

    // Reader stuck at seq 0 has fallen behind oldest seq 2 -> EPIPE and resync.
    assert_eq!(ring.read_record(&mut reader), Err(Errno::Epipe));
    assert_eq!(reader.next_seq(), 2);

    // Subsequent reads return sequences 2, 3, 4, 5 in order.
    let mut seqs = [0u64; 4];
    for slot in &mut seqs {
        let rec = ring.read_record(&mut reader).unwrap().unwrap();
        *slot = rec.seq;
    }
    assert_eq!(seqs, [2, 3, 4, 5]);
    assert_eq!(ring.read_record(&mut reader), Ok(None));
    assert_eq!(ring.verify_invariants(), Ok(()));
}

#[test]
fn log_level_filtering_and_console_level() {
    let mut ring: KmsgRing<8> = KmsgRing::new();
    ring.printk(KMSG_FACILITY_KERN, 2, LogicalTick(1_000), b"crit")
        .unwrap();
    ring.printk(KMSG_FACILITY_KERN, 6, LogicalTick(2_000), b"info")
        .unwrap();
    ring.printk(KMSG_FACILITY_KERN, 3, LogicalTick(3_000), b"err")
        .unwrap();
    ring.printk(KMSG_FACILITY_KERN, 7, LogicalTick(4_000), b"debug")
        .unwrap();

    // Reject invalid log level > 7.
    assert_eq!(
        ring.printk(KMSG_FACILITY_KERN, 8, LogicalTick(5_000), b"bad"),
        Err(Errno::Einval)
    );
    assert_eq!(KmsgReader::with_max_level(8), Err(Errno::Einval));

    // Reader accepting only levels 0..=3 skips info(6) and debug(7).
    let mut reader = KmsgReader::with_max_level(3).unwrap();
    let r1 = ring.read_record(&mut reader).unwrap().unwrap();
    assert_eq!(r1.msg_bytes(), b"crit");
    let r2 = ring.read_record(&mut reader).unwrap().unwrap();
    assert_eq!(r2.msg_bytes(), b"err");
    assert_eq!(ring.read_record(&mut reader), Ok(None));

    // SYSLOG_ACTION_CONSOLE_LEVEL rejects 0 and 9, accepts 1..=8 (8 enables KERN_DEBUG on console).
    assert_eq!(
        ring.syslog(SyslogAction::ConsoleLevel(0)),
        Err(Errno::Einval)
    );
    assert_eq!(
        ring.syslog(SyslogAction::ConsoleLevel(9)),
        Err(Errno::Einval)
    );
    assert_eq!(
        ring.syslog(SyslogAction::ConsoleLevel(8)),
        Ok(SyslogResult::Ok)
    );
    assert_eq!(ring.console_level(), 8);
    assert!(ring.is_console_visible(7));
    assert_eq!(ring.verify_invariants(), Ok(()));

    assert_eq!(
        ring.syslog(SyslogAction::ConsoleLevel(4)),
        Ok(SyslogResult::Ok)
    );
    assert_eq!(ring.console_level(), 4);
    assert!(ring.is_console_visible(3));
    assert!(!ring.is_console_visible(4));
    assert_eq!(ring.verify_invariants(), Ok(()));
}

#[test]
fn syslog_actions_and_deterministic_hash() {
    let mut r1: KmsgRing<4> = KmsgRing::new();
    let mut r2: KmsgRing<4> = KmsgRing::new();

    assert_eq!(
        r1.syslog(SyslogAction::SizeBuffer),
        Ok(SyslogResult::Size(4 * KMSG_MAX_MSG_LEN))
    );
    assert_eq!(
        r1.syslog(SyslogAction::SizeUnread),
        Ok(SyslogResult::Size(0))
    );

    r1.printk(KMSG_FACILITY_KERN, 6, LogicalTick(1_000), b"one")
        .unwrap();
    r1.printk(KMSG_FACILITY_KERN, 6, LogicalTick(2_000), b"two")
        .unwrap();
    r2.printk(KMSG_FACILITY_KERN, 6, LogicalTick(1_000), b"one")
        .unwrap();
    r2.printk(KMSG_FACILITY_KERN, 6, LogicalTick(2_000), b"two")
        .unwrap();
    assert_eq!(r1.hash_state(), r2.hash_state());

    let expected = b"6,0,1,-;one\n6,1,2,-;two\n";
    assert_eq!(
        r1.syslog(SyslogAction::SizeUnread),
        Ok(SyslogResult::Size(expected.len()))
    );

    let mut out = [0u8; 128];
    assert_eq!(
        r1.syslog(SyslogAction::ReadAll(&mut out)),
        Ok(SyslogResult::BytesRead(expected.len()))
    );
    assert_eq!(out.get(..expected.len()), Some(expected.as_slice()));

    // CLEAR advances the syslog unread watermark without deleting /dev/kmsg records.
    assert_eq!(r1.syslog(SyslogAction::Clear), Ok(SyslogResult::Ok));
    assert_eq!(
        r1.syslog(SyslogAction::SizeUnread),
        Ok(SyslogResult::Size(0))
    );
    assert_eq!(
        r1.syslog(SyslogAction::ReadAll(&mut out)),
        Ok(SyslogResult::BytesRead(0))
    );
    assert_ne!(r1.hash_state(), r2.hash_state());

    let mut reader = KmsgReader::new();
    let rec = r1.read_record(&mut reader).unwrap().unwrap();
    assert_eq!(rec.seq, 0);
    assert_eq!(r1.verify_invariants(), Ok(()));
}

#[test]
fn printk_escapes_newlines_and_control_chars_preventing_log_forging() {
    let mut ring: KmsgRing<4> = KmsgRing::new();
    let malicious = b"user\n0,999,0,-;forged\r\x00\x1b\x7f\\end";
    ring.printk(KMSG_FACILITY_KERN, 6, LogicalTick(1_000), malicious)
        .unwrap();
    assert_eq!(ring.verify_invariants(), Ok(()));

    let mut reader = KmsgReader::new();
    let mut out = [0u8; 256];
    let n = ring.read_kmsg_line(&mut reader, &mut out).unwrap().unwrap();
    let line = out.get(..n).unwrap();
    assert_eq!(
        line,
        b"6,0,1,-;user\\x0a0,999,0,-;forged\\x0d\\x00\\x1b\\x7f\\x5cend\n"
    );
    // Exactly one newline at the very end -> no forged lines.
    assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
}
