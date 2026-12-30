// SPDX-License-Identifier: GPL-2.0-only

use ferrux_ptp::{PTP_HEADER_LEN, PTP_VERSION_2, PtpClock, PtpHeader};
use ferrux_types::Errno;

#[test]
fn header_roundtrip_and_rejection() {
    let hdr = PtpHeader {
        msg_type: 0x0, // Sync
        version_ptp: PTP_VERSION_2,
        message_length: 44,
        domain_number: 24,
        flags: 0x0200,
        correction_field: 123_456,
        clock_identity: [0x00, 0x1b, 0x21, 0xff, 0xfe, 0xab, 0xcd, 0xef],
        port_number: 1,
        sequence_id: 42,
        control_field: 0,
        log_message_interval: -3,
    };

    let mut buf = [0u8; PTP_HEADER_LEN];
    assert_eq!(hdr.encode(&mut buf), Ok(PTP_HEADER_LEN));
    assert_eq!(PtpHeader::decode(&buf), Ok(hdr));

    // Truncated buffer rejected
    assert_eq!(PtpHeader::decode(&[0u8; PTP_HEADER_LEN - 1]), Err(Errno::Einval));
    assert_eq!(hdr.encode(&mut [0u8; PTP_HEADER_LEN - 1]), Err(Errno::Einval));

    // Bad version rejected
    let mut bad_ver = buf;
    if let Some(b) = bad_ver.get_mut(1) {
        *b = 1;
    }
    assert_eq!(PtpHeader::decode(&bad_ver), Err(Errno::Einval));

    // message_length < 34 rejected
    let mut bad_len = hdr;
    bad_len.message_length = 33;
    assert_eq!(bad_len.encode(&mut buf), Err(Errno::Einval));

    // msg_type > 0x0f rejected
    let mut bad_type = hdr;
    bad_type.msg_type = 0x10;
    assert_eq!(bad_type.encode(&mut buf), Err(Errno::Einval));
}

#[test]
fn phc_step_offset_and_ppb_tuning() {
    // Negative max_adj_ppb rejected
    assert_eq!(PtpClock::new(0, -1), Err(Errno::Einval));

    let mut phc = PtpClock::new(1_000_000_000, 500_000).unwrap_or_else(|_| unreachable!());
    assert_eq!(phc.get_time_ns(0), Ok(1_000_000_000));
    assert_eq!(phc.get_time_ns(500_000_000), Ok(1_500_000_000));

    // Out-of-bounds ppb rejected
    assert_eq!(phc.adj_ppb(500_001, 0), Err(Errno::Einval));
    assert_eq!(phc.adj_ppb(-500_001, 0), Err(Errno::Einval));

    // Tune +1000 ppm (+1000 ppb = +1 ns per second) -> 1_000_000 ppb would exceed bound,
    // so use +100_000 ppb (+100 us per second).
    assert_eq!(phc.adj_ppb(100_000, 1_000_000_000), Ok(100_000));
    // After 1 raw second (1e9 ns), adjusted time advances by 1_000_100_000 ns
    assert_eq!(phc.get_time_ns(2_000_000_000), Ok(3_000_100_000));

    // Step backward by 100_000 ns at raw=2s
    assert_eq!(phc.step_offset_ns(-100_000, 2_000_000_000), Ok(3_000_000_000));

    // Monotonic regression rejected
    assert_eq!(phc.get_time_ns(1_999_999_999), Err(Errno::Einval));

    // Overflow on step_offset_ns rejected
    assert_eq!(phc.step_offset_ns(i64::MAX, 2_000_000_000), Err(Errno::Eoverflow));
    assert!(phc.verify_invariants());
}

#[test]
fn hash_state_is_deterministic() {
    let run = || {
        let mut phc = PtpClock::new(100, 1_000_000).unwrap_or_else(|_| unreachable!());
        let h0 = phc.hash_state();
        let _ = phc.adj_ppb(50_000, 1_000_000);
        let h1 = phc.hash_state();
        let _ = phc.step_offset_ns(-20, 2_000_000);
        let h2 = phc.hash_state();
        (h0, h1, h2)
    };

    let (a0, a1, a2) = run();
    let (b0, b1, b2) = run();
    assert_eq!((a0, a1, a2), (b0, b1, b2));
    assert_ne!(a0, a1);
    assert_ne!(a1, a2);
}
