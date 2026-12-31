use ferrux_lin::{
    LIN_DIAG_MASTER_REQ_ID, LIN_DIAG_SLAVE_RESP_ID, LIN_SYNC_BYTE, classic_checksum, compute_pid,
    encode, enhanced_checksum, parse, verify_pid,
};
use ferrux_types::Errno;

#[test]
fn lin_pid_vectors_and_checksums() {
    assert_eq!(compute_pid(0x00), Ok(0x80));
    assert_eq!(compute_pid(LIN_DIAG_MASTER_REQ_ID), Ok(0x3C));
    assert_eq!(compute_pid(LIN_DIAG_SLAVE_RESP_ID), Ok(0x7D));

    for id in 0u8..=0x3F {
        let pid = match compute_pid(id) {
            Ok(p) => p,
            Err(_) => panic!("compute_pid({id})"),
        };
        assert_eq!(verify_pid(pid), Ok(id));
        // Flipping either parity bit fails verification
        assert_eq!(verify_pid(pid ^ 0x40), Err(Errno::Einval));
        assert_eq!(verify_pid(pid ^ 0x80), Err(Errno::Einval));
    }
    assert_eq!(compute_pid(0x40), Err(Errno::Einval));

    let payload = [0x01u8, 0x02, 0xFF, 0x04];
    let pid = compute_pid(0x10).unwrap_or(0);
    let c = classic_checksum(&payload);
    let e = enhanced_checksum(pid, &payload);
    assert_ne!(c, e);
}

#[test]
fn lin_encode_parse_round_trip_and_diag_rule() {
    let mut buf = [0u8; 16];
    let data = [0x11u8, 0x22, 0x33, 0x44];

    // Normal enhanced frame
    let n = match encode(0x12, &data, true, &mut buf) {
        Ok(n) => n,
        Err(_) => panic!("encode enhanced"),
    };
    assert_eq!(n, 7);
    assert_eq!(buf.first().copied(), Some(LIN_SYNC_BYTE));
    let frame = match parse(buf.get(..n).unwrap_or(&[]), true) {
        Ok(f) => f,
        Err(_) => panic!("parse enhanced"),
    };
    assert_eq!(frame.id, 0x12);
    assert_eq!(frame.len, 4);
    assert_eq!(frame.data.get(..4), Some(data.as_slice()));

    // Diagnostic ID 0x3C enforces classic checksum even when enhanced = true
    let dn = match encode(LIN_DIAG_MASTER_REQ_ID, &data, true, &mut buf) {
        Ok(n) => n,
        Err(_) => panic!("encode diag"),
    };
    let dframe = match parse(buf.get(..dn).unwrap_or(&[]), true) {
        Ok(f) => f,
        Err(_) => panic!("parse diag"),
    };
    assert_eq!(dframe.id, LIN_DIAG_MASTER_REQ_ID);
    assert_eq!(dframe.checksum, classic_checksum(&data));
    // Also matches when parsed with enhanced = false
    assert_eq!(parse(buf.get(..dn).unwrap_or(&[]), false), Ok(dframe));
}

#[test]
fn lin_rejections_and_enomem() {
    let mut buf = [0u8; 16];
    let data = [0xAAu8, 0xBB];
    let n = encode(0x05, &data, false, &mut buf).unwrap_or(0);

    // Bad sync byte
    let mut bad = buf;
    if let Some(b) = bad.first_mut() {
        *b = 0x54;
    }
    assert_eq!(parse(bad.get(..n).unwrap_or(&[]), false), Err(Errno::Einval));

    // Bad PID parity
    let mut bad = buf;
    if let Some(b) = bad.get_mut(1) {
        *b ^= 0x80;
    }
    assert_eq!(parse(bad.get(..n).unwrap_or(&[]), false), Err(Errno::Einval));

    // Bad checksum
    let mut bad = buf;
    if let Some(b) = bad.get_mut(n - 1) {
        *b ^= 0x01;
    }
    assert_eq!(parse(bad.get(..n).unwrap_or(&[]), false), Err(Errno::Einval));

    // Invalid lengths
    assert_eq!(encode(0x05, &[], false, &mut buf), Err(Errno::Einval));
    assert_eq!(encode(0x05, &[0u8; 9], false, &mut buf), Err(Errno::Einval));
    assert_eq!(parse(&[LIN_SYNC_BYTE, 0x80, 0x00], false), Err(Errno::Einval));

    // Enomem
    let mut tiny = [0u8; 4];
    assert_eq!(encode(0x05, &data, false, &mut tiny), Err(Errno::Enomem));
}
