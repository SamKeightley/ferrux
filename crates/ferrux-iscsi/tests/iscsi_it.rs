use ferrux_iscsi::{
    ISCSI_BHS_LEN, ISCSI_PORT, IscsiBhs, OP_DATA_IN, OP_DATA_OUT, OP_LOGIN_REQ, OP_LOGIN_RSP,
    OP_LOGOUT_REQ, OP_NOP_IN, OP_NOP_OUT, OP_SCSI_CMD, OP_SCSI_RSP, OP_TEXT_REQ, parse_bhs,
};
use ferrux_types::Errno;

#[test]
fn iscsi_bhs_round_trips_and_padded_segment() {
    assert_eq!(ISCSI_PORT, 3260);
    assert_eq!(ISCSI_BHS_LEN, 48);
    assert_eq!(OP_NOP_OUT, 0x00);
    assert_eq!(OP_SCSI_CMD, 0x01);
    assert_eq!(OP_LOGIN_REQ, 0x03);
    assert_eq!(OP_TEXT_REQ, 0x04);
    assert_eq!(OP_DATA_OUT, 0x05);
    assert_eq!(OP_LOGOUT_REQ, 0x06);
    assert_eq!(OP_NOP_IN, 0x20);
    assert_eq!(OP_SCSI_RSP, 0x21);
    assert_eq!(OP_LOGIN_RSP, 0x23);
    assert_eq!(OP_DATA_IN, 0x25);

    for (imm, op, flags, itt) in [
        (false, OP_SCSI_CMD, 0xC1u8, 0x1234_5678u32),
        (true, OP_LOGIN_REQ, 0x87u8, 0x0000_0001u32),
        (true, OP_NOP_OUT, 0x80u8, 0xFFFF_FFFFu32),
    ] {
        let bhs = IscsiBhs {
            immediate: imm,
            opcode: op,
            flags,
            total_ahs_len_words: 0,
            data_segment_len: 0,
            lun: 0x0001_0000_0000_0000,
            initiator_task_tag: itt,
            raw_tail: [0xAB; 28],
        };
        let mut buf = [0u8; 48];
        let n = match bhs.encode_bhs(&mut buf) {
            Ok(n) => n,
            Err(_) => panic!("encode bhs"),
        };
        assert_eq!(n, ISCSI_BHS_LEN);
        let (parsed, data, rem) = match parse_bhs(&buf) {
            Ok(v) => v,
            Err(_) => panic!("parse bhs"),
        };
        assert_eq!(parsed, bhs);
        assert!(data.is_empty());
        assert!(rem.is_empty());
    }

    // 5-byte data segment padded to 8 bytes + trailing remainder
    let bhs = IscsiBhs {
        immediate: true,
        opcode: OP_LOGIN_REQ,
        flags: 0x81,
        total_ahs_len_words: 0,
        data_segment_len: 5,
        lun: 0,
        initiator_task_tag: 7,
        raw_tail: [0u8; 28],
    };
    let mut pdu = [0u8; 48 + 8 + 4];
    let n = match bhs.encode_bhs(&mut pdu) {
        Ok(n) => n,
        Err(_) => panic!("encode bhs"),
    };
    assert_eq!(n, 48);
    if let Some(d) = pdu.get_mut(48..53) {
        d.copy_from_slice(b"hello");
    }
    if let Some(r) = pdu.get_mut(56..60) {
        r.copy_from_slice(b"next");
    }
    let (parsed, data, rem) = match parse_bhs(&pdu) {
        Ok(v) => v,
        Err(_) => panic!("parse padded pdu"),
    };
    assert_eq!(parsed, bhs);
    assert_eq!(data, b"hello");
    assert_eq!(rem, b"next");
}

#[test]
fn iscsi_rejections_and_enomem() {
    // Truncated BHS
    assert_eq!(parse_bhs(&[0u8; 47]), Err(Errno::Einval));

    // Invalid opcode > 0x3F
    let bad_op = IscsiBhs {
        immediate: false,
        opcode: 0x40,
        flags: 0,
        total_ahs_len_words: 0,
        data_segment_len: 0,
        lun: 0,
        initiator_task_tag: 0,
        raw_tail: [0u8; 28],
    };
    let mut buf = [0u8; 48];
    assert_eq!(bad_op.encode_bhs(&mut buf), Err(Errno::Einval));

    // Invalid data_segment_len > 24-bit
    let bad_len = IscsiBhs {
        opcode: OP_SCSI_CMD,
        data_segment_len: 0x0100_0000,
        ..bad_op
    };
    assert_eq!(bad_len.encode_bhs(&mut buf), Err(Errno::Einval));

    // Truncated padded data segment (data_segment_len = 5 requires 48 + 8 = 56 bytes)
    let ok_bhs = IscsiBhs {
        opcode: OP_LOGIN_REQ,
        data_segment_len: 5,
        ..bad_op
    };
    let mut short_pdu = [0u8; 55];
    assert!(ok_bhs.encode_bhs(&mut short_pdu).is_ok());
    assert_eq!(parse_bhs(&short_pdu), Err(Errno::Einval));

    // Short output buffer on encode
    let mut tiny = [0u8; 47];
    assert_eq!(ok_bhs.encode_bhs(&mut tiny), Err(Errno::Enomem));
}