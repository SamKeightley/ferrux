// SPDX-License-Identifier: GPL-2.0-only

use ferrux_nfc::{
    NCI_HDR_LEN, NciHeader, NciMsgType, NciStatus, STATUS_FAILED, STATUS_INVALID_PARAM,
    STATUS_NOT_INITIALIZED, STATUS_OK, STATUS_REJECTED, STATUS_RF_FRAME_CORRUPTED,
    STATUS_SEMANTIC_ERROR, STATUS_SYNTAX_ERROR,
};
use ferrux_types::Errno;

#[test]
fn control_and_data_header_roundtrips() {
    let ctrl = NciHeader::new_control(NciMsgType::Command, true, 0x0a, 0x25, 4)
        .unwrap_or_else(|_| unreachable!());
    assert!(!ctrl.is_data());
    assert_eq!(ctrl.gid(), Some(0x0a));
    assert_eq!(ctrl.conn_id(), None);

    let mut buf = [0u8; NCI_HDR_LEN];
    assert_eq!(ctrl.encode(&mut buf), Ok(NCI_HDR_LEN));
    assert_eq!(NciHeader::decode(&buf), Ok(ctrl));

    let data = NciHeader::new_data(false, 0x0f, 3).unwrap_or_else(|_| unreachable!());
    assert!(data.is_data());
    assert_eq!(data.conn_id(), Some(0x0f));
    assert_eq!(data.gid(), None);

    assert_eq!(data.encode(&mut buf), Ok(NCI_HDR_LEN));
    assert_eq!(NciHeader::decode(&buf), Ok(data));
}

#[test]
fn bounds_rfu_and_length_validation() {
    // Control cannot use Data msg_type
    assert_eq!(
        NciHeader::new_control(NciMsgType::Data, false, 0, 0, 0),
        Err(Errno::Einval)
    );
    // Out-of-range gid/conn_id/oid
    assert_eq!(
        NciHeader::new_control(NciMsgType::Response, false, 16, 0, 0),
        Err(Errno::Einval)
    );
    assert_eq!(
        NciHeader::new_control(NciMsgType::Notification, false, 0, 64, 0),
        Err(Errno::Einval)
    );
    assert_eq!(NciHeader::new_data(false, 16, 0), Err(Errno::Einval));

    // Truncated header rejected
    assert_eq!(NciHeader::decode(&[0u8; NCI_HDR_LEN - 1]), Err(Errno::Einval));
    // Invalid MT (>= 4) rejected
    assert_eq!(NciHeader::decode(&[0x80, 0x00, 0x00]), Err(Errno::Einval));
    // Non-zero RFU byte on data packet rejected
    assert_eq!(NciHeader::decode(&[0x01, 0x01, 0x00]), Err(Errno::Einval));
    // Reserved upper bits of OID on control packet rejected
    assert_eq!(NciHeader::decode(&[0x20, 0x40, 0x00]), Err(Errno::Einval));

    // decode_packet checks exact payload length
    let pkt = [0x21, 0x02, 0x02, 0xaa, 0xbb];
    let decoded = NciHeader::decode_packet(&pkt);
    assert!(decoded.is_ok());
    if let Ok((hdr, payload)) = decoded {
        assert_eq!(hdr.msg_type, NciMsgType::Command);
        assert_eq!(hdr.gid(), Some(1));
        assert_eq!(hdr.oid, 2);
        assert_eq!(payload, &[0xaa, 0xbb]);
    }
    assert_eq!(NciHeader::decode_packet(&[0x21, 0x02, 0x03, 0xaa, 0xbb]), Err(Errno::Einval));
    assert_eq!(NciHeader::decode_packet(&[0x21, 0x02, 0x01, 0xaa, 0xbb]), Err(Errno::Einval));
}

#[test]
fn status_code_helpers() {
    let cases = [
        (STATUS_OK, NciStatus::Ok, None),
        (STATUS_REJECTED, NciStatus::Rejected, Some(Errno::Eacces)),
        (STATUS_RF_FRAME_CORRUPTED, NciStatus::RfFrameCorrupted, Some(Errno::Eio)),
        (STATUS_FAILED, NciStatus::Failed, Some(Errno::Eio)),
        (STATUS_NOT_INITIALIZED, NciStatus::NotInitialized, Some(Errno::Enodev)),
        (STATUS_SYNTAX_ERROR, NciStatus::SyntaxError, Some(Errno::Einval)),
        (STATUS_SEMANTIC_ERROR, NciStatus::SemanticError, Some(Errno::Einval)),
        (STATUS_INVALID_PARAM, NciStatus::InvalidParam, Some(Errno::Einval)),
    ];
    for (code, expected, errno) in cases {
        assert_eq!(NciStatus::from_code(code), Ok(expected));
        assert_eq!(expected.code(), code);
        assert_eq!(expected.to_errno(), errno);
    }
    assert_eq!(NciStatus::from_code(0xfe), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic() {
    let h1 = NciHeader::new_control(NciMsgType::Command, false, 0, 1, 2)
        .unwrap_or_else(|_| unreachable!());
    let h2 = NciHeader::new_control(NciMsgType::Command, false, 0, 1, 2)
        .unwrap_or_else(|_| unreachable!());
    let h3 = NciHeader::new_data(false, 0, 2).unwrap_or_else(|_| unreachable!());
    assert_eq!(h1.hash_state(), h2.hash_state());
    assert_ne!(h1.hash_state(), h3.hash_state());
}
