// SPDX-License-Identifier: GPL-2.0-only

use ferrux_types::Errno;
use ferrux_virtio_scmi::{
    PROTOCOL_BASE, PROTOCOL_CLOCK, PROTOCOL_PERF, PROTOCOL_POWER_DOMAIN, PROTOCOL_RESET,
    PROTOCOL_SENSOR, PROTOCOL_SYSTEM_POWER, SCMI_MSG_HEADER_LEN, STATUS_BUSY, STATUS_COMMS_ERROR,
    STATUS_DENIED, STATUS_INVALID_PARAMETERS, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED,
    STATUS_OUT_OF_RANGE, STATUS_SUCCESS, ScmiMsgHeader, ScmiProtocol, ScmiStatus,
};

#[test]
fn header_pack_unpack_and_roundtrip() {
    let hdr = ScmiMsgHeader::new(0x05, 0x02, PROTOCOL_CLOCK, 0x2ab)
        .unwrap_or_else(|_| unreachable!());

    let packed = hdr.pack().unwrap_or_else(|_| unreachable!());
    assert_eq!(ScmiMsgHeader::unpack(packed), Ok(hdr));

    let mut buf = [0u8; SCMI_MSG_HEADER_LEN];
    assert_eq!(hdr.encode(&mut buf), Ok(SCMI_MSG_HEADER_LEN));
    assert_eq!(ScmiMsgHeader::decode(&buf), Ok(hdr));
    assert_eq!(buf, packed.to_le_bytes());

    // Truncated buffers rejected
    assert_eq!(hdr.encode(&mut [0u8; SCMI_MSG_HEADER_LEN - 1]), Err(Errno::Einval));
    assert_eq!(ScmiMsgHeader::decode(&[0u8; SCMI_MSG_HEADER_LEN - 1]), Err(Errno::Einval));
}

#[test]
fn reserved_and_field_bounds_rejected() {
    // Non-zero reserved bits rejected on unpack & decode
    let bad_word = 0x1000_0000u32;
    assert_eq!(ScmiMsgHeader::unpack(bad_word), Err(Errno::Einval));
    assert_eq!(ScmiMsgHeader::decode(&bad_word.to_le_bytes()), Err(Errno::Einval));

    // Explicit non-zero reserved field rejected on pack/encode
    let bad_hdr = ScmiMsgHeader {
        msg_id: 1,
        msg_type: 0,
        protocol_id: PROTOCOL_BASE,
        token: 1,
        reserved: 1,
    };
    assert_eq!(bad_hdr.pack(), Err(Errno::Einval));
    assert_eq!(bad_hdr.encode(&mut [0u8; SCMI_MSG_HEADER_LEN]), Err(Errno::Einval));

    // Out-of-range msg_type (> 3) and token (> 0x3ff) rejected
    assert_eq!(ScmiMsgHeader::new(1, 4, PROTOCOL_BASE, 0), Err(Errno::Einval));
    assert_eq!(ScmiMsgHeader::new(1, 0, PROTOCOL_BASE, 0x400), Err(Errno::Einval));
}

#[test]
fn protocol_id_helpers() {
    let cases = [
        (PROTOCOL_BASE, ScmiProtocol::Base),
        (PROTOCOL_POWER_DOMAIN, ScmiProtocol::PowerDomain),
        (PROTOCOL_SYSTEM_POWER, ScmiProtocol::SystemPower),
        (PROTOCOL_PERF, ScmiProtocol::Perf),
        (PROTOCOL_CLOCK, ScmiProtocol::Clock),
        (PROTOCOL_SENSOR, ScmiProtocol::Sensor),
        (PROTOCOL_RESET, ScmiProtocol::Reset),
    ];
    for (id, expected) in cases {
        assert_eq!(ScmiProtocol::from_id(id), Ok(expected));
        assert_eq!(expected.id(), id);
        assert!(ScmiProtocol::is_standard(id));
    }
    assert_eq!(ScmiProtocol::from_id(0x09), Err(Errno::Einval));
    assert!(!ScmiProtocol::is_standard(0xff));
}

#[test]
fn status_decoding_and_errno_mapping() {
    let cases = [
        (STATUS_SUCCESS, ScmiStatus::Success, None),
        (STATUS_NOT_SUPPORTED, ScmiStatus::NotSupported, Some(Errno::Enosys)),
        (
            STATUS_INVALID_PARAMETERS,
            ScmiStatus::InvalidParameters,
            Some(Errno::Einval),
        ),
        (STATUS_DENIED, ScmiStatus::Denied, Some(Errno::Eacces)),
        (STATUS_NOT_FOUND, ScmiStatus::NotFound, Some(Errno::Enoent)),
        (STATUS_OUT_OF_RANGE, ScmiStatus::OutOfRange, Some(Errno::Erange)),
        (STATUS_BUSY, ScmiStatus::Busy, Some(Errno::Ebusy)),
        (STATUS_COMMS_ERROR, ScmiStatus::CommsError, Some(Errno::Eio)),
    ];
    for (code, expected, expected_errno) in cases {
        assert_eq!(ScmiStatus::from_code(code), Ok(expected));
        assert_eq!(expected.code(), code);
        assert_eq!(expected.to_errno(), expected_errno);

        let mut buf = [0u8; 4];
        assert_eq!(expected.encode(&mut buf), Ok(4));
        assert_eq!(ScmiStatus::decode(&buf), Ok(expected));
    }
    assert_eq!(ScmiStatus::from_code(-8), Err(Errno::Einval));
    assert_eq!(ScmiStatus::decode(&[0u8; 3]), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic() {
    let h1 = ScmiMsgHeader::new(1, 0, PROTOCOL_PERF, 7).unwrap_or_else(|_| unreachable!());
    let h2 = ScmiMsgHeader::new(1, 0, PROTOCOL_PERF, 7).unwrap_or_else(|_| unreachable!());
    let h3 = ScmiMsgHeader::new(2, 0, PROTOCOL_PERF, 7).unwrap_or_else(|_| unreachable!());
    assert_eq!(h1.hash_state(), h2.hash_state());
    assert_ne!(h1.hash_state(), h3.hash_state());
}
