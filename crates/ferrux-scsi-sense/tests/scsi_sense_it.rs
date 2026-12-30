// SPDX-License-Identifier: GPL-2.0-only

use ferrux_scsi_sense::{
    ABORTED_COMMAND, BLANK_CHECK, DATA_PROTECT, HARDWARE_ERROR, ILLEGAL_REQUEST, MEDIUM_ERROR,
    MISCOMPARE, NO_SENSE, NOT_READY, RECOVERED_ERROR, RESP_CURRENT_DESCRIPTOR, RESP_CURRENT_FIXED,
    RESP_DEFERRED_DESCRIPTOR, RESP_DEFERRED_FIXED, SCSI_SENSE_FIXED_LEN, ScsiSenseFixed,
    UNIT_ATTENTION, VOLUME_OVERFLOW,
};
use ferrux_types::Errno;

#[test]
fn fixed_format_roundtrip_and_flags() {
    let sense = ScsiSenseFixed {
        response_code: RESP_CURRENT_FIXED,
        sense_key: MEDIUM_ERROR,
        asc: 0x11,
        ascq: 0x00,
        filemark: true,
        eom: false,
        ili: true,
        valid: true,
        info: 0x0102_0304,
    };

    let mut buf = [0u8; SCSI_SENSE_FIXED_LEN];
    assert_eq!(sense.encode(&mut buf), Ok(SCSI_SENSE_FIXED_LEN));
    assert_eq!(buf.first().copied(), Some(0x80 | RESP_CURRENT_FIXED));
    assert_eq!(buf.get(2).copied(), Some(0x80 | 0x20 | MEDIUM_ERROR));
    assert_eq!(ScsiSenseFixed::decode(&buf), Ok(sense));

    // Deferred fixed response code also accepted
    let deferred = ScsiSenseFixed {
        response_code: RESP_DEFERRED_FIXED,
        ..sense
    };
    assert_eq!(deferred.encode(&mut buf), Ok(SCSI_SENSE_FIXED_LEN));
    assert_eq!(ScsiSenseFixed::decode(&buf), Ok(deferred));
}

#[test]
fn truncation_and_invalid_response_code_rejected() {
    // Shorter than 18 bytes rejected
    assert_eq!(
        ScsiSenseFixed::decode(&[0x70; SCSI_SENSE_FIXED_LEN - 1]),
        Err(Errno::Einval)
    );
    let sense = ScsiSenseFixed {
        response_code: RESP_CURRENT_FIXED,
        sense_key: NO_SENSE,
        asc: 0,
        ascq: 0,
        filemark: false,
        eom: false,
        ili: false,
        valid: false,
        info: 0,
    };
    assert_eq!(
        sense.encode(&mut [0u8; SCSI_SENSE_FIXED_LEN - 1]),
        Err(Errno::Einval)
    );

    // Descriptor-format response codes rejected by fixed-format codec
    let mut desc = [0u8; SCSI_SENSE_FIXED_LEN];
    if let Some(b) = desc.get_mut(0) {
        *b = RESP_CURRENT_DESCRIPTOR;
    }
    assert_eq!(ScsiSenseFixed::decode(&desc), Err(Errno::Einval));
    if let Some(b) = desc.get_mut(0) {
        *b = RESP_DEFERRED_DESCRIPTOR;
    }
    assert_eq!(ScsiSenseFixed::decode(&desc), Err(Errno::Einval));

    // Out-of-range sense key rejected on encode
    let bad_key = ScsiSenseFixed {
        sense_key: 0x10,
        ..sense
    };
    assert_eq!(bad_key.encode(&mut desc), Err(Errno::Einval));
}

#[test]
fn sense_key_to_errno_mapping() {
    let cases = [
        (NO_SENSE, None),
        (RECOVERED_ERROR, None),
        (NOT_READY, Some(Errno::Eagain)),
        (MEDIUM_ERROR, Some(Errno::Eio)),
        (HARDWARE_ERROR, Some(Errno::Eio)),
        (ILLEGAL_REQUEST, Some(Errno::Einval)),
        (UNIT_ATTENTION, Some(Errno::Ebusy)),
        (DATA_PROTECT, Some(Errno::Erofs)),
        (BLANK_CHECK, Some(Errno::Enoent)),
        (ABORTED_COMMAND, Some(Errno::Eio)),
        (VOLUME_OVERFLOW, Some(Errno::Enospc)),
        (MISCOMPARE, Some(Errno::Eio)),
    ];
    for (key, expected) in cases {
        let s = ScsiSenseFixed {
            response_code: RESP_CURRENT_FIXED,
            sense_key: key,
            asc: 0,
            ascq: 0,
            filemark: false,
            eom: false,
            ili: false,
            valid: false,
            info: 0,
        };
        assert_eq!(s.to_errno(), expected);
    }
}

#[test]
fn hash_state_is_deterministic() {
    let s1 = ScsiSenseFixed {
        response_code: RESP_CURRENT_FIXED,
        sense_key: ILLEGAL_REQUEST,
        asc: 0x20,
        ascq: 0x00,
        filemark: false,
        eom: false,
        ili: false,
        valid: true,
        info: 42,
    };
    let s2 = s1;
    let s3 = ScsiSenseFixed {
        ascq: 0x01,
        ..s1
    };
    assert_eq!(s1.hash_state(), s2.hash_state());
    assert_ne!(s1.hash_state(), s3.hash_state());
}
