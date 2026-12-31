use ferrux_types::{DeterministicHasher, Errno};
use ferrux_virtio_scsi::{
    VIRTIO_SCSI_CDB_SIZE, VIRTIO_SCSI_CMD_REQ_LEN, VIRTIO_SCSI_CMD_RESP_LEN,
    VIRTIO_SCSI_S_ABORTED, VIRTIO_SCSI_S_BAD_TARGET, VIRTIO_SCSI_S_BUSY, VIRTIO_SCSI_S_FAILURE,
    VIRTIO_SCSI_S_NEXUS_FAILURE, VIRTIO_SCSI_S_OK, VIRTIO_SCSI_S_OVERRUN, VIRTIO_SCSI_S_RESET,
    VIRTIO_SCSI_S_TARGET_FAILURE, VIRTIO_SCSI_S_TRANSPORT_FAILURE, VIRTIO_SCSI_SENSE_SIZE,
    VirtioScsiCmdReq, VirtioScsiCmdResp, is_valid_response,
};

#[test]
fn cmd_req_roundtrip_and_length_validation() {
    let mut cdb = [0u8; VIRTIO_SCSI_CDB_SIZE];
    if let Some(op) = cdb.first_mut() {
        *op = 0x28; // READ(10)
    }
    let req = VirtioScsiCmdReq {
        lun: [1, 0, 0x40, 0, 0, 0, 0, 0],
        tag: 0x0102_0304_0506_0708,
        task_attr: 2,
        prio: 1,
        crn: 3,
        cdb,
    };

    let raw = req.encode_le();
    assert_eq!(raw.len(), VIRTIO_SCSI_CMD_REQ_LEN);
    assert_eq!(VirtioScsiCmdReq::decode_le(&raw), Ok(req));

    // Truncated and oversized buffers rejected
    assert_eq!(
        VirtioScsiCmdReq::decode_le(&[0u8; VIRTIO_SCSI_CMD_REQ_LEN - 1]),
        Err(Errno::Einval)
    );
    assert_eq!(
        VirtioScsiCmdReq::decode_le(&[0u8; VIRTIO_SCSI_CMD_REQ_LEN + 1]),
        Err(Errno::Einval)
    );
}

#[test]
fn cmd_resp_roundtrip_and_sense_len_validation() {
    let mut sense = [0u8; VIRTIO_SCSI_SENSE_SIZE];
    if let Some(dst) = sense.get_mut(..4) {
        dst.copy_from_slice(&[0x70, 0x00, 0x05, 0x00]);
    }
    let resp = VirtioScsiCmdResp {
        sense_len: 4,
        resid: 512,
        status_qualifier: 0x0102,
        status: 0x02, // CHECK CONDITION
        response: VIRTIO_SCSI_S_OK,
        sense,
    };

    let raw = resp.encode_le();
    assert!(raw.is_ok());
    let Ok(raw) = raw else {
        return;
    };
    assert_eq!(raw.len(), VIRTIO_SCSI_CMD_RESP_LEN);
    assert_eq!(VirtioScsiCmdResp::decode_le(&raw), Ok(resp));
    assert_eq!(resp.sense_bytes(), Ok(&[0x70, 0x00, 0x05, 0x00][..]));

    // Invalid sense_len > 96 rejected on both encode and decode
    let bad_sense = VirtioScsiCmdResp {
        sense_len: (VIRTIO_SCSI_SENSE_SIZE as u32).saturating_add(1),
        ..resp
    };
    assert_eq!(bad_sense.encode_le(), Err(Errno::Einval));
    assert_eq!(bad_sense.sense_bytes(), Err(Errno::Einval));

    let mut bad_raw = raw;
    if let Some(dst) = bad_raw.get_mut(0..4) {
        dst.copy_from_slice(&97u32.to_le_bytes());
    }
    assert_eq!(VirtioScsiCmdResp::decode_le(&bad_raw), Err(Errno::Einval));

    // Truncated response rejected
    assert_eq!(
        VirtioScsiCmdResp::decode_le(&[0u8; VIRTIO_SCSI_CMD_RESP_LEN - 1]),
        Err(Errno::Einval)
    );
}

#[test]
fn response_constants_and_invalid_code_rejection() {
    let valid_codes = [
        VIRTIO_SCSI_S_OK,
        VIRTIO_SCSI_S_OVERRUN,
        VIRTIO_SCSI_S_ABORTED,
        VIRTIO_SCSI_S_BAD_TARGET,
        VIRTIO_SCSI_S_RESET,
        VIRTIO_SCSI_S_BUSY,
        VIRTIO_SCSI_S_TRANSPORT_FAILURE,
        VIRTIO_SCSI_S_TARGET_FAILURE,
        VIRTIO_SCSI_S_NEXUS_FAILURE,
        VIRTIO_SCSI_S_FAILURE,
    ];
    for code in valid_codes {
        assert!(is_valid_response(code));
    }
    assert!(!is_valid_response(10));
    assert!(!is_valid_response(u8::MAX));

    let bad_resp = VirtioScsiCmdResp {
        response: 10,
        ..VirtioScsiCmdResp::default()
    };
    assert_eq!(bad_resp.encode_le(), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive_to_changes() {
    let r1 = VirtioScsiCmdReq {
        tag: 42,
        ..VirtioScsiCmdReq::default()
    };
    let r2 = r1;
    let r3 = VirtioScsiCmdReq { tag: 43, ..r1 };

    let mut h1 = DeterministicHasher::new();
    r1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    r2.hash_state(&mut h2);
    let mut h3 = DeterministicHasher::new();
    r3.hash_state(&mut h3);
    assert_eq!(h1.finish(), h2.finish());
    assert_ne!(h1.finish(), h3.finish());

    let p1 = VirtioScsiCmdResp {
        resid: 16,
        ..VirtioScsiCmdResp::default()
    };
    let p2 = VirtioScsiCmdResp { resid: 32, ..p1 };
    let mut hp1 = DeterministicHasher::new();
    p1.hash_state(&mut hp1);
    let mut hp2 = DeterministicHasher::new();
    p2.hash_state(&mut hp2);
    assert_ne!(hp1.finish(), hp2.finish());
}
