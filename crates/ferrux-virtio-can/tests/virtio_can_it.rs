use ferrux_types::{DeterministicHasher, Errno};
use ferrux_virtio_can::{
    VIRTIO_CAN_EFF_MASK, VIRTIO_CAN_FLAG_BRS, VIRTIO_CAN_FLAG_EFF, VIRTIO_CAN_FLAG_ESI,
    VIRTIO_CAN_FLAG_FDF, VIRTIO_CAN_FLAG_RTR, VIRTIO_CAN_HDR_LEN, VIRTIO_CAN_MAX_CLASSIC_DLEN,
    VIRTIO_CAN_MAX_FD_DLEN, VIRTIO_CAN_MAX_FRAME_LEN, VIRTIO_CAN_MSG_TYPE_RX,
    VIRTIO_CAN_MSG_TYPE_TX, VIRTIO_CAN_RESULT_NOT_OK, VIRTIO_CAN_RESULT_OK, VIRTIO_CAN_SFF_MASK,
    VirtioCanRx, VirtioCanTxOut,
};

#[test]
fn tx_and_rx_roundtrip_classic_and_fd() {
    let mut classic_sdu = [0u8; VIRTIO_CAN_MAX_FD_DLEN];
    if let Some(dst) = classic_sdu.get_mut(..4) {
        dst.copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    }
    let tx = VirtioCanTxOut {
        msg_type: VIRTIO_CAN_MSG_TYPE_TX,
        length: 4,
        reserved: 0,
        flags: 0,
        can_id: 0x123,
        sdu: classic_sdu,
    };

    let mut buf = [0u8; VIRTIO_CAN_MAX_FRAME_LEN];
    let n = tx.encode_le(&mut buf);
    assert_eq!(n, Ok(VIRTIO_CAN_HDR_LEN + 4));
    let Ok(n) = n else {
        return;
    };
    let slice = buf.get(..n).unwrap_or(&[]);
    assert_eq!(VirtioCanTxOut::decode_le(slice), Ok(tx));
    assert_eq!(tx.payload(), Ok(&[0xDE, 0xAD, 0xBE, 0xEF][..]));

    // CAN FD RX frame with EFF + FDF + BRS + ESI
    let mut fd_sdu = [0xA5u8; VIRTIO_CAN_MAX_FD_DLEN];
    if let Some(first) = fd_sdu.first_mut() {
        *first = 0x5A;
    }
    let rx = VirtioCanRx {
        msg_type: VIRTIO_CAN_MSG_TYPE_RX,
        length: VIRTIO_CAN_MAX_FD_DLEN as u16,
        reserved: 0,
        flags: VIRTIO_CAN_FLAG_EFF | VIRTIO_CAN_FLAG_FDF | VIRTIO_CAN_FLAG_BRS | VIRTIO_CAN_FLAG_ESI,
        can_id: VIRTIO_CAN_EFF_MASK,
        sdu: fd_sdu,
    };
    let n_rx = rx.encode_le(&mut buf);
    assert_eq!(n_rx, Ok(VIRTIO_CAN_MAX_FRAME_LEN));
    assert_eq!(VirtioCanRx::decode_le(&buf), Ok(rx));

    // Constant sanity checks
    assert_eq!(VIRTIO_CAN_MSG_TYPE_TX, 0x0001);
    assert_eq!(VIRTIO_CAN_MSG_TYPE_RX, 0x0101);
    assert_eq!(VIRTIO_CAN_RESULT_OK, 0);
    assert_eq!(VIRTIO_CAN_RESULT_NOT_OK, 1);
}

#[test]
fn classic_vs_fd_length_validation() {
    let classic_too_long = VirtioCanTxOut {
        length: (VIRTIO_CAN_MAX_CLASSIC_DLEN as u16).saturating_add(1),
        ..VirtioCanTxOut::default()
    };
    assert_eq!(classic_too_long.validate(), Err(Errno::Einval));

    let fd_valid = VirtioCanTxOut {
        length: VIRTIO_CAN_MAX_FD_DLEN as u16,
        flags: VIRTIO_CAN_FLAG_FDF,
        ..VirtioCanTxOut::default()
    };
    assert_eq!(fd_valid.validate(), Ok(()));

    let fd_too_long = VirtioCanRx {
        length: (VIRTIO_CAN_MAX_FD_DLEN as u16).saturating_add(1),
        flags: VIRTIO_CAN_FLAG_FDF,
        ..VirtioCanRx::default()
    };
    assert_eq!(fd_too_long.validate(), Err(Errno::Einval));
}

#[test]
fn can_id_and_flag_validation() {
    // 11-bit SFF overflow rejected when EFF is clear
    let bad_sff = VirtioCanTxOut {
        can_id: VIRTIO_CAN_SFF_MASK.saturating_add(1),
        ..VirtioCanTxOut::default()
    };
    assert_eq!(bad_sff.validate(), Err(Errno::Einval));

    // 29-bit EFF overflow rejected
    let bad_eff = VirtioCanRx {
        flags: VIRTIO_CAN_FLAG_EFF,
        can_id: VIRTIO_CAN_EFF_MASK.saturating_add(1),
        ..VirtioCanRx::default()
    };
    assert_eq!(bad_eff.validate(), Err(Errno::Einval));

    // BRS/ESI require FDF; RTR conflicts with FDF
    let brs_no_fdf = VirtioCanTxOut {
        flags: VIRTIO_CAN_FLAG_BRS,
        ..VirtioCanTxOut::default()
    };
    assert_eq!(brs_no_fdf.validate(), Err(Errno::Einval));

    let esi_no_fdf = VirtioCanTxOut {
        flags: VIRTIO_CAN_FLAG_ESI,
        ..VirtioCanTxOut::default()
    };
    assert_eq!(esi_no_fdf.validate(), Err(Errno::Einval));

    let rtr_with_fdf = VirtioCanRx {
        flags: VIRTIO_CAN_FLAG_RTR | VIRTIO_CAN_FLAG_FDF,
        ..VirtioCanRx::default()
    };
    assert_eq!(rtr_with_fdf.validate(), Err(Errno::Einval));

    // Unknown flag bit rejected
    let bad_flag = VirtioCanTxOut {
        flags: 1 << 31,
        ..VirtioCanTxOut::default()
    };
    assert_eq!(bad_flag.validate(), Err(Errno::Einval));

    // Wrong msg_type rejected
    let wrong_type = VirtioCanTxOut {
        msg_type: VIRTIO_CAN_MSG_TYPE_RX,
        ..VirtioCanTxOut::default()
    };
    assert_eq!(wrong_type.validate(), Err(Errno::Einval));
}

#[test]
fn truncation_and_size_mismatch_rejected() {
    assert_eq!(
        VirtioCanTxOut::decode_le(&[0u8; VIRTIO_CAN_HDR_LEN - 1]),
        Err(Errno::Einval)
    );
    assert_eq!(
        VirtioCanRx::decode_le(&[0u8; VIRTIO_CAN_HDR_LEN - 1]),
        Err(Errno::Einval)
    );

    let tx = VirtioCanTxOut {
        length: 4,
        ..VirtioCanTxOut::default()
    };
    let mut small = [0u8; VIRTIO_CAN_HDR_LEN + 3];
    assert_eq!(tx.encode_le(&mut small), Err(Errno::Einval));

    let mut full = [0u8; VIRTIO_CAN_MAX_FRAME_LEN];
    let Ok(written) = tx.encode_le(&mut full) else {
        return;
    };
    // Truncated by 1 byte
    assert_eq!(
        VirtioCanTxOut::decode_le(full.get(..written - 1).unwrap_or(&[])),
        Err(Errno::Einval)
    );
    // Trailing extra byte
    assert_eq!(
        VirtioCanTxOut::decode_le(full.get(..written + 1).unwrap_or(&[])),
        Err(Errno::Einval)
    );
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let t1 = VirtioCanTxOut {
        can_id: 0x100,
        length: 2,
        ..VirtioCanTxOut::default()
    };
    let t2 = t1;
    let t3 = VirtioCanTxOut {
        can_id: 0x101,
        ..t1
    };

    let mut h1 = DeterministicHasher::new();
    t1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    t2.hash_state(&mut h2);
    let mut h3 = DeterministicHasher::new();
    t3.hash_state(&mut h3);
    assert_eq!(h1.finish(), h2.finish());
    assert_ne!(h1.finish(), h3.finish());

    let r1 = VirtioCanRx {
        can_id: 0x200,
        ..VirtioCanRx::default()
    };
    let r2 = VirtioCanRx {
        flags: VIRTIO_CAN_FLAG_EFF,
        ..r1
    };
    let mut hr1 = DeterministicHasher::new();
    r1.hash_state(&mut hr1);
    let mut hr2 = DeterministicHasher::new();
    r2.hash_state(&mut hr2);
    assert_ne!(hr1.finish(), hr2.finish());
}
