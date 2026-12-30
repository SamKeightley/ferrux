use ferrux_ipmi::{CompletionCode, InflightReq, IpmbFrame, SeqTable};
use ferrux_types::Errno;

#[test]
fn ipmb_roundtrip_and_checksum_corruption_rejection() {
    let frame = IpmbFrame {
        rs_addr: 0x20,
        netfn_rslun: IpmbFrame::pack_netfn_lun(0x06, 0),
        rq_addr: 0x81,
        rqseq_rqlun: IpmbFrame::pack_seq_lun(7, 1),
        cmd: 0x01,
        data: &[0xAA, 0xBB, 0xCC],
    };

    let mut wire = [0u8; 32];
    let len = frame.encode(&mut wire);
    assert_eq!(len, Ok(10));
    let Ok(len) = len else { return };
    let encoded = wire.get(..len).unwrap_or(&[]);

    let decoded = IpmbFrame::decode(encoded);
    assert_eq!(decoded, Ok(frame));
    if let Ok(f) = decoded {
        assert_eq!(f.netfn(), 0x06);
        assert_eq!(f.rslun(), 0);
        assert_eq!(f.rqseq(), 7);
        assert_eq!(f.rqlun(), 1);
    }

    // Short buffer rejected with EINVAL.
    assert_eq!(IpmbFrame::decode(&[0x20, 0x18, 0xC8]), Err(Errno::Einval));

    // Corrupt header byte -> EIO.
    let mut bad_hdr = [0u8; 10];
    bad_hdr.copy_from_slice(encoded);
    if let Some(b) = bad_hdr.first_mut() {
        *b ^= 0x01;
    }
    assert_eq!(IpmbFrame::decode(&bad_hdr), Err(Errno::Eio));

    // Corrupt payload byte -> EIO.
    let mut bad_data = [0u8; 10];
    bad_data.copy_from_slice(encoded);
    if let Some(b) = bad_data.get_mut(7) {
        *b ^= 0x10;
    }
    assert_eq!(IpmbFrame::decode(&bad_data), Err(Errno::Eio));
}

#[test]
fn sequence_tracking_completion_codes_and_hash_determinism() {
    let mut t1: SeqTable<4> = SeqTable::new();
    let mut t2: SeqTable<4> = SeqTable::new();

    let r1 = InflightReq {
        seq: 3,
        netfn: 0x06,
        cmd: 0x01,
        rs_addr: 0x20,
        rq_addr: 0x81,
    };
    let r2 = InflightReq {
        seq: 1,
        netfn: 0x04,
        cmd: 0x2D,
        rs_addr: 0x20,
        rq_addr: 0x81,
    };

    // Insertion order must not affect state_hash.
    assert_eq!(t1.register(r1), Ok(()));
    assert_eq!(t1.register(r2), Ok(()));
    assert_eq!(t2.register(r2), Ok(()));
    assert_eq!(t2.register(r1), Ok(()));
    assert_eq!(t1.state_hash(), t2.state_hash());

    // Duplicate seq and out-of-range seq rejected.
    assert_eq!(t1.register(r1), Err(Errno::Eexist));
    assert_eq!(
        t1.register(InflightReq { seq: 64, ..r1 }),
        Err(Errno::Einval)
    );

    // Match response for r1 with CompletionCode::Ok.
    let resp1 = IpmbFrame {
        rs_addr: 0x81,
        netfn_rslun: IpmbFrame::pack_netfn_lun(0x07, 0),
        rq_addr: 0x20,
        rqseq_rqlun: IpmbFrame::pack_seq_lun(3, 0),
        cmd: 0x01,
        data: &[0x00, 0x42],
    };
    assert_eq!(t1.complete(&resp1), Ok((r1, CompletionCode::Ok)));
    assert_eq!(t1.len(), 1);
    assert_eq!(t1.complete(&resp1), Err(Errno::Enoent));

    // Completion code decoding.
    assert_eq!(CompletionCode::from_raw(0xC0), CompletionCode::NodeBusy);
    assert_eq!(CompletionCode::from_raw(0xC1), CompletionCode::InvalidCmd);
    assert_eq!(CompletionCode::from_raw(0xC3), CompletionCode::Timeout);
    assert_eq!(CompletionCode::from_raw(0xD5), CompletionCode::Unknown(0xD5));
}
EOF
