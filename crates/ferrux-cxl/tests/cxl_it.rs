use ferrux_cxl::{
    CXL_HDM_ALIGNMENT, CxlMailboxHeader, HdmDecoderTable, HdmWindow, InterleaveGranularity,
};
use ferrux_types::Errno;

#[test]
fn hdm_window_alignment_interleave_and_overflow_validation() {
    let ok = HdmWindow::new(
        CXL_HDM_ALIGNMENT,
        CXL_HDM_ALIGNMENT * 2,
        4,
        InterleaveGranularity::K4,
        1,
    );
    assert!(ok.is_ok());

    // Zero size rejected.
    assert_eq!(
        HdmWindow::new(CXL_HDM_ALIGNMENT, 0, 1, InterleaveGranularity::B256, 0),
        Err(Errno::Einval)
    );
    // Unaligned base or size rejected.
    assert_eq!(
        HdmWindow::new(
            CXL_HDM_ALIGNMENT + 4096,
            CXL_HDM_ALIGNMENT,
            1,
            InterleaveGranularity::B256,
            0
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        HdmWindow::new(
            CXL_HDM_ALIGNMENT,
            CXL_HDM_ALIGNMENT + 4096,
            1,
            InterleaveGranularity::B256,
            0
        ),
        Err(Errno::Einval)
    );
    // Overflow rejected.
    assert_eq!(
        HdmWindow::new(
            u64::MAX - CXL_HDM_ALIGNMENT + 1,
            CXL_HDM_ALIGNMENT * 2,
            1,
            InterleaveGranularity::B256,
            0
        ),
        Err(Errno::Einval)
    );
    // Non-power-of-two / out-of-range interleave ways rejected.
    assert_eq!(
        HdmWindow::new(
            CXL_HDM_ALIGNMENT,
            CXL_HDM_ALIGNMENT,
            3,
            InterleaveGranularity::K1,
            0
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        HdmWindow::new(
            CXL_HDM_ALIGNMENT,
            CXL_HDM_ALIGNMENT,
            32,
            InterleaveGranularity::K16,
            0
        ),
        Err(Errno::Einval)
    );
    // Unsupported granularity rejected.
    assert_eq!(InterleaveGranularity::from_bytes(128), Err(Errno::Einval));
    assert_eq!(InterleaveGranularity::from_bytes(32768), Err(Errno::Einval));
    assert_eq!(
        InterleaveGranularity::from_bytes(256),
        Ok(InterleaveGranularity::B256)
    );
}

#[test]
fn hdm_table_overlap_lookup_and_capacity() {
    let mut tbl: HdmDecoderTable<2> = HdmDecoderTable::new();
    let w1 = HdmWindow::new(
        CXL_HDM_ALIGNMENT,
        CXL_HDM_ALIGNMENT * 2,
        2,
        InterleaveGranularity::B512,
        10,
    )
    .unwrap();
    let overlap = HdmWindow::new(
        CXL_HDM_ALIGNMENT * 2,
        CXL_HDM_ALIGNMENT,
        1,
        InterleaveGranularity::K2,
        11,
    )
    .unwrap();
    let w2 = HdmWindow::new(
        CXL_HDM_ALIGNMENT * 4,
        CXL_HDM_ALIGNMENT,
        8,
        InterleaveGranularity::K8,
        12,
    )
    .unwrap();
    let w3 = HdmWindow::new(
        CXL_HDM_ALIGNMENT * 8,
        CXL_HDM_ALIGNMENT,
        16,
        InterleaveGranularity::K16,
        13,
    )
    .unwrap();

    tbl.insert(w1).unwrap();
    assert_eq!(tbl.insert(overlap), Err(Errno::Eexist));
    tbl.insert(w2).unwrap();
    assert_eq!(tbl.insert(w3), Err(Errno::Enospc));

    assert_eq!(tbl.lookup(CXL_HDM_ALIGNMENT + 123), Some(w1));
    assert_eq!(tbl.lookup(CXL_HDM_ALIGNMENT * 3), None);
    assert_eq!(tbl.remove(CXL_HDM_ALIGNMENT), Ok(w1));
    assert_eq!(tbl.remove(CXL_HDM_ALIGNMENT), Err(Errno::Enoent));
}

#[test]
fn mailbox_header_and_frame_roundtrips() {
    let hdr = CxlMailboxHeader {
        opcode: 0x4001,
        payload_len: 4,
        return_code: 0x0000,
    };
    let encoded = hdr.encode();
    assert_eq!(encoded.len(), 8);
    assert_eq!(CxlMailboxHeader::decode(&encoded), Ok(hdr));
    assert_eq!(CxlMailboxHeader::decode(&encoded[..7]), Err(Errno::Einval));

    let mut frame = [0u8; 12];
    frame[..8].copy_from_slice(&encoded);
    frame[8..12].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

    let (decoded, payload) = CxlMailboxHeader::decode_frame(&frame).unwrap();
    assert_eq!(decoded, hdr);
    assert_eq!(payload, &[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(CxlMailboxHeader::decode_frame(&frame[..10]), Err(Errno::Einval));
}

#[test]
fn deterministic_hash_state_is_order_independent() {
    let mut a: HdmDecoderTable<4> = HdmDecoderTable::new();
    let mut b: HdmDecoderTable<4> = HdmDecoderTable::new();

    let w1 = HdmWindow::new(
        CXL_HDM_ALIGNMENT,
        CXL_HDM_ALIGNMENT,
        1,
        InterleaveGranularity::B256,
        1,
    )
    .unwrap();
    let w2 = HdmWindow::new(
        CXL_HDM_ALIGNMENT * 4,
        CXL_HDM_ALIGNMENT,
        2,
        InterleaveGranularity::K4,
        2,
    )
    .unwrap();

    a.insert(w1).unwrap();
    a.insert(w2).unwrap();
    b.insert(w2).unwrap();
    b.insert(w1).unwrap();

    assert_eq!(a.hash_state(), b.hash_state());
    a.remove(w1.base).unwrap();
    assert_ne!(a.hash_state(), b.hash_state());
}
