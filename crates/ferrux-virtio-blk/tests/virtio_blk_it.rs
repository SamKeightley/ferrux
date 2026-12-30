use ferrux_types::Errno;
use ferrux_virtio_blk::{
    REQ_HEADER_SIZE, SECTOR_SIZE, VIRTIO_BLK_ID_BYTES, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK,
    VIRTIO_BLK_S_UNSUPP, VIRTIO_BLK_T_DISCARD, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_GET_ID,
    VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT, VirtioBlkDevice, VirtioBlkReqHeader, VirtioBlkStatus,
};

#[test]
fn header_and_status_roundtrip() {
    let hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_OUT,
        reserved: 0x0102_0304,
        sector: 0x1122_3344_5566_7788,
    };
    let encoded = hdr.to_le_bytes();
    assert_eq!(encoded.len(), REQ_HEADER_SIZE);
    assert_eq!(VirtioBlkReqHeader::from_le_bytes(&encoded), Ok(hdr));
    assert_eq!(
        VirtioBlkReqHeader::from_le_bytes(&[0u8; 15]),
        Err(Errno::Einval)
    );

    assert_eq!(VirtioBlkStatus::from_byte(VIRTIO_BLK_S_OK), Ok(VirtioBlkStatus::Ok));
    assert_eq!(VirtioBlkStatus::from_byte(VIRTIO_BLK_S_IOERR), Ok(VirtioBlkStatus::IoErr));
    assert_eq!(VirtioBlkStatus::from_byte(VIRTIO_BLK_S_UNSUPP), Ok(VirtioBlkStatus::Unsupp));
    assert_eq!(VirtioBlkStatus::from_byte(99), Err(Errno::Einval));
}

#[test]
fn read_write_flush_get_id_and_discard_semantics() {
    let mut dev: VirtioBlkDevice<8> = VirtioBlkDevice::new(false);

    // Write 2 sectors at sector 1.
    let mut tx = [0xABu8; SECTOR_SIZE * 2];
    let wr_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_OUT,
        reserved: 0,
        sector: 1,
    };
    assert_eq!(dev.execute(&wr_hdr, &mut tx), VirtioBlkStatus::Ok);
    assert!(dev.is_dirty());

    // Flush clears dirty flag.
    let fl_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_FLUSH,
        reserved: 0,
        sector: 0,
    };
    assert_eq!(dev.execute(&fl_hdr, &mut []), VirtioBlkStatus::Ok);
    assert!(!dev.is_dirty());
    assert_eq!(dev.flush_count(), 1);

    // Read back sectors 1..3.
    let mut rx = [0u8; SECTOR_SIZE * 2];
    let rd_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_IN,
        reserved: 0,
        sector: 1,
    };
    assert_eq!(dev.execute(&rd_hdr, &mut rx), VirtioBlkStatus::Ok);
    assert_eq!(rx, tx);

    // GET_ID returns 20-byte identifier.
    let mut id_buf = [0u8; VIRTIO_BLK_ID_BYTES];
    let id_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_GET_ID,
        reserved: 0,
        sector: 0,
    };
    assert_eq!(dev.execute(&id_hdr, &mut id_buf), VirtioBlkStatus::Ok);
    assert_eq!(&id_buf, b"ferrux-virtio-blk-00");

    // DISCARD sector 1 using 16-byte virtio_blk_discard_write_zeroes payload.
    let mut discard_desc = [0u8; 16];
    let sec_le = 1u64.to_le_bytes();
    let cnt_le = 1u32.to_le_bytes();
    if let Some(d) = discard_desc.get_mut(..8) {
        d.copy_from_slice(&sec_le);
    }
    if let Some(d) = discard_desc.get_mut(8..12) {
        d.copy_from_slice(&cnt_le);
    }
    let dc_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_DISCARD,
        reserved: 0,
        sector: 0,
    };
    assert_eq!(dev.execute(&dc_hdr, &mut discard_desc), VirtioBlkStatus::Ok);
    assert_eq!(dev.discard_count(), 1);

    // Sector 1 is now zeroed while sector 2 retains 0xAB.
    assert_eq!(dev.execute(&rd_hdr, &mut rx), VirtioBlkStatus::Ok);
    assert_eq!(rx.get(..SECTOR_SIZE), Some(&[0u8; SECTOR_SIZE][..]));
    assert_eq!(rx.get(SECTOR_SIZE..), Some(&[0xABu8; SECTOR_SIZE][..]));
}

#[test]
fn bounds_overflow_readonly_and_unknown_type() {
    let mut dev: VirtioBlkDevice<4> = VirtioBlkDevice::new(false);
    let mut one_sec = [0x55u8; SECTOR_SIZE];

    // Out-of-bounds sector.
    let oob_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_OUT,
        reserved: 0,
        sector: 4,
    };
    assert_eq!(dev.execute(&oob_hdr, &mut one_sec), VirtioBlkStatus::IoErr);

    // Sector addition overflow.
    let ovf_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_IN,
        reserved: 0,
        sector: u64::MAX,
    };
    assert_eq!(dev.execute(&ovf_hdr, &mut one_sec), VirtioBlkStatus::IoErr);

    // Unaligned buffer rejected.
    let mut bad_buf = [0u8; 10];
    let ok_in = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_IN,
        reserved: 0,
        sector: 0,
    };
    assert_eq!(dev.execute(&ok_in, &mut bad_buf), VirtioBlkStatus::IoErr);

    // Read-only rejects OUT and DISCARD, allows IN.
    dev.set_read_only(true);
    let ok_out = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_OUT,
        reserved: 0,
        sector: 0,
    };
    let ok_discard = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_DISCARD,
        reserved: 0,
        sector: 0,
    };
    assert_eq!(dev.execute(&ok_out, &mut one_sec), VirtioBlkStatus::IoErr);
    assert_eq!(dev.execute(&ok_discard, &mut []), VirtioBlkStatus::IoErr);
    assert_eq!(dev.execute(&ok_in, &mut one_sec), VirtioBlkStatus::Ok);

    // Unknown request type returns UNSUPP.
    let bad_type = VirtioBlkReqHeader {
        req_type: 99,
        reserved: 0,
        sector: 0,
    };
    assert_eq!(dev.execute(&bad_type, &mut []), VirtioBlkStatus::Unsupp);
}

#[test]
fn deterministic_hash_state_matches_identical_runs() {
    fn trace() -> u64 {
        let mut dev: VirtioBlkDevice<4> = VirtioBlkDevice::new(false);
        let mut buf = [0x77u8; SECTOR_SIZE];
        let _ = dev.execute(
            &VirtioBlkReqHeader {
                req_type: VIRTIO_BLK_T_OUT,
                reserved: 0,
                sector: 0,
            },
            &mut buf,
        );
        let _ = dev.execute(
            &VirtioBlkReqHeader {
                req_type: VIRTIO_BLK_T_FLUSH,
                reserved: 0,
                sector: 0,
            },
            &mut [],
        );
        dev.hash_state()
    }

    let h1 = trace();
    let h2 = trace();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
}
