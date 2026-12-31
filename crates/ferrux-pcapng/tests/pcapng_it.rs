use ferrux_pcapng::{
    BLOCK_TYPE_EPB, BLOCK_TYPE_IDB, BLOCK_TYPE_SHB, BYTE_ORDER_MAGIC_LE, BlockHeader, ByteOrder,
    EPB_MIN_LEN, EpbHeader, IDB_MIN_LEN, SHB_MIN_LEN, ShbHeader, encode_epb_block,
};
use ferrux_types::Errno;

fn make_shb(byte_order: ByteOrder, minor: u16, section_len: i64) -> [u8; SHB_MIN_LEN] {
    let mut buf = [0u8; SHB_MIN_LEN];
    let (bt, tl, magic, maj, min, sl) = match byte_order {
        ByteOrder::Little => (
            BLOCK_TYPE_SHB.to_le_bytes(),
            (SHB_MIN_LEN as u32).to_le_bytes(),
            BYTE_ORDER_MAGIC_LE.to_le_bytes(),
            1u16.to_le_bytes(),
            minor.to_le_bytes(),
            section_len.to_le_bytes(),
        ),
        ByteOrder::Big => (
            BLOCK_TYPE_SHB.to_be_bytes(),
            (SHB_MIN_LEN as u32).to_be_bytes(),
            BYTE_ORDER_MAGIC_LE.to_be_bytes(),
            1u16.to_be_bytes(),
            minor.to_be_bytes(),
            section_len.to_be_bytes(),
        ),
    };
    if let Some(s) = buf.get_mut(0..4) {
        s.copy_from_slice(&bt);
    }
    if let Some(s) = buf.get_mut(4..8) {
        s.copy_from_slice(&tl);
    }
    if let Some(s) = buf.get_mut(8..12) {
        s.copy_from_slice(&magic);
    }
    if let Some(s) = buf.get_mut(12..14) {
        s.copy_from_slice(&maj);
    }
    if let Some(s) = buf.get_mut(14..16) {
        s.copy_from_slice(&min);
    }
    if let Some(s) = buf.get_mut(16..24) {
        s.copy_from_slice(&sl);
    }
    if let Some(s) = buf.get_mut(24..28) {
        s.copy_from_slice(&tl);
    }
    buf
}

#[test]
fn shb_le_and_be_round_trip() {
    let shb_le = make_shb(ByteOrder::Little, 0, -1);
    let (parsed_le, rem_le) = match ShbHeader::parse_shb(&shb_le) {
        Ok(v) => v,
        Err(_) => unreachable!("valid LE SHB must parse"),
    };
    assert_eq!(
        parsed_le,
        ShbHeader {
            byte_order: ByteOrder::Little,
            major_version: 1,
            minor_version: 0,
            section_length: -1,
        }
    );
    assert!(rem_le.is_empty());

    let shb_be = make_shb(ByteOrder::Big, 2, 1024);
    let (parsed_be, rem_be) = match ShbHeader::parse_shb(&shb_be) {
        Ok(v) => v,
        Err(_) => unreachable!("valid BE SHB must parse"),
    };
    assert_eq!(
        parsed_be,
        ShbHeader {
            byte_order: ByteOrder::Big,
            major_version: 1,
            minor_version: 2,
            section_length: 1024,
        }
    );
    assert!(rem_be.is_empty());
}

#[test]
fn generic_block_iteration_and_epb_round_trip() {
    let pkt_data = [0x01u8, 0x02, 0x03, 0x04, 0x05]; // unaligned (pads to 8 bytes)
    let mut stream = [0u8; SHB_MIN_LEN + IDB_MIN_LEN + EPB_MIN_LEN + 8];

    // Write SHB (LE)
    let shb = make_shb(ByteOrder::Little, 0, -1);
    if let Some(s) = stream.get_mut(..SHB_MIN_LEN) {
        s.copy_from_slice(&shb);
    }

    // Write minimal IDB (LE, 20 bytes)
    let idb_off = SHB_MIN_LEN;
    if let Some(s) = stream.get_mut(idb_off..idb_off + 4) {
        s.copy_from_slice(&BLOCK_TYPE_IDB.to_le_bytes());
    }
    if let Some(s) = stream.get_mut(idb_off + 4..idb_off + 8) {
        s.copy_from_slice(&(IDB_MIN_LEN as u32).to_le_bytes());
    }
    if let Some(s) = stream.get_mut(idb_off + 16..idb_off + 20) {
        s.copy_from_slice(&(IDB_MIN_LEN as u32).to_le_bytes());
    }

    // Encode EPB (LE) with unaligned packet data
    let epb_off = SHB_MIN_LEN + IDB_MIN_LEN;
    let epb_dst = match stream.get_mut(epb_off..) {
        Some(s) => s,
        None => unreachable!("stream buffer fits EPB"),
    };
    let epb_len = match encode_epb_block(
        ByteOrder::Little,
        0,
        0x0001_0002,
        0x0003_0004,
        10,
        &pkt_data,
        epb_dst,
    ) {
        Ok(n) => n,
        Err(_) => unreachable!("EPB encode must succeed"),
    };
    assert_eq!(epb_len, EPB_MIN_LEN + 8);

    // Walk stream: SHB -> IDB -> EPB
    let (shb_hdr, rest) = match ShbHeader::parse_shb(&stream) {
        Ok(v) => v,
        Err(_) => unreachable!("SHB parse must succeed"),
    };
    let (idb_blk, rest) = match BlockHeader::parse_block(rest, shb_hdr.byte_order) {
        Ok(v) => v,
        Err(_) => unreachable!("IDB parse must succeed"),
    };
    assert_eq!(idb_blk.block_type, BLOCK_TYPE_IDB);
    assert_eq!(idb_blk.total_length, IDB_MIN_LEN as u32);

    let (epb_blk, rest) = match BlockHeader::parse_block(rest, shb_hdr.byte_order) {
        Ok(v) => v,
        Err(_) => unreachable!("EPB block parse must succeed"),
    };
    assert_eq!(epb_blk.block_type, BLOCK_TYPE_EPB);
    assert!(rest.is_empty());

    let epb = match EpbHeader::parse_epb(epb_blk.body, shb_hdr.byte_order) {
        Ok(v) => v,
        Err(_) => unreachable!("EPB body parse must succeed"),
    };
    assert_eq!(
        epb,
        EpbHeader {
            interface_id: 0,
            timestamp_high: 0x0001_0002,
            timestamp_low: 0x0003_0004,
            captured_len: 5,
            original_len: 10,
            packet_data: &pkt_data,
        }
    );
}

#[test]
fn validation_and_short_buffer_errors() {
    // Bad SHB magic
    let mut bad_shb = make_shb(ByteOrder::Little, 0, -1);
    bad_shb[8] = 0xFF;
    assert_eq!(ShbHeader::parse_shb(&bad_shb), Err(Errno::Einval));

    // Mismatched trailing length in SHB
    let mut bad_len_shb = make_shb(ByteOrder::Little, 0, -1);
    bad_len_shb[24] = 0x00;
    assert_eq!(ShbHeader::parse_shb(&bad_len_shb), Err(Errno::Einval));

    // Unsupported major version
    let mut bad_ver_shb = make_shb(ByteOrder::Little, 0, -1);
    bad_ver_shb[12] = 2;
    assert_eq!(ShbHeader::parse_shb(&bad_ver_shb), Err(Errno::Einval));

    // Mismatched trailing length in generic block
    let bad_blk = [1, 0, 0, 0, 12, 0, 0, 0, 16, 0, 0, 0];
    assert_eq!(
        BlockHeader::parse_block(&bad_blk, ByteOrder::Little),
        Err(Errno::Einval)
    );

    // Unaligned block length
    let unaligned_blk = [1, 0, 0, 0, 13, 0, 0, 0, 0, 13, 0, 0, 0];
    assert_eq!(
        BlockHeader::parse_block(&unaligned_blk, ByteOrder::Little),
        Err(Errno::Einval)
    );

    // captured_len > original_len on encode and parse
    let mut out = [0u8; 64];
    assert_eq!(
        encode_epb_block(ByteOrder::Little, 0, 0, 0, 3, &[1, 2, 3, 4], &mut out),
        Err(Errno::Einval)
    );
    let mut bad_epb_body = [0u8; 24];
    bad_epb_body[12] = 5; // captured_len = 5
    bad_epb_body[16] = 4; // original_len = 4
    assert_eq!(
        EpbHeader::parse_epb(&bad_epb_body, ByteOrder::Little),
        Err(Errno::Einval)
    );

    // Short output buffer on EPB encode -> Errno::Enomem
    let mut short = [0u8; EPB_MIN_LEN + 3];
    assert_eq!(
        encode_epb_block(ByteOrder::Little, 0, 0, 0, 4, &[1, 2, 3, 4], &mut short),
        Err(Errno::Enomem)
    );
}
