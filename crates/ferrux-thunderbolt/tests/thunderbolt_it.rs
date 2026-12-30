#![forbid(unsafe_code)]

use ferrux_thunderbolt::{
    TB_CFG_HDR_LEN, TB_CFG_PDF_HOT_PLUG_ACK, TB_CFG_PDF_READ, TB_CFG_PDF_WRITE, TB_MAX_DEPTH,
    TB_MAX_PORT, TbCfgHdr, TbRoute, crc32c_tb,
};
use ferrux_types::Errno;

#[test]
fn route_string_push_pop_and_validation() -> Result<(), Errno> {
    let mut route = TbRoute::root();
    assert!(route.is_root());
    assert_eq!(route.depth(), 0);
    assert_eq!(route.pop_hop(), Err(Errno::Einval));

    // Port 0 and port > 63 rejected.
    assert_eq!(route.push_hop(0), Err(Errno::Einval));
    assert_eq!(route.push_hop(TB_MAX_PORT + 1), Err(Errno::Einval));

    // Push up to max depth (7).
    for hop in 1u8..=(TB_MAX_DEPTH as u8) {
        route.push_hop(hop)?;
    }
    assert!(!route.is_root());
    assert_eq!(route.depth(), TB_MAX_DEPTH);
    assert_eq!(route.push_hop(1), Err(Errno::Einval));

    // Non-contiguous or high-byte raw route strings rejected.
    assert_eq!(TbRoute::new(0x0001_0002), Err(Errno::Einval));
    assert_eq!(TbRoute::new(1u64 << 56), Err(Errno::Einval));
    assert_eq!(TbRoute::new(64), Err(Errno::Einval));

    // Pop in LIFO order back to root.
    for expected in (1u8..=(TB_MAX_DEPTH as u8)).rev() {
        assert_eq!(route.pop_hop()?, expected);
    }
    assert!(route.is_root());
    Ok(())
}

#[test]
fn crc32c_known_vector_and_tamper_detection() {
    let vec_bytes = b"123456789";
    assert_eq!(crc32c_tb(vec_bytes), 0xe306_9283);
    assert_ne!(crc32c_tb(b"123456788"), 0xe306_9283);
}

#[test]
fn cfg_hdr_roundtrip_and_pdf_constants() -> Result<(), Errno> {
    assert_eq!(TB_CFG_PDF_READ, 1);
    assert_eq!(TB_CFG_PDF_WRITE, 2);
    assert_eq!(TB_CFG_PDF_HOT_PLUG_ACK, 11);

    let mut route = TbRoute::root();
    route.push_hop(3)?;
    route.push_hop(1)?;
    let hdr = TbCfgHdr::from_fields(route, 0x0042, 4, 2, 1)?;
    assert_eq!(hdr.offset(), 0x0042);
    assert_eq!(hdr.length(), 4);
    assert_eq!(hdr.seq(), 2);
    assert_eq!(hdr.space(), 1);

    let mut raw = [0u8; TB_CFG_HDR_LEN];
    assert_eq!(hdr.encode(&mut raw)?, TB_CFG_HDR_LEN);
    assert_eq!(TbCfgHdr::decode(&raw)?, hdr);

    // Short buffers and out-of-range fields rejected.
    assert_eq!(hdr.encode(&mut [0u8; 4]), Err(Errno::Enospc));
    assert_eq!(TbCfgHdr::decode(&[0u8; 8]), Err(Errno::Einval));
    assert_eq!(TbCfgHdr::from_fields(route, 0x2000, 1, 0, 0), Err(Errno::Einval));
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let mut r1 = TbRoute::root();
    r1.push_hop(5)?;
    let h1 = TbCfgHdr::from_fields(r1, 0x10, 2, 1, 0)?;
    let h2 = TbCfgHdr::from_fields(r1, 0x10, 2, 1, 0)?;
    let h3 = TbCfgHdr::from_fields(r1, 0x14, 2, 1, 0)?;

    assert_eq!(h1.hash_state(), h2.hash_state());
    assert_ne!(h1.hash_state(), h3.hash_state());
    Ok(())
}
