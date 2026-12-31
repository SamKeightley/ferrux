use ferrux_diameter::{
    AVP_FLAG_MANDATORY, AVP_FLAG_VENDOR, AvpIter, CMD_FLAG_PROXIABLE, CMD_FLAG_REQUEST,
    DIAMETER_HEADER_LEN, DIAMETER_VERSION, DiameterAvp, DiameterHeader, encode_avp,
};
use ferrux_types::Errno;

#[test]
fn diameter_header_and_avp_round_trip() {
    let mut pkt = [0u8; 128];

    // AVP 1: no vendor ID, unaligned 5-byte payload -> 8 + 5 = 13 -> padded to 16
    let avp1_dst = match pkt.get_mut(DIAMETER_HEADER_LEN..) {
        Some(s) => s,
        None => unreachable!("buffer fits AVP 1"),
    };
    let n1 = match encode_avp(264, AVP_FLAG_MANDATORY, None, b"host1", avp1_dst) {
        Ok(n) => n,
        Err(_) => unreachable!("AVP 1 encode must succeed"),
    };
    assert_eq!(n1, 16);

    // AVP 2: with vendor ID, 3-byte payload -> 12 + 3 = 15 -> padded to 16
    let avp2_dst = match pkt.get_mut(DIAMETER_HEADER_LEN + n1..) {
        Some(s) => s,
        None => unreachable!("buffer fits AVP 2"),
    };
    let n2 = match encode_avp(
        444,
        AVP_FLAG_VENDOR | AVP_FLAG_MANDATORY,
        Some(10_415),
        b"abc",
        avp2_dst,
    ) {
        Ok(n) => n,
        Err(_) => unreachable!("AVP 2 encode must succeed"),
    };
    assert_eq!(n2, 16);

    let total = DIAMETER_HEADER_LEN + n1 + n2;
    let hdr = DiameterHeader {
        version: DIAMETER_VERSION,
        message_length: total as u32,
        command_flags: CMD_FLAG_REQUEST | CMD_FLAG_PROXIABLE,
        command_code: 272, // CCR
        application_id: 4,
        hop_by_hop_id: 0x1122_3344,
        end_to_end_id: 0x5566_7788,
    };
    assert_eq!(hdr.encode_header(&mut pkt), Ok(DIAMETER_HEADER_LEN));

    let pkt_slice = match pkt.get(..total) {
        Some(s) => s,
        None => unreachable!("total fits in buffer"),
    };
    let (parsed_hdr, avp_bytes) = match DiameterHeader::parse_header(pkt_slice) {
        Ok(v) => v,
        Err(_) => unreachable!("valid Diameter message must parse"),
    };
    assert_eq!(parsed_hdr, hdr);

    let mut iter = AvpIter::new(avp_bytes);
    assert_eq!(
        iter.next(),
        Some(Ok(DiameterAvp {
            code: 264,
            flags: AVP_FLAG_MANDATORY,
            vendor_id: None,
            data: b"host1",
        }))
    );
    assert_eq!(
        iter.next(),
        Some(Ok(DiameterAvp {
            code: 444,
            flags: AVP_FLAG_VENDOR | AVP_FLAG_MANDATORY,
            vendor_id: Some(10_415),
            data: b"abc",
        }))
    );
    assert_eq!(iter.next(), None);
}

#[test]
fn validation_and_short_buffer_errors() {
    let base = DiameterHeader {
        version: DIAMETER_VERSION,
        message_length: DIAMETER_HEADER_LEN as u32,
        command_flags: CMD_FLAG_REQUEST,
        command_code: 257,
        application_id: 0,
        hop_by_hop_id: 1,
        end_to_end_id: 2,
    };

    // Short output buffers -> Errno::Enomem
    let mut short_hdr = [0u8; DIAMETER_HEADER_LEN - 1];
    assert_eq!(base.encode_header(&mut short_hdr), Err(Errno::Enomem));
    assert_eq!(DiameterHeader::parse_header(&short_hdr), Err(Errno::Einval));

    let mut out = [0u8; 32];
    // Invalid version
    let bad_ver = DiameterHeader { version: 2, ..base };
    assert_eq!(bad_ver.encode_header(&mut out), Err(Errno::Einval));
    assert_eq!(base.encode_header(&mut out), Ok(DIAMETER_HEADER_LEN));
    out[0] = 2;
    assert_eq!(DiameterHeader::parse_header(&out), Err(Errno::Einval));

    // message_length < 20 and > buf.len()
    let bad_len = DiameterHeader {
        message_length: 19,
        ..base
    };
    assert_eq!(bad_len.encode_header(&mut out), Err(Errno::Einval));
    let mut valid_20 = [0u8; DIAMETER_HEADER_LEN];
    let too_long = DiameterHeader {
        message_length: 24,
        ..base
    };
    assert_eq!(too_long.encode_header(&mut valid_20), Ok(DIAMETER_HEADER_LEN));
    assert_eq!(DiameterHeader::parse_header(&valid_20), Err(Errno::Einval));

    // Vendor flag mismatch -> Errno::Einval
    assert_eq!(
        encode_avp(1, AVP_FLAG_VENDOR, None, b"x", &mut out),
        Err(Errno::Einval)
    );
    assert_eq!(encode_avp(1, 0, Some(99), b"x", &mut out), Err(Errno::Einval));

    // Short output buffer on encode_avp -> Errno::Enomem
    let mut short_avp = [0u8; 11];
    assert_eq!(
        encode_avp(1, 0, None, b"x", &mut short_avp),
        Err(Errno::Enomem)
    );

    // Invalid AVP length (< header size) in AvpIter -> Errno::Einval and terminates
    let bad_avp = [0, 0, 0, 1, AVP_FLAG_VENDOR, 0, 0, 8, 0, 0, 0, 1];
    let mut iter = AvpIter::new(&bad_avp);
    assert_eq!(iter.next(), Some(Err(Errno::Einval)));
    assert_eq!(iter.next(), None);
}
