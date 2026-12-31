use ferrux_igmp::{
    IGMPV2_LEN, Igmpv3Record, TYPE_LEAVE_GROUP, TYPE_MEMBERSHIP_QUERY, TYPE_V2_REPORT,
    TYPE_V3_REPORT, checksum, encode_v2, is_multicast_ipv4, parse_v2, parse_v3_report_header,
};
use ferrux_types::Errno;

#[test]
fn v2_query_report_and_leave_round_trip() {
    let cases = [
        (TYPE_MEMBERSHIP_QUERY, 100u8, [0, 0, 0, 0]),
        (TYPE_V2_REPORT, 0u8, [224, 0, 0, 251]),
        (TYPE_LEAVE_GROUP, 0u8, [239, 1, 2, 3]),
    ];

    let mut buf = [0u8; IGMPV2_LEN];
    for (msg_type, max_resp, group) in cases {
        assert_eq!(encode_v2(msg_type, max_resp, group, &mut buf), Ok(IGMPV2_LEN));
        let parsed = match parse_v2(&buf) {
            Ok(m) => m,
            Err(_) => panic!("parse_v2"),
        };
        assert_eq!(parsed.msg_type, msg_type);
        assert_eq!(parsed.max_resp_code, max_resp);
        assert_eq!(parsed.group_addr, group);
        assert_eq!(checksum(&buf), 0);
    }
}

#[test]
fn v2_error_cases_and_multicast_check() {
    let mut buf = [0u8; IGMPV2_LEN];
    assert_eq!(
        encode_v2(TYPE_V2_REPORT, 0, [224, 0, 0, 1], &mut buf),
        Ok(IGMPV2_LEN)
    );

    // Corrupted checksum
    let mut bad = buf;
    if let Some(b) = bad.get_mut(7) {
        *b ^= 0x01;
    }
    assert_eq!(parse_v2(&bad), Err(Errno::Einval));

    // Short buffer and Enomem
    let mut short = [0u8; 7];
    assert_eq!(parse_v2(&short), Err(Errno::Einval));
    assert_eq!(
        encode_v2(TYPE_V2_REPORT, 0, [224, 0, 0, 1], &mut short),
        Err(Errno::Enomem)
    );

    // Multicast range 224.0.0.0/4
    assert!(is_multicast_ipv4([224, 0, 0, 1]));
    assert!(is_multicast_ipv4([239, 255, 255, 255]));
    assert!(!is_multicast_ipv4([223, 255, 255, 255]));
    assert!(!is_multicast_ipv4([240, 0, 0, 0]));
    assert!(!is_multicast_ipv4([192, 168, 1, 1]));
}

#[test]
fn v3_report_header_parsing_and_errors() {
    // 8-byte header + one 12-byte group record (1 source)
    let mut pkt = [0u8; 20];
    if let Some(b) = pkt.first_mut() {
        *b = TYPE_V3_REPORT;
    }
    if let Some(s) = pkt.get_mut(6..8) {
        s.copy_from_slice(&1u16.to_be_bytes());
    }
    if let Some(s) = pkt.get_mut(8..20) {
        s.copy_from_slice(&[
            1, // record_type = MODE_IS_INCLUDE
            0, // aux_data_len_words
            0, 1, // num_sources = 1
            239, 10, 20, 30, // multicast group
            10, 0, 0, 5, // source IP
        ]);
    }
    let csum = checksum(&pkt);
    if let Some(s) = pkt.get_mut(2..4) {
        s.copy_from_slice(&csum.to_be_bytes());
    }

    let (num_records, records) = match parse_v3_report_header(&pkt) {
        Ok(v) => v,
        Err(_) => panic!("parse_v3_report_header"),
    };
    assert_eq!(num_records, 1);
    assert_eq!(records.len(), 12);

    // Ensure Igmpv3Record type is usable and matches record slice
    let rec = Igmpv3Record {
        record_type: records.first().copied().unwrap_or(0),
        aux_data_len_words: records.get(1).copied().unwrap_or(0),
        num_sources: 1,
        multicast_addr: [239, 10, 20, 30],
        sources: records.get(8..12).unwrap_or(&[]),
    };
    assert_eq!(rec.record_type, 1);
    assert_eq!(rec.aux_data_len_words, 0);
    assert_eq!(rec.num_sources, 1);
    assert_eq!(rec.multicast_addr, [239, 10, 20, 30]);
    assert_eq!(rec.sources, &[10, 0, 0, 5]);

    // Wrong type, short buffer, and corrupted checksum rejected
    assert_eq!(parse_v3_report_header(&[TYPE_V3_REPORT; 7]), Err(Errno::Einval));
    let mut wrong_type = pkt;
    if let Some(b) = wrong_type.first_mut() {
        *b = TYPE_V2_REPORT;
    }
    assert_eq!(parse_v3_report_header(&wrong_type), Err(Errno::Einval));
    let mut bad_csum = pkt;
    if let Some(b) = bad_csum.get_mut(19) {
        *b ^= 0xff;
    }
    assert_eq!(parse_v3_report_header(&bad_csum), Err(Errno::Einval));
}
