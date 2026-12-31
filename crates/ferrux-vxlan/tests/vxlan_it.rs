use ferrux_types::Errno;
use ferrux_vxlan::{FLAG_I, MAX_VNI, VXLAN_DEFAULT_PORT, VXLAN_HEADER_LEN, VxlanHeader, encode, parse};

#[test]
fn vxlan_encode_parse_round_trip_and_max_vni() {
    assert_eq!(VXLAN_DEFAULT_PORT, 4789);
    let inner = b"\xff\xff\xff\xff\xff\xff\x02\x00\x00\x00\x00\x01\x08\x00";
    let mut buf = [0u8; 32];

    for vni in [0u32, 0x0012_3456, MAX_VNI] {
        // Encode sets FLAG_I even if caller passed flags: 0
        let hdr = VxlanHeader { flags: 0, vni };
        let n = match encode(&hdr, inner, &mut buf) {
            Ok(n) => n,
            Err(_) => panic!("encode vxlan"),
        };
        assert_eq!(n, VXLAN_HEADER_LEN + inner.len());
        let pkt = match buf.get(..n) {
            Some(s) => s,
            None => panic!("slice"),
        };
        let (parsed, frame) = match parse(pkt) {
            Ok(v) => v,
            Err(_) => panic!("parse vxlan"),
        };
        assert_eq!(parsed.flags, FLAG_I);
        assert_eq!(parsed.vni, vni);
        assert_eq!(frame, inner);
    }
}

#[test]
fn vxlan_rejections_and_enomem() {
    let valid = VxlanHeader {
        flags: FLAG_I,
        vni: 42,
    };
    let mut buf = [0u8; 8];
    assert_eq!(encode(&valid, b"", &mut buf), Ok(8));

    // Missing I-flag
    let mut bad = buf;
    if let Some(b) = bad.first_mut() {
        *b = 0;
    }
    assert_eq!(parse(&bad), Err(Errno::Einval));

    // Non-zero reserved bytes [1..4] and [7]
    for idx in [1usize, 2, 3, 7] {
        let mut r = buf;
        if let Some(b) = r.get_mut(idx) {
            *b = 0x01;
        }
        assert_eq!(parse(&r), Err(Errno::Einval));
    }

    // Short packet
    assert_eq!(parse(buf.get(..7).unwrap_or(&[])), Err(Errno::Einval));

    // VNI overflow
    let overflow = VxlanHeader {
        flags: FLAG_I,
        vni: MAX_VNI.saturating_add(1),
    };
    assert_eq!(encode(&overflow, b"", &mut buf), Err(Errno::Einval));

    // Output buffer too small
    let mut tiny = [0u8; 7];
    assert_eq!(encode(&valid, b"", &mut tiny), Err(Errno::Enomem));
}
