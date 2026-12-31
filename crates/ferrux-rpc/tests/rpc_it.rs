use ferrux_rpc::{
    CallHeader, MSG_CALL, MSG_REPLY, RPC_CALL_HEADER_LEN, RPC_FRAG_LEN_MASK, RPC_LAST_FRAG_MASK,
    RPC_VERSION, RecordFrag, encode_call_header, encode_frag, parse_call_header, parse_frag,
};
use ferrux_types::Errno;

#[test]
fn rpc_frag_and_call_header_round_trips() {
    assert_eq!(RPC_VERSION, 2);
    assert_eq!(MSG_CALL, 0);
    assert_eq!(MSG_REPLY, 1);
    assert_eq!(RPC_LAST_FRAG_MASK, 0x8000_0000);
    assert_eq!(RPC_FRAG_LEN_MASK, 0x7FFF_FFFF);
    assert_eq!(RPC_CALL_HEADER_LEN, 24);

    // Multi-fragment stream: non-last followed by last
    let mut stream = [0u8; 64];
    let n1 = match encode_frag(false, b"part1-", &mut stream) {
        Ok(n) => n,
        Err(_) => panic!("encode frag 1"),
    };
    let n2 = match encode_frag(true, b"part2", stream.get_mut(n1..).unwrap_or(&mut [])) {
        Ok(n) => n,
        Err(_) => panic!("encode frag 2"),
    };
    let total = n1.saturating_add(n2);

    let (f1, rem1) = match parse_frag(stream.get(..total).unwrap_or(&[])) {
        Ok(v) => v,
        Err(_) => panic!("parse frag 1"),
    };
    assert_eq!(
        f1,
        RecordFrag {
            last: false,
            data: b"part1-",
        }
    );
    let (f2, rem2) = match parse_frag(rem1) {
        Ok(v) => v,
        Err(_) => panic!("parse frag 2"),
    };
    assert_eq!(
        f2,
        RecordFrag {
            last: true,
            data: b"part2",
        }
    );
    assert!(rem2.is_empty());

    // CallHeader round-trip with trailing args
    let hdr = CallHeader {
        xid: 0xDEAD_BEEF,
        rpcvers: RPC_VERSION,
        prog: 100_003,
        vers: 3,
        proc_num: 1,
    };
    let mut cbuf = [0u8; 28];
    let n = match encode_call_header(&hdr, &mut cbuf) {
        Ok(n) => n,
        Err(_) => panic!("encode call header"),
    };
    assert_eq!(n, RPC_CALL_HEADER_LEN);
    if let Some(tail) = cbuf.get_mut(24..28) {
        tail.copy_from_slice(b"args");
    }
    let (parsed, rem) = match parse_call_header(&cbuf) {
        Ok(v) => v,
        Err(_) => panic!("parse call header"),
    };
    assert_eq!(parsed, hdr);
    assert_eq!(rem, b"args");
}

#[test]
fn rpc_rejections_and_enomem() {
    // Fragment truncation
    assert_eq!(parse_frag(&[0x80, 0, 0]), Err(Errno::Einval));
    assert_eq!(parse_frag(&[0x80, 0, 0, 5, 1, 2]), Err(Errno::Einval));

    // Fragment short output buffer
    assert_eq!(encode_frag(true, b"hi", &mut [0u8; 5]), Err(Errno::Enomem));

    // CallHeader truncated
    assert_eq!(parse_call_header(&[0u8; 23]), Err(Errno::Einval));

    // CallHeader non-CALL message type
    let mut reply = [0u8; 24];
    reply[4..8].copy_from_slice(&MSG_REPLY.to_be_bytes());
    reply[8..12].copy_from_slice(&RPC_VERSION.to_be_bytes());
    assert_eq!(parse_call_header(&reply), Err(Errno::Einval));

    // CallHeader bad rpcvers
    let mut bad_ver = [0u8; 24];
    bad_ver[8..12].copy_from_slice(&3u32.to_be_bytes());
    assert_eq!(parse_call_header(&bad_ver), Err(Errno::Einval));

    // Encode bad rpcvers / short buffer
    let bad_hdr = CallHeader {
        xid: 1,
        rpcvers: 1,
        prog: 0,
        vers: 0,
        proc_num: 0,
    };
    assert_eq!(encode_call_header(&bad_hdr, &mut [0u8; 24]), Err(Errno::Einval));
    let good_hdr = CallHeader {
        rpcvers: RPC_VERSION,
        ..bad_hdr
    };
    assert_eq!(encode_call_header(&good_hdr, &mut [0u8; 23]), Err(Errno::Enomem));
}
