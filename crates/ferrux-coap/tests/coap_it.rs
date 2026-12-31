use ferrux_coap::{
    COAP_VERSION, OptionIter, PAYLOAD_MARKER, TYPE_ACK, TYPE_CON, encode, parse,
};
use ferrux_types::Errno;

#[test]
fn coap_con_ack_round_trip_with_extended_options_and_payload() {
    let token = [0xDE, 0xAD, 0xBE, 0xEF];
    // Option 1: number=11 (Uri-Path), len=4, value="temp" -> header (11<<4)|4 = 0xB4
    // Option 2: delta=16 (ext 13, byte=3), len=14 (ext 13, byte=1) -> header 0xDD, 3, 1, 14 bytes
    //   number = 11 + 16 = 27
    // Option 3: delta=270 (ext 14, u16=1), len=1 (0x01) -> header 0xE1, 0x00, 0x01, 0xFF (inside value!)
    //   number = 27 + 270 = 297
    let mut opts = [0u8; 32];
    let raw: &[u8] = &[
        0xB4, b't', b'e', b'm', b'p',
        0xDD, 3, 1,
        b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'a', b'b', b'c', b'd',
        0xE1, 0x00, 0x01, 0xFF,
    ];
    if let Some(s) = opts.get_mut(..raw.len()) {
        s.copy_from_slice(raw);
    }
    let opts_slice = opts.get(..raw.len()).unwrap_or(&[]);
    let payload = b"{\"t\":22}";

    let mut pkt = [0u8; 128];
    let n = match encode(TYPE_CON, 0x02, 0x1234, &token, opts_slice, payload, &mut pkt) {
        Ok(n) => n,
        Err(_) => panic!("encode CON"),
    };
    let msg = match parse(pkt.get(..n).unwrap_or(&[])) {
        Ok(m) => m,
        Err(_) => panic!("parse CON"),
    };
    assert_eq!(msg.version, COAP_VERSION);
    assert_eq!(msg.msg_type, TYPE_CON);
    assert_eq!(msg.code, 0x02);
    assert_eq!(msg.message_id, 0x1234);
    assert_eq!(msg.token, &token);
    assert_eq!(msg.options_raw, opts_slice);
    assert_eq!(msg.payload, payload);

    let mut it = OptionIter::new(msg.options_raw);
    let o1 = match it.next() {
        Some(Ok(o)) => o,
        _ => panic!("expected opt 1"),
    };
    assert_eq!(o1.number, 11);
    assert_eq!(o1.value, b"temp");

    let o2 = match it.next() {
        Some(Ok(o)) => o,
        _ => panic!("expected opt 2"),
    };
    assert_eq!(o2.number, 27);
    assert_eq!(o2.value, b"0123456789abcd");

    let o3 = match it.next() {
        Some(Ok(o)) => o,
        _ => panic!("expected opt 3"),
    };
    assert_eq!(o3.number, 297);
    assert_eq!(o3.value, &[0xFF]);

    assert!(it.next().is_none());

    // Empty payload with no marker (ACK)
    let an = match encode(TYPE_ACK, 0x00, 0x1234, &[], &[], &[], &mut pkt) {
        Ok(n) => n,
        Err(_) => panic!("encode ACK"),
    };
    assert_eq!(an, 4);
    let ack = match parse(pkt.get(..an).unwrap_or(&[])) {
        Ok(m) => m,
        Err(_) => panic!("parse ACK"),
    };
    assert_eq!(ack.msg_type, TYPE_ACK);
    assert!(ack.token.is_empty());
    assert!(ack.options_raw.is_empty());
    assert!(ack.payload.is_empty());
}

#[test]
fn coap_rejections_and_enomem() {
    // Short header
    assert_eq!(parse(&[0x40, 0x01, 0x00]), Err(Errno::Einval));

    // Invalid version (2)
    assert_eq!(parse(&[0x80, 0x01, 0x00, 0x01]), Err(Errno::Einval));

    // token_len > 8 (9)
    assert_eq!(parse(&[0x49, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Err(Errno::Einval));

    // Bare payload marker with empty payload
    assert_eq!(parse(&[0x40, 0x01, 0x00, 0x01, PAYLOAD_MARKER]), Err(Errno::Einval));

    // Reserved option nibble 15
    let mut it = OptionIter::new(&[0xF0]);
    assert_eq!(it.next(), Some(Err(Errno::Einval)));

    // Truncated option value
    let mut it = OptionIter::new(&[0x04, b'a', b'b']);
    assert_eq!(it.next(), Some(Err(Errno::Einval)));

    // Encode invalid msg_type / token_len
    let mut buf = [0u8; 16];
    assert_eq!(encode(4, 0, 0, &[], &[], &[], &mut buf), Err(Errno::Einval));
    assert_eq!(encode(TYPE_CON, 0, 0, &[0u8; 9], &[], &[], &mut buf), Err(Errno::Einval));

    // Enomem on encode
    let mut tiny = [0u8; 3];
    assert_eq!(encode(TYPE_CON, 0, 0, &[], &[], &[], &mut tiny), Err(Errno::Enomem));
}