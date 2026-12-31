use ferrux_ipsec::{
    AH_MIN_HEADER_LEN, AhHeader, ESP_HEADER_LEN, EspHeader, PROTO_AH, PROTO_ESP, encode_ah,
    encode_esp, parse_ah, parse_esp,
};
use ferrux_types::Errno;

#[test]
fn ipsec_esp_and_ah_round_trips() {
    assert_eq!(PROTO_ESP, 50);
    assert_eq!(PROTO_AH, 51);

    // ESP with 12B ICV
    let esp_hdr = EspHeader {
        spi: 0x0102_0304,
        seq: 99,
    };
    let ct = b"encrypted-payload";
    let icv = [0xAAu8; 12];
    let mut buf = [0u8; 128];
    let n = match encode_esp(&esp_hdr, ct, &icv, &mut buf) {
        Ok(n) => n,
        Err(_) => panic!("encode esp"),
    };
    assert_eq!(n, ESP_HEADER_LEN + ct.len() + icv.len());
    let (eh, ect, eicv) = match parse_esp(buf.get(..n).unwrap_or(&[]), icv.len()) {
        Ok(v) => v,
        Err(_) => panic!("parse esp"),
    };
    assert_eq!(eh, esp_hdr);
    assert_eq!(ect, ct);
    assert_eq!(eicv, &icv);

    // ESP without ICV
    let n0 = match encode_esp(&esp_hdr, ct, &[], &mut buf) {
        Ok(n) => n,
        Err(_) => panic!("encode esp no icv"),
    };
    let (eh0, ect0, eicv0) = match parse_esp(buf.get(..n0).unwrap_or(&[]), 0) {
        Ok(v) => v,
        Err(_) => panic!("parse esp no icv"),
    };
    assert_eq!(eh0, esp_hdr);
    assert_eq!(ect0, ct);
    assert!(eicv0.is_empty());

    // AH with 12B and 16B ICV
    let inner = b"inner-ip-packet";
    for icv_len in [12usize, 16] {
        let icv_buf = [0x55u8; 16];
        let icv_slice = icv_buf.get(..icv_len).unwrap_or(&[]);
        let ah_hdr = AhHeader {
            next_header: 6, // TCP
            payload_len_words: 0,
            spi: 0xDEAD_BEEF,
            seq: 7,
            icv: icv_slice,
        };
        let an = match encode_ah(&ah_hdr, inner, &mut buf) {
            Ok(n) => n,
            Err(_) => panic!("encode ah"),
        };
        assert_eq!(an, AH_MIN_HEADER_LEN + icv_len + inner.len());
        let (pah, pinner) = match parse_ah(buf.get(..an).unwrap_or(&[])) {
            Ok(v) => v,
            Err(_) => panic!("parse ah"),
        };
        assert_eq!(pah.next_header, 6);
        assert_eq!(pah.payload_len_words, (1 + icv_len / 4) as u8);
        assert_eq!(pah.spi, 0xDEAD_BEEF);
        assert_eq!(pah.seq, 7);
        assert_eq!(pah.icv, icv_slice);
        assert_eq!(pinner, inner);
    }
}

#[test]
fn ipsec_rejections_and_enomem() {
    // Truncated ESP
    assert_eq!(parse_esp(&[0u8; 7], 0), Err(Errno::Einval));
    assert_eq!(parse_esp(&[0u8; 19], 12), Err(Errno::Einval));

    // Truncated AH
    assert_eq!(parse_ah(&[6, 4, 0, 0, 0, 0, 0, 1]), Err(Errno::Einval));

    // Nonzero AH reserved bytes
    assert_eq!(
        parse_ah(&[6, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2]),
        Err(Errno::Einval)
    );

    // AH payload_len_words = 0 => total 8 < 12
    assert_eq!(
        parse_ah(&[6, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2]),
        Err(Errno::Einval)
    );

    // AH claims more bytes than packet
    assert_eq!(
        parse_ah(&[6, 4, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2]),
        Err(Errno::Einval)
    );

    // Unaligned AH ICV
    let bad_ah = AhHeader {
        next_header: 6,
        payload_len_words: 0,
        spi: 1,
        seq: 1,
        icv: &[1, 2, 3],
    };
    let mut buf = [0u8; 32];
    assert_eq!(encode_ah(&bad_ah, b"", &mut buf), Err(Errno::Einval));

    // Enomem
    let mut tiny = [0u8; 7];
    let esp = EspHeader { spi: 1, seq: 1 };
    assert_eq!(encode_esp(&esp, b"", &[], &mut tiny), Err(Errno::Enomem));
    let good_ah = AhHeader {
        next_header: 6,
        payload_len_words: 0,
        spi: 1,
        seq: 1,
        icv: &[0u8; 12],
    };
    assert_eq!(encode_ah(&good_ah, b"", &mut tiny), Err(Errno::Enomem));
}
