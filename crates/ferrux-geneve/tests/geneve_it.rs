use ferrux_geneve::{
    FLAG_CRITICAL, FLAG_OAM, GENEVE_DEFAULT_PORT, GENEVE_HEADER_LEN, GeneveHeader, GeneveOption,
    MAX_VNI, OptionIter, PROTO_TEB, encode, parse,
};
use ferrux_types::Errno;

#[test]
fn minimal_round_trip() {
    assert_eq!(GENEVE_DEFAULT_PORT, 6081);
    assert_eq!(PROTO_TEB, 0x6558);

    let hdr = GeneveHeader {
        version: 0,
        opt_len_bytes: 0,
        flags: FLAG_OAM,
        protocol_type: PROTO_TEB,
        vni: 0x0012_3456,
        options: &[],
    };
    let payload = [0xDE, 0xAD, 0xBE, 0xEF];
    let mut buf = [0u8; 32];
    let written = encode(&hdr, &payload, &mut buf);
    assert_eq!(written, Ok(GENEVE_HEADER_LEN + payload.len()));

    if let Ok(len) = written
        && let Some(pkt) = buf.get(..len)
    {
        let parsed = parse(pkt);
        assert_eq!(parsed, Ok((hdr, &payload[..])));
    }
}

#[test]
fn options_tlv_round_trip_and_iteration() {
    // Option 1: class 0x0102, type 0x81 (critical=true), len=1 word (4 bytes)
    // Option 2: class 0x0304, type 0x02 (critical=false), len=0 words (0 bytes)
    let opts = [
        0x01, 0x02, 0x81, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, // option 1 (8 bytes)
        0x03, 0x04, 0x02, 0x00, // option 2 (4 bytes)
    ];
    let hdr = GeneveHeader {
        version: 0,
        opt_len_bytes: 12,
        flags: FLAG_CRITICAL,
        protocol_type: PROTO_TEB,
        vni: MAX_VNI,
        options: &opts,
    };
    let payload = [0x11, 0x22];
    let mut buf = [0u8; 64];
    let written = encode(&hdr, &payload, &mut buf);
    assert_eq!(written, Ok(GENEVE_HEADER_LEN + opts.len() + payload.len()));

    if let Ok(len) = written
        && let Some(pkt) = buf.get(..len)
    {
        let parsed = parse(pkt);
        assert_eq!(parsed, Ok((hdr, &payload[..])));
        if let Ok((got_hdr, _)) = parsed {
            let mut iter = OptionIter::new(got_hdr.options);
            assert_eq!(
                iter.next(),
                Some(Ok(GeneveOption {
                    class: 0x0102,
                    opt_type: 0x81,
                    critical: true,
                    data: &[0xAA, 0xBB, 0xCC, 0xDD],
                }))
            );
            assert_eq!(
                iter.next(),
                Some(Ok(GeneveOption {
                    class: 0x0304,
                    opt_type: 0x02,
                    critical: false,
                    data: &[],
                }))
            );
            assert_eq!(iter.next(), None);
        }
    }
}

#[test]
fn validation_and_error_cases() {
    // Short packet.
    assert_eq!(parse(&[0u8; 7]), Err(Errno::Einval));
    // Non-zero version (ver = 1).
    assert_eq!(
        parse(&[0x40, 0x00, 0x65, 0x58, 0x00, 0x00, 0x01, 0x00]),
        Err(Errno::Einval)
    );
    // Reserved bits set in byte 1.
    assert_eq!(
        parse(&[0x00, 0x01, 0x65, 0x58, 0x00, 0x00, 0x01, 0x00]),
        Err(Errno::Einval)
    );
    // Reserved byte 7 non-zero.
    assert_eq!(
        parse(&[0x00, 0x00, 0x65, 0x58, 0x00, 0x00, 0x01, 0x01]),
        Err(Errno::Einval)
    );
    // opt_len exceeds packet length (opt_len=1 -> 4 bytes needed).
    assert_eq!(
        parse(&[0x01, 0x00, 0x65, 0x58, 0x00, 0x00, 0x01, 0x00]),
        Err(Errno::Einval)
    );

    // Truncated option header and truncated option payload.
    let mut short_opt = OptionIter::new(&[0x01, 0x02, 0x03]);
    assert_eq!(short_opt.next(), Some(Err(Errno::Einval)));
    assert_eq!(short_opt.next(), None);

    let mut trunc_opt = OptionIter::new(&[0x01, 0x02, 0x03, 0x02, 0xAA, 0xBB, 0xCC, 0xDD]);
    assert_eq!(trunc_opt.next(), Some(Err(Errno::Einval)));
    assert_eq!(trunc_opt.next(), None);

    // encode invalid version, VNI, unaligned options, buffer too small.
    let mut buf = [0u8; 64];
    let bad_ver = GeneveHeader {
        version: 1,
        opt_len_bytes: 0,
        flags: 0,
        protocol_type: PROTO_TEB,
        vni: 1,
        options: &[],
    };
    assert_eq!(encode(&bad_ver, &[], &mut buf), Err(Errno::Einval));

    let bad_vni = GeneveHeader {
        version: 0,
        opt_len_bytes: 0,
        flags: 0,
        protocol_type: PROTO_TEB,
        vni: MAX_VNI + 1,
        options: &[],
    };
    assert_eq!(encode(&bad_vni, &[], &mut buf), Err(Errno::Einval));

    let unaligned_opts = GeneveHeader {
        version: 0,
        opt_len_bytes: 3,
        flags: 0,
        protocol_type: PROTO_TEB,
        vni: 1,
        options: &[1, 2, 3],
    };
    assert_eq!(encode(&unaligned_opts, &[], &mut buf), Err(Errno::Einval));

    let ok_hdr = GeneveHeader {
        version: 0,
        opt_len_bytes: 0,
        flags: 0,
        protocol_type: PROTO_TEB,
        vni: 1,
        options: &[],
    };
    let mut tiny = [0u8; GENEVE_HEADER_LEN - 1];
    assert_eq!(encode(&ok_hdr, &[], &mut tiny), Err(Errno::Enomem));
}
