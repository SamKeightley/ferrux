use ferrux_ip4::{FLAG_DF, FLAG_MF, IPV4_MIN_HEADER_LEN, Ipv4Header, encode, header_checksum, parse};
use ferrux_types::Errno;

#[test]
fn encode_parse_round_trip_and_fragment_flags() {
    let hdr = Ipv4Header {
        dscp: 10,
        ecn: 2,
        total_len: 0, // computed by encode
        identification: 0x1234,
        flags: FLAG_DF,
        frag_offset: 0,
        ttl: 64,
        protocol: 17, // UDP
        checksum: 0,  // computed by encode
        src: [192, 168, 1, 10],
        dst: [10, 0, 0, 5],
        ihl_bytes: 20,
    };
    let payload = b"ferrux-ip4";
    let mut buf = [0u8; 64];
    let n = match encode(&hdr, payload, &mut buf) {
        Ok(n) => n,
        Err(_) => panic!("encode"),
    };
    assert_eq!(n, IPV4_MIN_HEADER_LEN + payload.len());

    let pkt = match buf.get(..n) {
        Some(s) => s,
        None => panic!("slice"),
    };
    let (parsed, opts, body) = match parse(pkt) {
        Ok(v) => v,
        Err(_) => panic!("parse"),
    };
    assert_eq!(parsed.dscp, 10);
    assert_eq!(parsed.ecn, 2);
    assert_eq!(parsed.total_len, 30);
    assert_eq!(parsed.identification, 0x1234);
    assert_eq!(parsed.flags, FLAG_DF);
    assert_eq!(parsed.frag_offset, 0);
    assert_eq!(parsed.ttl, 64);
    assert_eq!(parsed.protocol, 17);
    assert_eq!(parsed.src, [192, 168, 1, 10]);
    assert_eq!(parsed.dst, [10, 0, 0, 5]);
    assert_eq!(parsed.ihl_bytes, 20);
    assert!(!parsed.is_fragment());
    assert!(opts.is_empty());
    assert_eq!(body, payload);

    // Fragment detection: MF bit or non-zero offset
    let mf = Ipv4Header {
        flags: FLAG_MF,
        ..parsed
    };
    assert!(mf.is_fragment());
    let off = Ipv4Header {
        flags: 0,
        frag_offset: 185,
        ..parsed
    };
    assert!(off.is_fragment());
}

#[test]
fn parse_packet_with_ipv4_options_ihl_6() {
    let mut pkt = [0u8; 28]; // 24-byte header (ihl=6) + 4-byte payload
    if let Some(b) = pkt.first_mut() {
        *b = 0x46; // version 4, ihl 6 (24 bytes)
    }
    if let Some(s) = pkt.get_mut(2..4) {
        s.copy_from_slice(&28u16.to_be_bytes());
    }
    if let Some(b) = pkt.get_mut(8) {
        *b = 32;
    }
    if let Some(b) = pkt.get_mut(9) {
        *b = 6; // TCP
    }
    if let Some(s) = pkt.get_mut(12..16) {
        s.copy_from_slice(&[127, 0, 0, 1]);
    }
    if let Some(s) = pkt.get_mut(16..20) {
        s.copy_from_slice(&[127, 0, 0, 2]);
    }
    if let Some(s) = pkt.get_mut(20..24) {
        s.copy_from_slice(&[0x01, 0x01, 0x01, 0x00]); // 3 NOPs + EOOL
    }
    let csum = match pkt.get(..24) {
        Some(h) => header_checksum(h),
        None => panic!("hdr slice"),
    };
    if let Some(s) = pkt.get_mut(10..12) {
        s.copy_from_slice(&csum.to_be_bytes());
    }
    if let Some(s) = pkt.get_mut(24..28) {
        s.copy_from_slice(b"data");
    }

    let (parsed, opts, payload) = match parse(&pkt) {
        Ok(v) => v,
        Err(_) => panic!("parse with options"),
    };
    assert_eq!(parsed.ihl_bytes, 24);
    assert_eq!(parsed.total_len, 28);
    assert_eq!(opts, &[0x01, 0x01, 0x01, 0x00]);
    assert_eq!(payload, b"data");
}

#[test]
fn rejections_checksum_version_ihl_length_and_enomem() {
    let hdr = Ipv4Header {
        ttl: 64,
        protocol: 1,
        src: [1, 2, 3, 4],
        dst: [5, 6, 7, 8],
        ..Ipv4Header::default()
    };
    let mut buf = [0u8; 24];
    assert_eq!(encode(&hdr, b"ping", &mut buf), Ok(24));

    // Corrupted checksum
    let mut bad = buf;
    if let Some(b) = bad.get_mut(11) {
        *b ^= 0x01;
    }
    assert_eq!(parse(&bad), Err(Errno::Einval));

    // Wrong version
    let mut bad = buf;
    if let Some(b) = bad.first_mut() {
        *b = 0x65;
    }
    assert_eq!(parse(&bad), Err(Errno::Einval));

    // ihl < 5
    let mut bad = buf;
    if let Some(b) = bad.first_mut() {
        *b = 0x44;
    }
    assert_eq!(parse(&bad), Err(Errno::Einval));

    // total_len > packet.len()
    let mut bad = buf;
    if let Some(s) = bad.get_mut(2..4) {
        s.copy_from_slice(&100u16.to_be_bytes());
    }
    assert_eq!(parse(&bad), Err(Errno::Einval));

    // total_len < ihl_bytes
    let mut bad = buf;
    if let Some(s) = bad.get_mut(2..4) {
        s.copy_from_slice(&10u16.to_be_bytes());
    }
    assert_eq!(parse(&bad), Err(Errno::Einval));

    // Encode field validation
    assert_eq!(
        encode(&Ipv4Header { dscp: 64, ..hdr }, b"", &mut buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        encode(&Ipv4Header { ecn: 4, ..hdr }, b"", &mut buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        encode(&Ipv4Header { flags: 8, ..hdr }, b"", &mut buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        encode(
            &Ipv4Header {
                frag_offset: 8192,
                ..hdr
            },
            b"",
            &mut buf
        ),
        Err(Errno::Einval)
    );

    // Output buffer too small
    let mut tiny = [0u8; 23];
    assert_eq!(encode(&hdr, b"ping", &mut tiny), Err(Errno::Enomem));
}
