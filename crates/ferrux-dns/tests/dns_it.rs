use ferrux_dns::{DnsHeader, HEADER_LEN, decode_name, encode_name, encode_query};
use ferrux_types::Errno;

#[test]
fn header_round_trip_and_flags() -> Result<(), Errno> {
    let hdr = DnsHeader {
        id: 0x1234,
        flags: 0x8183, // QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN)
        qdcount: 1,
        ancount: 2,
        nscount: 0,
        arcount: 1,
    };
    let mut buf = [0u8; HEADER_LEN];
    hdr.encode(&mut buf);
    let parsed = DnsHeader::parse(&buf)?;
    assert_eq!(parsed, hdr);
    assert!(parsed.is_response());
    assert_eq!(parsed.rcode(), 3);

    // Truncated header rejected.
    assert_eq!(
        DnsHeader::parse(buf.get(..11).unwrap_or(&[])),
        Err(Errno::Einval)
    );
    Ok(())
}

#[test]
fn encode_query_wire_layout_and_decode_compression() -> Result<(), Errno> {
    let mut pkt = [0u8; 64];
    let qlen = encode_query(0xABCD, "example.com", 1, 1, &mut pkt)?;
    // 12 (header) + 13 (\x07example\x03com\x00) + 4 (qtype/qclass) = 29
    assert_eq!(qlen, 29);

    let hdr = DnsHeader::parse(&pkt)?;
    assert_eq!(hdr.id, 0xABCD);
    assert_eq!(hdr.flags, 0x0100);
    assert_eq!(hdr.qdcount, 1);
    assert!(!hdr.is_response());
    assert_eq!(hdr.rcode(), 0);

    // Append compressed name "www." + pointer to offset 12 ("example.com").
    let comp_offset = qlen;
    let comp_slice = pkt
        .get_mut(comp_offset..comp_offset.saturating_add(6))
        .ok_or(Errno::Enomem)?;
    comp_slice.copy_from_slice(&[3, b'w', b'w', b'w', 0xC0, 12]);

    let mut name_buf = [0u8; 64];
    let (written, next) = decode_name(&pkt, comp_offset, &mut name_buf)?;
    assert_eq!(name_buf.get(..written), Some(b"www.example.com".as_slice()));
    assert_eq!(next, comp_offset.saturating_add(6));

    // Trailing dot is normalized on encode.
    let mut enc = [0u8; 32];
    let n = encode_name("a.b.", &mut enc)?;
    assert_eq!(enc.get(..n), Some([1, b'a', 1, b'b', 0].as_slice()));
    Ok(())
}

#[test]
fn pointer_loops_truncation_label_limits_and_enomem() {
    // Self-referencing pointer at offset 0 -> 0xC000.
    let self_loop = [0xC0, 0x00];
    let mut out = [0u8; 32];
    assert_eq!(decode_name(&self_loop, 0, &mut out), Err(Errno::Einval));

    // Forward pointer at offset 0 -> 0xC002.
    let fwd_loop = [0xC0, 0x02, 0xC0, 0x00];
    assert_eq!(decode_name(&fwd_loop, 0, &mut out), Err(Errno::Einval));

    // Truncated label body.
    let trunc = [5, b'a', b'b'];
    assert_eq!(decode_name(&trunc, 0, &mut out), Err(Errno::Einval));

    // Empty interior label rejected.
    assert_eq!(encode_name("a..b", &mut out), Err(Errno::Einval));

    // Label > 63 bytes rejected.
    let long_label = "a".repeat(64);
    assert_eq!(encode_name(&long_label, &mut out), Err(Errno::Einval));

    // Buffer too small returns Enomem.
    let mut tiny = [0u8; 4];
    assert_eq!(encode_name("example.com", &mut tiny), Err(Errno::Enomem));
    assert_eq!(
        encode_query(1, "example.com", 1, 1, &mut tiny),
        Err(Errno::Enomem)
    );
    let wire = [3, b'w', b'w', b'w', 0];
    let mut tiny_out = [0u8; 2];
    assert_eq!(decode_name(&wire, 0, &mut tiny_out), Err(Errno::Enomem));
}
