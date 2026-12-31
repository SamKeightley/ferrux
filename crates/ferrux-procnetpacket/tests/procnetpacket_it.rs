use ferrux_procnetpacket::{PacketSocketEntry, ParseError, ProcNetPacket, parse_row};

#[test]
fn parses_header_and_rows_with_crlf() {
    let input = b"\
sk       RefCnt Type Proto  Iface R Rmem   User   Inode\r\n\
ffff9b1c2d3e4f00 3      3    0003   0     1 0      0      12345\r\n\
0000000000000002 2      2    0800   2     1 4096   1000   67890\r\n\
\r\n\
";
    let pkt = ProcNetPacket::new(input);
    let mut it = pkt.iter();

    assert_eq!(
        it.next(),
        Some(Ok(PacketSocketEntry {
            sk: 0xffff_9b1c_2d3e_4f00,
            ref_cnt: 3,
            sock_type: 3,
            proto: 0x0003,
            iface: 0,
            running: 1,
            rmem: 0,
            user: 0,
            inode: 12_345,
        }))
    );
    assert_eq!(
        it.next(),
        Some(Ok(PacketSocketEntry {
            sk: 2,
            ref_cnt: 2,
            sock_type: 2,
            proto: 0x0800,
            iface: 2,
            running: 1,
            rmem: 4096,
            user: 1000,
            inode: 67_890,
        }))
    );
    assert_eq!(it.next(), None);
}

#[test]
fn rejects_malformed_rows() {
    assert_eq!(
        parse_row(b"0001 3 3 0003 0 1 0 0"),
        Err(ParseError::MissingField)
    );
    assert_eq!(
        parse_row(b"0001 3 3 0003 0 1 0 0 123 extra"),
        Err(ParseError::ExtraFields)
    );
    assert_eq!(
        parse_row(b"ZZZZ 3 3 0003 0 1 0 0 123"),
        Err(ParseError::InvalidHex)
    );
    assert_eq!(
        parse_row(b"0001 3 3 10000 0 1 0 0 123"),
        Err(ParseError::InvalidHex)
    );
    assert_eq!(
        parse_row(b"0001 bad 3 0003 0 1 0 0 123"),
        Err(ParseError::InvalidDecimal)
    );
}
