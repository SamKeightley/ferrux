use ferrux_procnetunix::{ParseError, ProcNetUnix, SocketType, UnixSocketEntry, parse_row};

#[test]
fn parses_header_rows_types_abstract_and_crlf() {
    let input = b"\
Num       RefCount Protocol Flags    Type St Inode Path\r\n\
0000000000000001: 00000002 00000000 00010000 0001 01 12345 /run/dbus/system_bus_socket\r\n\
0000000000000002: 00000003 00000000 00000000 0002 01 23456 @/tmp/abstract.sock\r\n\
0000000000000003: 00000001 00000000 00000000 0005 03 34567\r\n\
\r\n\
";
    let unix = ProcNetUnix::new(input);
    let mut it = unix.iter();

    let e1 = it.next();
    assert_eq!(
        e1,
        Some(Ok(UnixSocketEntry {
            num: 1,
            ref_count: 2,
            protocol: 0,
            flags: 0x0001_0000,
            sock_type: SocketType::Stream,
            state: 1,
            inode: 12_345,
            path: Some(b"/run/dbus/system_bus_socket"),
        }))
    );
    if let Some(Ok(entry)) = e1 {
        assert!(!entry.is_abstract());
    }

    let e2 = it.next();
    assert_eq!(
        e2,
        Some(Ok(UnixSocketEntry {
            num: 2,
            ref_count: 3,
            protocol: 0,
            flags: 0,
            sock_type: SocketType::Dgram,
            state: 1,
            inode: 23_456,
            path: Some(b"@/tmp/abstract.sock"),
        }))
    );
    if let Some(Ok(entry)) = e2 {
        assert!(entry.is_abstract());
    }

    let e3 = it.next();
    assert_eq!(
        e3,
        Some(Ok(UnixSocketEntry {
            num: 3,
            ref_count: 1,
            protocol: 0,
            flags: 0,
            sock_type: SocketType::Seqpacket,
            state: 3,
            inode: 34_567,
            path: None,
        }))
    );
    if let Some(Ok(entry)) = e3 {
        assert!(!entry.is_abstract());
    }

    assert_eq!(it.next(), None);
}

#[test]
fn rejects_malformed_rows() {
    assert_eq!(
        parse_row(b"0001 0002 0000 0000 0001 01 123"),
        Err(ParseError::InvalidNum)
    );
    assert_eq!(
        parse_row(b"0001: ZZZZ 0000 0000 0001 01 123"),
        Err(ParseError::InvalidHex)
    );
    assert_eq!(
        parse_row(b"0001: 0002 0000 0000 0001 01 notaninode"),
        Err(ParseError::InvalidDecimal)
    );
    assert_eq!(
        parse_row(b"0001: 0002 0000 0000 0001 01"),
        Err(ParseError::MissingField)
    );
}
