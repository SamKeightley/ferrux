use ferrux_procnetdev::{NetDevEntry, ParseError, ProcNetDev, RxStats, TxStats, parse_row};

#[test]
fn parses_headers_rows_crlf_and_lookup() {
    let input = b"\
Inter-|   Receive                                                |  Transmit\r\n\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\r\n\
    lo: 123456 789 0 0 0 0 0 0 123456 789 0 0 0 0 0 0\r\n\
  eth0: 100 2 3 4 5 6 7 8 900 10 11 12 13 14 15 16\r\n\
\r\n\
";
    let dev = ProcNetDev::new(input);
    let mut it = dev.iter();

    assert_eq!(
        it.next(),
        Some(Ok(NetDevEntry {
            iface: b"lo",
            rx: RxStats {
                bytes: 123_456,
                packets: 789,
                errs: 0,
                drop: 0,
                fifo: 0,
                frame: 0,
                compressed: 0,
                multicast: 0,
            },
            tx: TxStats {
                bytes: 123_456,
                packets: 789,
                errs: 0,
                drop: 0,
                fifo: 0,
                colls: 0,
                carrier: 0,
                compressed: 0,
            },
        }))
    );
    assert_eq!(
        dev.find(b"eth0"),
        Some(NetDevEntry {
            iface: b"eth0",
            rx: RxStats {
                bytes: 100,
                packets: 2,
                errs: 3,
                drop: 4,
                fifo: 5,
                frame: 6,
                compressed: 7,
                multicast: 8,
            },
            tx: TxStats {
                bytes: 900,
                packets: 10,
                errs: 11,
                drop: 12,
                fifo: 13,
                colls: 14,
                carrier: 15,
                compressed: 16,
            },
        })
    );
    assert_eq!(dev.find(b"wlan0"), None);
    let _ = it.next();
    assert_eq!(it.next(), None);
}

#[test]
fn rejects_malformed_rows() {
    assert_eq!(
        parse_row(b"eth0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16"),
        Err(ParseError::MissingColon)
    );
    assert_eq!(
        parse_row(b"  : 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16"),
        Err(ParseError::EmptyInterface)
    );
    assert_eq!(
        parse_row(b"eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15"),
        Err(ParseError::MissingCounter)
    );
    assert_eq!(
        parse_row(b"eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17"),
        Err(ParseError::ExtraCounters)
    );
    assert_eq!(
        parse_row(b"eth0: 1 2 bad 4 5 6 7 8 9 10 11 12 13 14 15 16"),
        Err(ParseError::InvalidCounter)
    );
    assert_eq!(
        parse_row(b"eth0: 99999999999999999999999 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16"),
        Err(ParseError::InvalidCounter)
    );
}
