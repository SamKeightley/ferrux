use ferrux_procnetudp::{ParseError, ProcNetUdp, parse_row};

#[test]
fn parses_header_rows_crlf_and_drops() {
    let input = b"\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\r\n\
   5: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 23456 2 0000000000000000 42\r\n\
   6: 0100007F:007B 00000000:0000 07 00000008:00000004 00:00000000 00000000     0        0 34567\r\n\
\r\n\
";
    let udp = ProcNetUdp::new(input);
    let mut it = udp.iter();

    let first = it.next();
    assert!(matches!(first, Some(Ok(_))));
    if let Some(Ok(e)) = first {
        assert_eq!(e.slot, 5);
        assert_eq!(e.local.octets(), [0, 0, 0, 0]);
        assert_eq!(e.local.port, 53);
        assert_eq!(e.remote.octets(), [0, 0, 0, 0]);
        assert_eq!(e.remote.port, 0);
        assert_eq!(e.state, 0x07);
        assert_eq!(e.tx_queue, 0);
        assert_eq!(e.rx_queue, 0);
        assert_eq!(e.uid, 101);
        assert_eq!(e.inode, 23_456);
        assert_eq!(e.drops, Some(42));
    }

    let second = it.next();
    assert!(matches!(second, Some(Ok(_))));
    if let Some(Ok(e)) = second {
        assert_eq!(e.slot, 6);
        assert_eq!(e.local.octets(), [127, 0, 0, 1]);
        assert_eq!(e.local.port, 123);
        assert_eq!(e.tx_queue, 8);
        assert_eq!(e.rx_queue, 4);
        assert_eq!(e.uid, 0);
        assert_eq!(e.inode, 34_567);
        assert_eq!(e.drops, None);
    }

    assert_eq!(it.next(), None);
}

#[test]
fn rejects_malformed_rows() {
    assert_eq!(
        parse_row(b"0 00000000:0035 00000000:0000 07 0:0 0:0 0 0 0 1"),
        Err(ParseError::InvalidSlot)
    );
    assert_eq!(
        parse_row(b"0: 0000:0035 00000000:0000 07 0:0 0:0 0 0 0 1"),
        Err(ParseError::InvalidAddress)
    );
    assert_eq!(
        parse_row(b"0: 00000000:0035 00000000:0000 ZZ 0:0 0:0 0 0 0 1"),
        Err(ParseError::InvalidHex)
    );
    assert_eq!(
        parse_row(b"0: 00000000:0035 00000000:0000 07 0000 0:0 0 0 0 1"),
        Err(ParseError::InvalidQueues)
    );
    assert_eq!(
        parse_row(b"0: 00000000:0035 00000000:0000 07 0:0 0:0 0 0 0 1 2 ptr bad"),
        Err(ParseError::InvalidDecimal)
    );
    assert_eq!(
        parse_row(b"0: 00000000:0035 00000000:0000 07 0:0 0:0 0 0 0"),
        Err(ParseError::MissingField)
    );
}
