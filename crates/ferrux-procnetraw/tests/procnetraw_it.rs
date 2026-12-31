use ferrux_procnetraw::{ParseError, ProcNetRaw, parse_row};

#[test]
fn parses_header_rows_crlf_and_drops() {
    let input = b"\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\r\n\
   1: 00000000:0001 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 11223 2 0000000000000000 7\r\n\
   2: 0100007F:0002 00000000:0000 07 00000004:00000008 00:00000000 00000000   100        0 44556\r\n\
\r\n\
";
    let raw = ProcNetRaw::new(input);
    let mut it = raw.iter();

    let first = it.next();
    assert!(matches!(first, Some(Ok(_))));
    if let Some(Ok(e)) = first {
        assert_eq!(e.slot, 1);
        assert_eq!(e.local.octets(), [0, 0, 0, 0]);
        assert_eq!(e.local.proto, 1);
        assert_eq!(e.remote.octets(), [0, 0, 0, 0]);
        assert_eq!(e.remote.proto, 0);
        assert_eq!(e.state, 0x07);
        assert_eq!(e.tx_queue, 0);
        assert_eq!(e.rx_queue, 0);
        assert_eq!(e.uid, 0);
        assert_eq!(e.inode, 11_223);
        assert_eq!(e.drops, Some(7));
    }

    let second = it.next();
    assert!(matches!(second, Some(Ok(_))));
    if let Some(Ok(e)) = second {
        assert_eq!(e.slot, 2);
        assert_eq!(e.local.octets(), [127, 0, 0, 1]);
        assert_eq!(e.local.proto, 2);
        assert_eq!(e.tx_queue, 4);
        assert_eq!(e.rx_queue, 8);
        assert_eq!(e.uid, 100);
        assert_eq!(e.inode, 44_556);
        assert_eq!(e.drops, None);
    }

    assert_eq!(it.next(), None);
}

#[test]
fn rejects_malformed_rows() {
    assert_eq!(
        parse_row(b"1 00000000:0001 00000000:0000 07 0:0 0:0 0 0 0 1"),
        Err(ParseError::InvalidSlot)
    );
    assert_eq!(
        parse_row(b"1: 0000:0001 00000000:0000 07 0:0 0:0 0 0 0 1"),
        Err(ParseError::InvalidAddress)
    );
    assert_eq!(
        parse_row(b"1: 00000000:0001 00000000:0000 ZZ 0:0 0:0 0 0 0 1"),
        Err(ParseError::InvalidHex)
    );
    assert_eq!(
        parse_row(b"1: 00000000:0001 00000000:0000 07 0000 0:0 0 0 0 1"),
        Err(ParseError::InvalidQueues)
    );
    assert_eq!(
        parse_row(b"1: 00000000:0001 00000000:0000 07 0:0 0:0 0 0 0 1 2 ptr bad"),
        Err(ParseError::InvalidDecimal)
    );
    assert_eq!(
        parse_row(b"1: 00000000:0001 00000000:0000 07 0:0 0:0 0 0 0"),
        Err(ParseError::MissingField)
    );
}
