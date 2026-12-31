use ferrux_procnetsctp::{ParseError, SctpAssocsTable};

const SCTP_CRLF: &str = "\r\nASSOC SOCK STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS HBINT INS OUTS\r\n\r\n0000000000001000 0000000000002000 2 1 3 0 7 500 600 1001 9999 5000 6000 *192.0.2.1 <-> *192.0.2.2 30000 10 10\r\n\r\n";

#[test]
fn parses_crlf_and_optional_trailing_header_columns() {
    let parsed = SctpAssocsTable::parse(SCTP_CRLF);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 1);
        assert_eq!(table.total_tx_queue(), 500);
        assert_eq!(table.total_rx_queue(), 600);
        let a = table.find_by_assoc_id(7);
        assert!(a.is_some());
        if let Some(entry) = a {
            assert_eq!(entry.inode, 9999);
            assert_eq!(entry.laddrs, "*192.0.2.1");
            assert_eq!(entry.raddrs, "*192.0.2.2 30000 10 10");
        }
    }
}

#[test]
fn rejects_short_row_before_delimiter() {
    let hdr = "ASSOC SOCK STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS\n";
    let bad = "ffff1 ffff2 2 1 <-> 127.0.0.1\n";
    assert_eq!(
        SctpAssocsTable::parse(&[hdr, bad].concat()),
        Err(ParseError::MalformedRow { row: 1 })
    );
}
