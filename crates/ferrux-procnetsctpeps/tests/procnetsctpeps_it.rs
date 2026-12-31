use ferrux_procnetsctpeps::{ParseError, SctpEpsTable};

const EPS_CRLF: &str = "\r\nENDPT SOCK STY SST HBKT LPORT UID INODE LADDRS\r\n\r\n000000000000abcd 000000000000ef01 2 10 3 5000 1001 8888 192.0.2.1 ::1\r\n\r\n";

#[test]
fn parses_crlf_and_blank_lines_with_addr_iteration() {
    let parsed = SctpEpsTable::parse(EPS_CRLF);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 1);
        assert_eq!(table.find_by_lport(5000).count(), 1);
        assert_eq!(table.find_by_uid(1001).count(), 1);
        let ep = table.find_by_inode(8888);
        assert!(ep.is_some());
        if let Some(e) = ep {
            assert_eq!(e.endpt, 0xabcd);
            assert_eq!(e.sock, 0xef01);
            let mut addrs = e.laddrs();
            assert_eq!(addrs.next(), Some("192.0.2.1"));
            assert_eq!(addrs.next(), Some("::1"));
            assert_eq!(addrs.next(), None);
        }
    }
}

#[test]
fn rejects_bad_sock_hex_and_missing_addresses() {
    let hdr = "ENDPT SOCK STY SST HBKT LPORT UID INODE LADDRS\n";
    assert_eq!(
        SctpEpsTable::parse(&[hdr, "1001 zzzz 2 10 0 3868 1000 12345 127.0.0.1\n"].concat()),
        Err(ParseError::InvalidHex { row: 1, column: 1 })
    );
    assert_eq!(
        SctpEpsTable::parse(&[hdr, "1001 2002 2 10 0 3868 1000 12345   \n"].concat()),
        Err(ParseError::MissingAddresses { row: 1 })
    );
}
