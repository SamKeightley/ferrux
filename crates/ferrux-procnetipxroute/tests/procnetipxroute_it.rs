//! Integration tests for `ferrux-procnetipxroute`.

use ferrux_procnetipxroute::{IpxRouteTable, ParseError};

#[test]
fn parses_crlf_and_blank_lines() {
    let raw = "\r\n\
Network    Router_Net   Router_Node\r\n\
\r\n\
000000FF   Directly     Connected\r\n\
00001234   000000FF     AABBCCDDEEFF\r\n";

    let table = match IpxRouteTable::parse(raw) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_network(0xFF).map(|r| r.is_directly_connected()),
        Some(true)
    );
    assert_eq!(
        table.find_by_network(0x1234).map(|r| r.router_node()),
        Some("AABBCCDDEEFF")
    );
    assert!(table.find_by_network(0xDEAD).is_none());
}

#[test]
fn empty_body_and_extra_column_rejection() {
    let empty = "Network    Router_Net   Router_Node\n\n";
    let table = match IpxRouteTable::parse(empty) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 0);
    assert!(table.is_empty());

    let extra = "Network Router_Net Router_Node\n00000001 Directly Connected EXTRA\n";
    assert_eq!(
        IpxRouteTable::parse(extra),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );
}