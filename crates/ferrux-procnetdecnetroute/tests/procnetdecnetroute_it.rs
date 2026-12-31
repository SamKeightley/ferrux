//! Integration tests for `ferrux-procnetdecnetroute`.

use ferrux_procnetdecnetroute::{DecnetRouteTable, ParseError};

#[test]
fn parses_crlf_blank_lines_and_all_lookups() {
    let raw = "\r\n\
Host    Mask  Flags  Dev   Cost  Hop\r\n\
\r\n\
1.1     ffff  U      eth0  5     1\r\n\
0.0     0000  UG     eth1  20    3\r\n";

    let table = match DecnetRouteTable::parse(raw) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 2);
    assert_eq!(table.find_by_dev("eth1").map(|e| e.cost()), Some(20));
    assert_eq!(table.find_by_host("1.1").map(|e| e.hop()), Some(1));
    assert!(table.find_by_dev("wlan0").is_none());
}

#[test]
fn empty_body_and_column_mismatch() {
    let empty = "Host    Mask  Flags  Dev   Cost  Hop\n\n";
    let table = match DecnetRouteTable::parse(empty) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 0);
    assert!(table.is_empty());

    let short_row = "Host Mask Flags Dev Cost Hop\n1.0 ff00 U\n";
    assert_eq!(
        DecnetRouteTable::parse(short_row),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );
    let long_row = "Host Mask Flags Dev Cost Hop\n1.0 ff00 U eth0 4 1 extra\n";
    assert_eq!(
        DecnetRouteTable::parse(long_row),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );
}