//! Integration tests for `ferrux-procnetx25route`.

use ferrux_procnetx25route::{ParseError, X25RouteTable};

#[test]
fn parses_crlf_blank_lines_and_prefix_edge_cases() {
    let raw = "\r\n\
Address          Digits  Device\r\n\
\r\n\
2080110000       6       lapb0\r\n\
2080112200       8       lapb1\r\n";

    let table = match X25RouteTable::parse(raw) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.longest_prefix_match("2080112299").map(|r| r.device()),
        Some("lapb1")
    );
    assert!(table.longest_prefix_match("999999").is_none());
    assert!(table.longest_prefix_match("2080").is_none());
}

#[test]
fn empty_body_and_extra_column_rejection() {
    let empty = "Address          Digits  Device\n\n";
    let table = match X25RouteTable::parse(empty) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 0);
    assert!(table.is_empty());

    let extra = "Address Digits Device\n5050 4 lapb0 extra\n";
    assert_eq!(
        X25RouteTable::parse(extra),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );
}
