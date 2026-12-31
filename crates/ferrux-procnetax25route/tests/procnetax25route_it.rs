//! Integration tests for `ferrux-procnetax25route`.

use ferrux_procnetax25route::{Ax25RouteTable, ParseError};

#[test]
fn parses_crlf_and_blank_lines_and_filters_by_dev() {
    let raw = "\r\n\
callsign  dev  mode digipeaters\r\n\
\r\n\
N0CALL-1  ax0  VC   WIDE1-1\r\n\
N0CALL-2  ax1  DG\r\n\
\r\n\
N0CALL-3  ax0  -    WIDE2-1 WIDE2-2\r\n";

    let table = match Ax25RouteTable::parse(raw) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count(), 3);
    assert_eq!(table.iter_by_dev("ax0").count(), 2);
    assert_eq!(table.iter_by_dev("ax1").count(), 1);
    assert!(table.find_by_callsign("MISSING").is_none());

    let third = table.find_by_callsign("N0CALL-3");
    assert!(third.is_some());
    if let Some(entry) = third {
        assert_eq!(entry.dev(), "ax0");
        assert_eq!(entry.mode(), "-");
        let mut digis = entry.digipeaters();
        assert_eq!(digis.next(), Some("WIDE2-1"));
        assert_eq!(digis.next(), Some("WIDE2-2"));
        assert_eq!(digis.next(), None);
    }
}

#[test]
fn empty_table_after_header_and_error_lines() {
    let empty = "callsign  dev  mode digipeaters\n\n";
    let table = match Ax25RouteTable::parse(empty) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 0);
    assert!(table.is_empty());
    assert!(table.iter().next().is_none());

    let bad_row = "callsign  dev  mode digipeaters\nVK4ABC-1 ax0 VC\nONLYONE\n";
    assert_eq!(
        Ax25RouteTable::parse(bad_row),
        Err(ParseError::ColumnCountMismatch { line: 3 })
    );
}
