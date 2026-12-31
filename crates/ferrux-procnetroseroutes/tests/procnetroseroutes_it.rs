//! Integration tests for `ferrux-procnetroseroutes`.

use ferrux_procnetroseroutes::{ParseError, RoseRoutesTable};

#[test]
fn parses_crlf_blank_lines_and_all_lookups() {
    let raw = "\r\n\
lci  address     callsign   neigh  <-> lci  address     callsign   neigh\r\n\
\r\n\
0010 2080111111  N0AAA-1    00005  <-> 0020 2080222222  N0BBB-1    00006\r\n\
0030 2080333333  N0CCC-1    00007\r\n";

    let table = match RoseRoutesTable::parse(raw) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 2);
    assert_eq!(table.find_by_lci(20).map(|r| r.call1()), Some("N0AAA-1"));
    assert_eq!(
        table.find_by_addr("2080333333").map(|r| r.neigh1()),
        Some(7)
    );
    assert_eq!(
        table.find_by_neigh(6).map(|r| r.first().lci()),
        Some(10)
    );
    assert!(table.find_by_callsign("MISSING").is_none());
}

#[test]
fn empty_body_and_column_mismatch() {
    let empty = "lci  address     callsign   neigh  <-> lci  address     callsign   neigh\n\n";
    let table = match RoseRoutesTable::parse(empty) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 0);
    assert!(table.is_empty());

    let short_row = "lci  address     callsign   neigh  <-> lci  address     callsign   neigh\n0001 2080111111\n";
    assert_eq!(
        RoseRoutesTable::parse(short_row),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );
}
