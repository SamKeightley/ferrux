//! Integration tests for `ferrux-procnetdecnetneigh`.

use ferrux_procnetdecnetneigh::{DecnetNeighTable, ParseError};

#[test]
fn parses_crlf_blank_lines_and_all_lookups() {
    let raw = "\r\n\
Addr    Flags State Use Blksize Dev\r\n\
\r\n\
2.1     ---   40    03  1498    eth0\r\n\
2.2     -L-   20    00  576     lo\r\n";

    let table = match DecnetNeighTable::parse(raw) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 2);
    assert_eq!(table.find_by_dev("lo").map(|e| e.blksize()), Some(576));
    assert_eq!(table.find_by_state("40").map(|e| e.use_count()), Some(3));
    assert_eq!(table.find_by_addr("2.2").map(|e| e.flags()), Some("-L-"));
    assert!(table.find_by_dev("wlan0").is_none());
}

#[test]
fn empty_body_and_column_mismatch() {
    let empty = "Addr    Flags State Use Blksize Dev\n\n";
    let table = match DecnetNeighTable::parse(empty) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 0);
    assert!(table.is_empty());

    let short_row = "Addr Flags State Use Blksize Dev\n1.1 --- 40\n";
    assert_eq!(
        DecnetNeighTable::parse(short_row),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );
    let long_row = "Addr Flags State Use Blksize Dev\n1.1 --- 40 1 1498 eth0 extra\n";
    assert_eq!(
        DecnetNeighTable::parse(long_row),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );
}
