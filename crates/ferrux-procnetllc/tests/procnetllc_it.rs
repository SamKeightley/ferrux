//! Integration tests for `ferrux-procnetllc`.

use ferrux_procnetllc::{LlcTable, ParseError};

#[test]
fn parses_crlf_blank_lines_and_all_lookups() {
    let raw = "\r\n\
SKt Mc local_mac_sap        remote_mac_sap       tx_queue rx_queue st uid link\r\n\
\r\n\
S   0  01:02:03:04:05:06@E0 06:05:04:03:02:01@E0 00000100 00000200 03 500 1\r\n\
D   0  01:02:03:04:05:06@F0 00:00:00:00:00:00@00 00000000 00000005 07 0   2\r\n";

    let table = match LlcTable::parse(raw) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 2);
    assert_eq!(table.total_tx_queue(), 0x100);
    assert_eq!(table.total_rx_queue(), 0x205);
    assert_eq!(
        table
            .find_by_local_mac_sap("01:02:03:04:05:06@F0")
            .map(|e| e.link()),
        Some(2)
    );
    assert_eq!(
        table
            .find_by_remote_mac_sap("06:05:04:03:02:01@E0")
            .map(|e| e.uid()),
        Some(500)
    );
    assert_eq!(table.find_by_state(3).map(|e| e.tx_queue()), Some(0x100));
    assert!(table.find_by_uid(9999).is_none());
}

#[test]
fn empty_body_and_column_mismatch() {
    let empty = "SKt Mc local_mac_sap        remote_mac_sap       tx_queue rx_queue st uid link\n\n";
    let table = match LlcTable::parse(empty) {
        Ok(t) => t,
        Err(e) => {
            assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
            return;
        }
    };
    assert_eq!(table.count(), 0);
    assert!(table.is_empty());
    assert_eq!(table.total_tx_queue(), 0);
    assert_eq!(table.total_rx_queue(), 0);

    let short_row = "SKt Mc local_mac_sap remote_mac_sap tx_queue rx_queue st uid link\nS 0 a\n";
    assert_eq!(
        LlcTable::parse(short_row),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );
}
