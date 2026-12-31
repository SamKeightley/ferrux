use ferrux_procnetax25::{Ax25Table, ParseError};

const SAMPLE: &str = "\
0000000000000001 ax0 W1AW-1 N0CALL-0 3 1 2 0 1/10 2/20 3/30 4/40 5/10 150 2 256 100 50 1001
0000000000000002 ax0 W1AW-1 K1ABC-2  3 0 0 0 0/10 0/20 0/30 0/40 0/10 100 4 256 200 75 1002
0000000000000003 ax1 K1ABC-2 N0CALL-0 0 0 0 0 0/10 0/20 0/30 0/40 0/10 200 2 128 300 25 1003
";

#[test]
fn parses_sample_supports_lookups_and_totals() {
    let parsed = Ax25Table::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 3);
        assert_eq!(table.total_sndq(), 600);
        assert_eq!(table.total_rcvq(), 150);
        assert_eq!(table.iter_by_dev("ax0").count(), 2);
        assert_eq!(table.iter_by_src_addr("W1AW-1").count(), 2);
        assert_eq!(table.iter_by_dest_addr("N0CALL-0").count(), 2);
        assert_eq!(table.find_by_inode(1002).map(|e| e.dest_addr), Some("K1ABC-2"));
        assert_eq!(table.find_by_dev("ax1").map(|e| e.paclen), Some(128));
        assert_eq!(table.find_by_inode(9999), None);
    }
}

#[test]
fn rejects_column_mismatch_and_bad_integer() {
    let short = "1 ax0 W1AW-1 N0CALL-0 3\n";
    assert_eq!(
        Ax25Table::parse(short),
        Err(ParseError::ColumnCountMismatch { line: 1 })
    );

    let bad_inode =
        "1 ax0 W1AW-1 N0CALL-0 3 1 2 0 1/10 2/20 3/30 4/40 5/10 150 2 256 0 0 abc\n";
    assert_eq!(
        Ax25Table::parse(bad_inode),
        Err(ParseError::InvalidInteger {
            line: 1,
            column: "inode",
        })
    );
}
