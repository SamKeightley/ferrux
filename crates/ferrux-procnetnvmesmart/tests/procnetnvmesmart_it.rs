use ferrux_procnetnvmesmart::{NvmeSmartEntry, NvmeSmartTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
Ctrl  TempC  SparePct  UsedPct  MediaErrors  CritWarn
0     34     100       5        0            0
1     68     85        42       12           0x02
2     41     100       10       0            0x00
";
    let table = NvmeSmartTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeSmartEntry {
            ctrl_id: 0,
            temp_c: 34,
            spare_pct: 100,
            used_pct: 5,
            media_errors: 0,
            crit_warn: 0,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeSmartEntry {
            ctrl_id: 1,
            temp_c: 68,
            spare_pct: 85,
            used_pct: 42,
            media_errors: 12,
            crit_warn: 2,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeSmartEntry {
            ctrl_id: 2,
            temp_c: 41,
            spare_pct: 100,
            used_pct: 10,
            media_errors: 0,
            crit_warn: 0,
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table.find_by_ctrl_id(1).map(|e| e.media_errors),
        Some(12)
    );
    assert_eq!(table.find_by_ctrl_id(99), None);

    assert_eq!(table.find_by_temp_c(41).map(|e| e.ctrl_id), Some(2));
    assert_eq!(table.find_by_temp_c(99), None);

    assert_eq!(
        table.find_first_crit_warn().map(|e| (e.ctrl_id, e.crit_warn)),
        Some((1, 2))
    );
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\n0\t-5\t100\t1\t0\t0\r\n\r\n   3  55  90  25  1  4  \r\n";
    let table = NvmeSmartTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_temp_c(-5),
        Some(NvmeSmartEntry {
            ctrl_id: 0,
            temp_c: -5,
            spare_pct: 100,
            used_pct: 1,
            media_errors: 0,
            crit_warn: 0,
        })
    );
    assert_eq!(
        table.find_first_crit_warn(),
        Some(NvmeSmartEntry {
            ctrl_id: 3,
            temp_c: 55,
            spare_pct: 90,
            used_pct: 25,
            media_errors: 1,
            crit_warn: 4,
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeSmartTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_first_crit_warn(), None);

    let blanks = NvmeSmartTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        NvmeSmartTable::parse("Ctrl  TempC  SparePct  UsedPct  MediaErrors  CritWarn\r\n\n")
            .unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn rejects_malformed_rows_invalid_ints_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 34"), Err(Errno::Einval));
    assert_eq!(parse_line("0 34 100"), Err(Errno::Einval));
    assert_eq!(parse_line("0 34 100 5"), Err(Errno::Einval));
    assert_eq!(parse_line("0 34 100 5 0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 34 100 5 0 0 extra"), Err(Errno::Einval));
    assert_eq!(parse_line("abc 34 100 5 0 0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 hot 100 5 0 0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 34 256 5 0 0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 34 100 256 0 0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 34 100 5 -1 0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 34 100 5 0 0xZZ"), Err(Errno::Einval));

    let bad_table = "\
Ctrl  TempC  SparePct  UsedPct  MediaErrors  CritWarn
0 34 100 5 0 0
badrow 1
";
    assert_eq!(NvmeSmartTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Ctrl  TempC  SparePct  UsedPct  MediaErrors  CritWarn
Ctrl  TempC  SparePct  UsedPct  MediaErrors  CritWarn
0 34 100 5 0 0
";
    assert_eq!(NvmeSmartTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
0 34 100 5 0 0
Ctrl  TempC  SparePct  UsedPct  MediaErrors  CritWarn
";
    assert_eq!(NvmeSmartTable::parse(misplaced_header), Err(Errno::Einval));
}

#[test]
fn finds_no_crit_warn_when_all_zero() {
    let input = "0 30 100 0 0 0\n1 32 100 1 0 0x00\n";
    let table = NvmeSmartTable::parse(input).unwrap();
    assert_eq!(table.find_first_crit_warn(), None);
}
