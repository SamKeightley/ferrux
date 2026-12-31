use ferrux_procnetnvmesanitize::{NvmeSanitizeEntry, NvmeSanitizeTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
Ctrl  Status       Progress  Action        EstOverwrite  EstBlock
0     completed    65535     crypto_erase  180           60
1     in_progress  32768     block_erase   240           90
2     failed       1200      overwrite     300           120
";
    let table = NvmeSanitizeTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeSanitizeEntry {
            ctrl_id: 0,
            status: "completed",
            progress: 65535,
            action: "crypto_erase",
            est_overwrite_sec: 180,
            est_block_sec: 60,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeSanitizeEntry {
            ctrl_id: 1,
            status: "in_progress",
            progress: 32768,
            action: "block_erase",
            est_overwrite_sec: 240,
            est_block_sec: 90,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeSanitizeEntry {
            ctrl_id: 2,
            status: "failed",
            progress: 1200,
            action: "overwrite",
            est_overwrite_sec: 300,
            est_block_sec: 120,
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table.find_by_ctrl_id(1).map(|e| e.progress),
        Some(32768)
    );
    assert_eq!(table.find_by_ctrl_id(99), None);

    assert_eq!(
        table.find_by_status("failed").map(|e| e.est_overwrite_sec),
        Some(300)
    );
    assert_eq!(table.find_by_status("never_sanitized"), None);

    assert_eq!(
        table.find_by_action("crypto_erase").map(|e| e.est_block_sec),
        Some(60)
    );
    assert_eq!(table.find_by_action("exit_failure"), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\n0\tcompleted\t65535\tblock_erase\t100\t50\r\n\r\n   3  in_progress  1000  overwrite  500  200  \r\n";
    let table = NvmeSanitizeTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_ctrl_id(0),
        Some(NvmeSanitizeEntry {
            ctrl_id: 0,
            status: "completed",
            progress: 65535,
            action: "block_erase",
            est_overwrite_sec: 100,
            est_block_sec: 50,
        })
    );
    assert_eq!(
        table.find_by_action("overwrite"),
        Some(NvmeSanitizeEntry {
            ctrl_id: 3,
            status: "in_progress",
            progress: 1000,
            action: "overwrite",
            est_overwrite_sec: 500,
            est_block_sec: 200,
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeSanitizeTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_ctrl_id(0), None);

    let blanks = NvmeSanitizeTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        NvmeSanitizeTable::parse("Ctrl  Status  Progress  Action  EstOverwrite  EstBlock\r\n\n")
            .unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "0 completed 65535 crypto_erase 180 60";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.status, "completed");
    assert_eq!(entry.action, "crypto_erase");
    assert_eq!(entry.status.as_ptr(), input.get(2..).unwrap().as_ptr());
    assert_eq!(entry.action.as_ptr(), input.get(18..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_invalid_ints_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 completed"), Err(Errno::Einval));
    assert_eq!(parse_line("0 completed 65535"), Err(Errno::Einval));
    assert_eq!(parse_line("0 completed 65535 crypto_erase"), Err(Errno::Einval));
    assert_eq!(
        parse_line("0 completed 65535 crypto_erase 180"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("0 completed 65535 crypto_erase 180 60 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("abc completed 65535 crypto_erase 180 60"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("0 completed 65536 crypto_erase 180 60"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("0 completed 65535 crypto_erase -1 60"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("0 completed 65535 crypto_erase 180 bad"),
        Err(Errno::Einval)
    );

    let bad_table = "\
Ctrl  Status  Progress  Action  EstOverwrite  EstBlock
0 completed 65535 crypto_erase 180 60
badrow failed
";
    assert_eq!(NvmeSanitizeTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Ctrl  Status  Progress  Action  EstOverwrite  EstBlock
Ctrl  Status  Progress  Action  EstOverwrite  EstBlock
0 completed 65535 crypto_erase 180 60
";
    assert_eq!(NvmeSanitizeTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
0 completed 65535 crypto_erase 180 60
Ctrl  Status  Progress  Action  EstOverwrite  EstBlock
";
    assert_eq!(
        NvmeSanitizeTable::parse(misplaced_header),
        Err(Errno::Einval)
    );
}
