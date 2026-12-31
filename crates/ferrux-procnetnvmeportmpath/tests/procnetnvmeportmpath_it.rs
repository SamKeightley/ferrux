//! Integration tests for `ferrux-procnetnvmeportmpath`.

use ferrux_procnetnvmeportmpath::{NvmePortMpathEntry, NvmePortMpathTable, parse_line};
use ferrux_types::Errno;

const SAMPLE_WITH_HEADER: &str = "\
Port  AnaGrp  Weight  Active  Failed  State
1     100     128     4       0       optimized
2     200     64      2       1       non-optimized
3     300     0       0       3       inaccessible
";

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let table = NvmePortMpathTable::parse(SAMPLE_WITH_HEADER).expect("valid table");
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let p1 = table.find_by_port_id(1).expect("port 1");
    assert_eq!(
        p1,
        NvmePortMpathEntry {
            port_id: 1,
            ana_grpid: 100,
            weight: 128,
            active_paths: 4,
            failed_paths: 0,
            state: "optimized",
        }
    );

    let g200 = table.find_by_ana_grpid(200).expect("ana_grpid 200");
    assert_eq!(g200.port_id, 2);
    assert_eq!(g200.weight, 64);
    assert_eq!(g200.active_paths, 2);
    assert_eq!(g200.failed_paths, 1);

    let inacc = table
        .find_by_state("InAcCeSsIbLe")
        .expect("inaccessible entry");
    assert_eq!(inacc.port_id, 3);
    assert_eq!(inacc.failed_paths, 3);

    assert!(table.find_by_port_id(99).is_none());
    assert!(table.find_by_ana_grpid(999).is_none());
    assert!(table.find_by_state("persistent-loss").is_none());
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  10\t1000  256  8  0  optimized  \r\n\r\n20 70000 32 1 2 non-optimized\r\n";
    let table = NvmePortMpathTable::parse(input).expect("valid headerless table");
    assert_eq!(table.count(), 2);

    let entries: Vec<_> = table.iter().collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries.first().copied(),
        Some(NvmePortMpathEntry {
            port_id: 10,
            ana_grpid: 1000,
            weight: 256,
            active_paths: 8,
            failed_paths: 0,
            state: "optimized",
        })
    );
    assert_eq!(
        entries.get(1).copied(),
        Some(NvmePortMpathEntry {
            port_id: 20,
            ana_grpid: 70_000,
            weight: 32,
            active_paths: 1,
            failed_paths: 2,
            state: "non-optimized",
        })
    );
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = NvmePortMpathTable::parse("").expect("empty valid");
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.iter().count(), 0);

    let blanks = NvmePortMpathTable::parse("   \r\n\t\n").expect("blanks valid");
    assert!(blanks.is_empty());

    let header_only =
        NvmePortMpathTable::parse("port anagrp weight active failed state\n")
            .expect("header-only valid");
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let line = "42 100 128 4 0 optimized";
    let entry = parse_line(line).expect("valid line");

    let base = line.as_ptr() as usize;
    let end = base + line.len();

    let s_ptr = entry.state.as_ptr() as usize;
    assert!(s_ptr >= base && s_ptr + entry.state.len() <= end);
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    // Too few columns
    assert_eq!(parse_line("1 100 128 4 0"), Err(Errno::Einval));
    // Too many columns
    assert_eq!(
        parse_line("1 100 128 4 0 optimized extra"),
        Err(Errno::Einval)
    );
    // Invalid numeric fields / overflows
    assert_eq!(parse_line("abc 100 128 4 0 optimized"), Err(Errno::Einval));
    assert_eq!(parse_line("-1 100 128 4 0 optimized"), Err(Errno::Einval));
    assert_eq!(
        parse_line("65536 100 128 4 0 optimized"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 4294967296 128 4 0 optimized"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("1 100 +128 4 0 optimized"), Err(Errno::Einval));
    assert_eq!(
        parse_line("1 100 128 65536 0 optimized"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 100 128 4 bad optimized"),
        Err(Errno::Einval)
    );
    // Empty or header passed to parse_line
    assert_eq!(parse_line("   "), Err(Errno::Einval));
    assert_eq!(
        parse_line("Port AnaGrp Weight Active Failed State"),
        Err(Errno::Einval)
    );
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
Port AnaGrp Weight Active Failed State
Port AnaGrp Weight Active Failed State
1 100 128 4 0 optimized
";
    assert_eq!(NvmePortMpathTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
1 100 128 4 0 optimized
Port AnaGrp Weight Active Failed State
";
    assert_eq!(NvmePortMpathTable::parse(misplaced), Err(Errno::Einval));

    let repeated_after_data = "\
Port AnaGrp Weight Active Failed State
1 100 128 4 0 optimized
port anagrp weight active failed state
";
    assert_eq!(
        NvmePortMpathTable::parse(repeated_after_data),
        Err(Errno::Einval)
    );
}
