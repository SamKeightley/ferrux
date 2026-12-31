//! Integration tests for `ferrux-procnetnvmeportkato`.

use ferrux_procnetnvmeportkato::{NvmePortKatoEntry, NvmePortKatoTable, parse_line};
use ferrux_types::Errno;

const SAMPLE_WITH_HEADER: &str = "\
Port  TrType  MinKatoMs  MaxKatoMs  GraceMs  State
1     tcp     5000       120000     3000     live
2     rdma    2000       60000      1500     degraded
3     fc      10000      180000     5000     disabled
";

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let table = NvmePortKatoTable::parse(SAMPLE_WITH_HEADER).expect("valid table");
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let p1 = table.find_by_port_id(1).expect("port 1");
    assert_eq!(
        p1,
        NvmePortKatoEntry {
            port_id: 1,
            trtype: "tcp",
            min_kato_ms: 5000,
            max_kato_ms: 120_000,
            grace_ms: 3000,
            state: "live",
        }
    );

    let rdma = table.find_by_trtype("RDMA").expect("rdma entry");
    assert_eq!(rdma.port_id, 2);
    assert_eq!(rdma.min_kato_ms, 2000);
    assert_eq!(rdma.max_kato_ms, 60_000);
    assert_eq!(rdma.grace_ms, 1500);

    let disabled = table.find_by_state("DiSaBlEd").expect("disabled entry");
    assert_eq!(disabled.port_id, 3);
    assert_eq!(disabled.trtype, "fc");

    assert!(table.find_by_port_id(99).is_none());
    assert!(table.find_by_trtype("loop").is_none());
    assert!(table.find_by_state("connecting").is_none());
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  10\ttcp  1000  30000  500  live  \r\n\r\n20 rdma 4000 4000 0 degraded\r\n";
    let table = NvmePortKatoTable::parse(input).expect("valid headerless table");
    assert_eq!(table.count(), 2);

    let entries: Vec<_> = table.iter().collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries.first().copied(),
        Some(NvmePortKatoEntry {
            port_id: 10,
            trtype: "tcp",
            min_kato_ms: 1000,
            max_kato_ms: 30_000,
            grace_ms: 500,
            state: "live",
        })
    );
    assert_eq!(
        entries.get(1).copied(),
        Some(NvmePortKatoEntry {
            port_id: 20,
            trtype: "rdma",
            min_kato_ms: 4000,
            max_kato_ms: 4000,
            grace_ms: 0,
            state: "degraded",
        })
    );
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = NvmePortKatoTable::parse("").expect("empty valid");
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.iter().count(), 0);

    let blanks = NvmePortKatoTable::parse("   \r\n\t\n").expect("blanks valid");
    assert!(blanks.is_empty());

    let header_only =
        NvmePortKatoTable::parse("port trtype minkatoms maxkatoms gracems state\n")
            .expect("header-only valid");
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let line = "42 tcp 5000 120000 3000 live";
    let entry = parse_line(line).expect("valid line");

    let base = line.as_ptr() as usize;
    let end = base + line.len();

    let tr_ptr = entry.trtype.as_ptr() as usize;
    let st_ptr = entry.state.as_ptr() as usize;
    assert!(tr_ptr >= base && tr_ptr + entry.trtype.len() <= end);
    assert!(st_ptr >= base && st_ptr + entry.state.len() <= end);
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    // Too few columns
    assert_eq!(parse_line("1 tcp 5000 120000 3000"), Err(Errno::Einval));
    // Too many columns
    assert_eq!(
        parse_line("1 tcp 5000 120000 3000 live extra"),
        Err(Errno::Einval)
    );
    // Invalid port_id (non-numeric, negative, overflow u16)
    assert_eq!(
        parse_line("abc tcp 5000 120000 3000 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("-1 tcp 5000 120000 3000 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("65536 tcp 5000 120000 3000 live"),
        Err(Errno::Einval)
    );
    // Invalid numeric timers
    assert_eq!(
        parse_line("1 tcp +5000 120000 3000 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 tcp 5000 4294967296 3000 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 tcp 5000 120000 bad live"),
        Err(Errno::Einval)
    );
    // min_kato_ms > max_kato_ms
    assert_eq!(
        parse_line("1 tcp 10000 5000 1000 live"),
        Err(Errno::Einval)
    );
    // Empty or header passed to parse_line
    assert_eq!(parse_line("   "), Err(Errno::Einval));
    assert_eq!(
        parse_line("Port TrType MinKatoMs MaxKatoMs GraceMs State"),
        Err(Errno::Einval)
    );
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
Port TrType MinKatoMs MaxKatoMs GraceMs State
Port TrType MinKatoMs MaxKatoMs GraceMs State
1 tcp 5000 120000 3000 live
";
    assert_eq!(NvmePortKatoTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
1 tcp 5000 120000 3000 live
Port TrType MinKatoMs MaxKatoMs GraceMs State
";
    assert_eq!(NvmePortKatoTable::parse(misplaced), Err(Errno::Einval));

    let repeated_after_data = "\
Port TrType MinKatoMs MaxKatoMs GraceMs State
1 tcp 5000 120000 3000 live
port trtype minkatoms maxkatoms gracems state
";
    assert_eq!(
        NvmePortKatoTable::parse(repeated_after_data),
        Err(Errno::Einval)
    );
}
