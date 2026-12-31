//! Integration tests for `ferrux-procnetnvmeportpdu`.

use ferrux_procnetnvmeportpdu::{NvmePortPduEntry, NvmePortPduTable, parse_line};
use ferrux_types::Errno;

const SAMPLE_WITH_HEADER: &str = "\
Port  TrType  InlineSize  MaxH2C  PDA  State
1     tcp     16384       131072  0    live
2     rdma    8192        65536   4    degraded
3     fc      4096        32768   64   disabled
";

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let table = NvmePortPduTable::parse(SAMPLE_WITH_HEADER).expect("valid table");
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let p1 = table.find_by_port_id(1).expect("port 1");
    assert_eq!(
        p1,
        NvmePortPduEntry {
            port_id: 1,
            trtype: "tcp",
            inline_data_size: 16_384,
            max_h2cdata: 131_072,
            pda_bytes: 0,
            state: "live",
        }
    );

    let rdma = table.find_by_trtype("RDMA").expect("rdma entry");
    assert_eq!(rdma.port_id, 2);
    assert_eq!(rdma.inline_data_size, 8192);
    assert_eq!(rdma.max_h2cdata, 65_536);
    assert_eq!(rdma.pda_bytes, 4);

    let disabled = table.find_by_state("DiSaBlEd").expect("disabled entry");
    assert_eq!(disabled.port_id, 3);
    assert_eq!(disabled.pda_bytes, 64);

    assert!(table.find_by_port_id(99).is_none());
    assert!(table.find_by_trtype("loop").is_none());
    assert!(table.find_by_state("connecting").is_none());
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  10\ttcp  16384  131072  8  live  \r\n\r\n20 tcp 4096 65536 0 degraded\r\n";
    let table = NvmePortPduTable::parse(input).expect("valid headerless table");
    assert_eq!(table.count(), 2);

    let entries: Vec<_> = table.iter().collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries.first().copied(),
        Some(NvmePortPduEntry {
            port_id: 10,
            trtype: "tcp",
            inline_data_size: 16_384,
            max_h2cdata: 131_072,
            pda_bytes: 8,
            state: "live",
        })
    );
    assert_eq!(
        entries.get(1).copied(),
        Some(NvmePortPduEntry {
            port_id: 20,
            trtype: "tcp",
            inline_data_size: 4096,
            max_h2cdata: 65_536,
            pda_bytes: 0,
            state: "degraded",
        })
    );
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = NvmePortPduTable::parse("").expect("empty valid");
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.iter().count(), 0);

    let blanks = NvmePortPduTable::parse("   \r\n\t\n").expect("blanks valid");
    assert!(blanks.is_empty());

    let header_only =
        NvmePortPduTable::parse("port trtype inlinesize maxh2c pda state\n")
            .expect("header-only valid");
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let line = "42 tcp 16384 131072 4 live";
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
    assert_eq!(parse_line("1 tcp 16384 131072 0"), Err(Errno::Einval));
    // Too many columns
    assert_eq!(
        parse_line("1 tcp 16384 131072 0 live extra"),
        Err(Errno::Einval)
    );
    // Invalid numeric fields / overflows
    assert_eq!(parse_line("abc tcp 16384 131072 0 live"), Err(Errno::Einval));
    assert_eq!(parse_line("-1 tcp 16384 131072 0 live"), Err(Errno::Einval));
    assert_eq!(
        parse_line("65536 tcp 16384 131072 0 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 tcp +16384 131072 0 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 tcp 16384 4294967296 0 live"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("1 tcp 16384 131072 256 live"), Err(Errno::Einval));
    // Empty or header passed to parse_line
    assert_eq!(parse_line("   "), Err(Errno::Einval));
    assert_eq!(
        parse_line("Port TrType InlineSize MaxH2C PDA State"),
        Err(Errno::Einval)
    );
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
Port TrType InlineSize MaxH2C PDA State
Port TrType InlineSize MaxH2C PDA State
1 tcp 16384 131072 0 live
";
    assert_eq!(NvmePortPduTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
1 tcp 16384 131072 0 live
Port TrType InlineSize MaxH2C PDA State
";
    assert_eq!(NvmePortPduTable::parse(misplaced), Err(Errno::Einval));

    let repeated_after_data = "\
Port TrType InlineSize MaxH2C PDA State
1 tcp 16384 131072 0 live
port trtype inlinesize maxh2c pda state
";
    assert_eq!(
        NvmePortPduTable::parse(repeated_after_data),
        Err(Errno::Einval)
    );
}
