//! Integration tests for `ferrux-procnetnvmeportdgst`.

use ferrux_procnetnvmeportdgst::{NvmePortDgstEntry, NvmePortDgstTable, parse_line};
use ferrux_types::Errno;

const SAMPLE_WITH_HEADER: &str = "\
Port  TrType  HdrReq  DataReq  RxErr       State
1     tcp     1       true     0           live
2     rdma    0       false    12          degraded
3     fc      YES     off      5000000000  disabled
";

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let table = NvmePortDgstTable::parse(SAMPLE_WITH_HEADER).expect("valid table");
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let p1 = table.find_by_port_id(1).expect("port 1");
    assert_eq!(
        p1,
        NvmePortDgstEntry {
            port_id: 1,
            trtype: "tcp",
            hdr_digest_req: true,
            data_digest_req: true,
            rx_err_cnt: 0,
            state: "live",
        }
    );

    let rdma = table.find_by_trtype("RDMA").expect("rdma entry");
    assert_eq!(rdma.port_id, 2);
    assert!(!rdma.hdr_digest_req);
    assert!(!rdma.data_digest_req);
    assert_eq!(rdma.rx_err_cnt, 12);

    let disabled = table.find_by_state("DiSaBlEd").expect("disabled entry");
    assert_eq!(disabled.port_id, 3);
    assert!(disabled.hdr_digest_req);
    assert!(!disabled.data_digest_req);
    assert_eq!(disabled.rx_err_cnt, 5_000_000_000);

    assert!(table.find_by_port_id(99).is_none());
    assert!(table.find_by_trtype("loop").is_none());
    assert!(table.find_by_state("connecting").is_none());
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  10\ttcp  on  1  42  live  \r\n\r\n20 rdma no 0 0 degraded\r\n";
    let table = NvmePortDgstTable::parse(input).expect("valid headerless table");
    assert_eq!(table.count(), 2);

    let entries: Vec<_> = table.iter().collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries.first().copied(),
        Some(NvmePortDgstEntry {
            port_id: 10,
            trtype: "tcp",
            hdr_digest_req: true,
            data_digest_req: true,
            rx_err_cnt: 42,
            state: "live",
        })
    );
    assert_eq!(
        entries.get(1).copied(),
        Some(NvmePortDgstEntry {
            port_id: 20,
            trtype: "rdma",
            hdr_digest_req: false,
            data_digest_req: false,
            rx_err_cnt: 0,
            state: "degraded",
        })
    );
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = NvmePortDgstTable::parse("").expect("empty valid");
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.iter().count(), 0);

    let blanks = NvmePortDgstTable::parse("   \r\n\t\n").expect("blanks valid");
    assert!(blanks.is_empty());

    let header_only =
        NvmePortDgstTable::parse("port trtype hdrreq datareq rxerr state\n")
            .expect("header-only valid");
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let line = "42 tcp true false 7 live";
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
    assert_eq!(parse_line("1 tcp 1 1 0"), Err(Errno::Einval));
    // Too many columns
    assert_eq!(
        parse_line("1 tcp 1 1 0 live extra"),
        Err(Errno::Einval)
    );
    // Invalid numeric fields
    assert_eq!(parse_line("abc tcp 1 1 0 live"), Err(Errno::Einval));
    assert_eq!(parse_line("-1 tcp 1 1 0 live"), Err(Errno::Einval));
    assert_eq!(parse_line("65536 tcp 1 1 0 live"), Err(Errno::Einval));
    assert_eq!(parse_line("1 tcp 1 1 -5 live"), Err(Errno::Einval));
    assert_eq!(parse_line("1 tcp 1 1 +5 live"), Err(Errno::Einval));
    // Invalid boolean digest flags
    assert_eq!(parse_line("1 tcp maybe 1 0 live"), Err(Errno::Einval));
    assert_eq!(parse_line("1 tcp 1 2 0 live"), Err(Errno::Einval));
    // Empty or header passed to parse_line
    assert_eq!(parse_line("   "), Err(Errno::Einval));
    assert_eq!(
        parse_line("Port TrType HdrReq DataReq RxErr State"),
        Err(Errno::Einval)
    );
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
Port TrType HdrReq DataReq RxErr State
Port TrType HdrReq DataReq RxErr State
1 tcp 1 1 0 live
";
    assert_eq!(NvmePortDgstTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
1 tcp 1 1 0 live
Port TrType HdrReq DataReq RxErr State
";
    assert_eq!(NvmePortDgstTable::parse(misplaced), Err(Errno::Einval));

    let repeated_after_data = "\
Port TrType HdrReq DataReq RxErr State
1 tcp 1 1 0 live
port trtype hdrreq datareq rxerr state
";
    assert_eq!(
        NvmePortDgstTable::parse(repeated_after_data),
        Err(Errno::Einval)
    );
}
