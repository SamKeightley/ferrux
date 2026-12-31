//! Integration tests for `ferrux-procnetnvmesubsysq`.

use ferrux_procnetnvmesubsysq::{NvmeSubsysQEntry, NvmeSubsysQTable, parse_line};
use ferrux_types::Errno;

const SAMPLE_WITH_HEADER: &str = "\
SubNQN                                IoPolicy     IoQueues  MaxDepth  SqSize  State
nqn.2014-08.org.nvmexpress:nvme:sub1  round-robin  16        128       64      live
nqn.2014-08.org.nvmexpress:nvme:sub2  numa         8         256       128     degraded
nqn.2014-08.org.nvmexpress:nvme:sub3  queue-depth  4         64        32      disabled
";

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let table = NvmeSubsysQTable::parse(SAMPLE_WITH_HEADER).expect("valid table");
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let s1 = table
        .find_by_subnqn("NQN.2014-08.ORG.NVMEXPRESS:NVME:SUB1")
        .expect("sub1");
    assert_eq!(
        s1,
        NvmeSubsysQEntry {
            subnqn: "nqn.2014-08.org.nvmexpress:nvme:sub1",
            iopolicy: "round-robin",
            io_queues: 16,
            max_depth: 128,
            sq_size: 64,
            state: "live",
        }
    );

    let numa = table.find_by_iopolicy("NUMA").expect("numa entry");
    assert_eq!(numa.subnqn, "nqn.2014-08.org.nvmexpress:nvme:sub2");
    assert_eq!(numa.io_queues, 8);
    assert_eq!(numa.max_depth, 256);
    assert_eq!(numa.sq_size, 128);

    let disabled = table.find_by_state("DiSaBlEd").expect("disabled entry");
    assert_eq!(disabled.subnqn, "nqn.2014-08.org.nvmexpress:nvme:sub3");
    assert_eq!(disabled.iopolicy, "queue-depth");

    assert!(table.find_by_subnqn("nqn.missing").is_none());
    assert!(table.find_by_iopolicy("static").is_none());
    assert!(table.find_by_state("connecting").is_none());
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  nqn.sub.a\tnuma  16  128  64  live  \r\n\r\nnqn.sub.b round-robin 8 64 32 degraded\r\n";
    let table = NvmeSubsysQTable::parse(input).expect("valid headerless table");
    assert_eq!(table.count(), 2);

    let entries: Vec<_> = table.iter().collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries.first().copied(),
        Some(NvmeSubsysQEntry {
            subnqn: "nqn.sub.a",
            iopolicy: "numa",
            io_queues: 16,
            max_depth: 128,
            sq_size: 64,
            state: "live",
        })
    );
    assert_eq!(
        entries.get(1).copied(),
        Some(NvmeSubsysQEntry {
            subnqn: "nqn.sub.b",
            iopolicy: "round-robin",
            io_queues: 8,
            max_depth: 64,
            sq_size: 32,
            state: "degraded",
        })
    );
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = NvmeSubsysQTable::parse("").expect("empty valid");
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.iter().count(), 0);

    let blanks = NvmeSubsysQTable::parse("   \r\n\t\n").expect("blanks valid");
    assert!(blanks.is_empty());

    let header_only =
        NvmeSubsysQTable::parse("subnqn iopolicy ioqueues maxdepth sqsize state\n")
            .expect("header-only valid");
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let line = "nqn.sub.42 round-robin 16 128 64 live";
    let entry = parse_line(line).expect("valid line");

    let base = line.as_ptr() as usize;
    let end = base + line.len();

    let n_ptr = entry.subnqn.as_ptr() as usize;
    let p_ptr = entry.iopolicy.as_ptr() as usize;
    let s_ptr = entry.state.as_ptr() as usize;
    assert!(n_ptr >= base && n_ptr + entry.subnqn.len() <= end);
    assert!(p_ptr >= base && p_ptr + entry.iopolicy.len() <= end);
    assert!(s_ptr >= base && s_ptr + entry.state.len() <= end);
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    // Too few columns
    assert_eq!(parse_line("nqn.sub.a numa 16 128 64"), Err(Errno::Einval));
    // Too many columns
    assert_eq!(
        parse_line("nqn.sub.a numa 16 128 64 live extra"),
        Err(Errno::Einval)
    );
    // Invalid numeric fields
    assert_eq!(
        parse_line("nqn.sub.a numa abc 128 64 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.sub.a numa -1 128 64 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.sub.a numa 65536 128 64 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.sub.a numa 16 +128 64 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.sub.a numa 16 128 70000 live"),
        Err(Errno::Einval)
    );
    // Empty or header passed to parse_line
    assert_eq!(parse_line("   "), Err(Errno::Einval));
    assert_eq!(
        parse_line("SubNQN IoPolicy IoQueues MaxDepth SqSize State"),
        Err(Errno::Einval)
    );
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
SubNQN IoPolicy IoQueues MaxDepth SqSize State
SubNQN IoPolicy IoQueues MaxDepth SqSize State
nqn.sub.a numa 16 128 64 live
";
    assert_eq!(NvmeSubsysQTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
nqn.sub.a numa 16 128 64 live
SubNQN IoPolicy IoQueues MaxDepth SqSize State
";
    assert_eq!(NvmeSubsysQTable::parse(misplaced), Err(Errno::Einval));

    let repeated_after_data = "\
SubNQN IoPolicy IoQueues MaxDepth SqSize State
nqn.sub.a numa 16 128 64 live
subnqn iopolicy ioqueues maxdepth sqsize state
";
    assert_eq!(
        NvmeSubsysQTable::parse(repeated_after_data),
        Err(Errno::Einval)
    );
}
