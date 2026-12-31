//! Integration tests for `ferrux-procnetnvmehostaen`.

use ferrux_procnetnvmehostaen::{NvmeHostAenEntry, NvmeHostAenTable, parse_line};
use ferrux_types::Errno;

const SAMPLE_WITH_HEADER: &str = "\
HostNQN                                    Ctrl   Mask        Pending  Delivered   State
nqn.2014-08.org.nvmexpress:uuid:host-0001  nvme0  0x00000307  2        145         active
nqn.2014-08.org.nvmexpress:uuid:host-0002  nvme1  255         0        12          masked
nqn.2014-08.org.nvmexpress:uuid:host-0003  nvme2  0XFFFFFFFF  4        5000000000  throttled
";

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let table = NvmeHostAenTable::parse(SAMPLE_WITH_HEADER).expect("valid table");
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let h1 = table
        .find_by_hostnqn("NQN.2014-08.ORG.NVMEXPRESS:UUID:HOST-0001")
        .expect("host-0001");
    assert_eq!(
        h1,
        NvmeHostAenEntry {
            hostnqn: "nqn.2014-08.org.nvmexpress:uuid:host-0001",
            ctrl_id: "nvme0",
            event_mask: 0x0000_0307,
            pending_cnt: 2,
            delivered_cnt: 145,
            state: "active",
        }
    );

    let c1 = table.find_by_ctrl_id("NVME1").expect("nvme1");
    assert_eq!(c1.hostnqn, "nqn.2014-08.org.nvmexpress:uuid:host-0002");
    assert_eq!(c1.event_mask, 255);
    assert_eq!(c1.pending_cnt, 0);
    assert_eq!(c1.delivered_cnt, 12);

    let thr = table.find_by_state("ThRoTtLeD").expect("throttled entry");
    assert_eq!(thr.ctrl_id, "nvme2");
    assert_eq!(thr.event_mask, u32::MAX);
    assert_eq!(thr.delivered_cnt, 5_000_000_000);

    assert!(table.find_by_hostnqn("nqn.missing").is_none());
    assert!(table.find_by_ctrl_id("nvme99").is_none());
    assert!(table.find_by_state("disabled").is_none());
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input =
        "\r\n  nqn.host.a\tctrl-0  0x1f  1  99  active  \r\n\r\nnqn.host.b ctrl-1 0 0 0 masked\r\n";
    let table = NvmeHostAenTable::parse(input).expect("valid headerless table");
    assert_eq!(table.count(), 2);

    let entries: Vec<_> = table.iter().collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries.first().copied(),
        Some(NvmeHostAenEntry {
            hostnqn: "nqn.host.a",
            ctrl_id: "ctrl-0",
            event_mask: 0x1f,
            pending_cnt: 1,
            delivered_cnt: 99,
            state: "active",
        })
    );
    assert_eq!(
        entries.get(1).copied(),
        Some(NvmeHostAenEntry {
            hostnqn: "nqn.host.b",
            ctrl_id: "ctrl-1",
            event_mask: 0,
            pending_cnt: 0,
            delivered_cnt: 0,
            state: "masked",
        })
    );
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = NvmeHostAenTable::parse("").expect("empty valid");
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.iter().count(), 0);

    let blanks = NvmeHostAenTable::parse("   \r\n\t\n").expect("blanks valid");
    assert!(blanks.is_empty());

    let header_only =
        NvmeHostAenTable::parse("hostnqn ctrl mask pending delivered state\n")
            .expect("header-only valid");
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let line = "nqn.host.42 nvme42 0x0f 3 77 active";
    let entry = parse_line(line).expect("valid line");

    let base = line.as_ptr() as usize;
    let end = base + line.len();

    let h_ptr = entry.hostnqn.as_ptr() as usize;
    let c_ptr = entry.ctrl_id.as_ptr() as usize;
    let s_ptr = entry.state.as_ptr() as usize;
    assert!(h_ptr >= base && h_ptr + entry.hostnqn.len() <= end);
    assert!(c_ptr >= base && c_ptr + entry.ctrl_id.len() <= end);
    assert!(s_ptr >= base && s_ptr + entry.state.len() <= end);
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    // Too few columns
    assert_eq!(parse_line("nqn.host.a nvme0 0x1 0 0"), Err(Errno::Einval));
    // Too many columns
    assert_eq!(
        parse_line("nqn.host.a nvme0 0x1 0 0 active extra"),
        Err(Errno::Einval)
    );
    // Invalid event_mask (empty hex, non-hex, overflow, sign)
    assert_eq!(
        parse_line("nqn.host.a nvme0 0x 0 0 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.host.a nvme0 0xzz 0 0 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.host.a nvme0 0x100000000 0 0 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.host.a nvme0 +10 0 0 active"),
        Err(Errno::Einval)
    );
    // Invalid pending_cnt / delivered_cnt
    assert_eq!(
        parse_line("nqn.host.a nvme0 10 65536 0 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.host.a nvme0 10 0 -1 active"),
        Err(Errno::Einval)
    );
    // Empty or header passed to parse_line
    assert_eq!(parse_line("   "), Err(Errno::Einval));
    assert_eq!(
        parse_line("HostNQN Ctrl Mask Pending Delivered State"),
        Err(Errno::Einval)
    );
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
HostNQN Ctrl Mask Pending Delivered State
HostNQN Ctrl Mask Pending Delivered State
nqn.host.a nvme0 0x1 0 0 active
";
    assert_eq!(NvmeHostAenTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
nqn.host.a nvme0 0x1 0 0 active
HostNQN Ctrl Mask Pending Delivered State
";
    assert_eq!(NvmeHostAenTable::parse(misplaced), Err(Errno::Einval));

    let repeated_after_data = "\
HostNQN Ctrl Mask Pending Delivered State
nqn.host.a nvme0 0x1 0 0 active
hostnqn ctrl mask pending delivered state
";
    assert_eq!(
        NvmeHostAenTable::parse(repeated_after_data),
        Err(Errno::Einval)
    );
}
