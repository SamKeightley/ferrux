use ferrux_procnetnvmehostaudit::{HostAuditEntry, MAX_ENTRIES, parse_host_audit_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  nqn.2026-12.io.ferrux:h1\t5\t0x00ff\t2\t2048\tactive  \r\n\r\nnqn.2026-12.io.ferrux:h2 6 0x0001 0 512 paused\r\n\r\n";
    let table = match parse_host_audit_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(HostAuditEntry {
            hostnqn: "nqn.2026-12.io.ferrux:h1",
            ctrl_id: 5,
            event_mask: "0x00ff",
            drop_count: 2,
            ring_depth: 2048,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(HostAuditEntry {
            hostnqn: "nqn.2026-12.io.ferrux:h2",
            ctrl_id: 6,
            event_mask: "0x0001",
            drop_count: 0,
            ring_depth: 512,
            state: "paused",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_host_audit_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_host_audit_table("HostNQN  Ctrl  EventMask  DropCount  RingDepth  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
HostNQN  Ctrl  EventMask  DropCount  RingDepth  State
nqn.2026-12.io.ferrux:alpha  100  0x00ff  0   1024  active
nqn.2026-12.io.ferrux:alpha  101  0x003f  1   1024  active
nqn.2026-12.io.ferrux:beta   100  0x000f  5   512   paused
nqn.2026-12.io.ferrux:beta   102  0x0001  20  256   dropped
";
    let table = match parse_host_audit_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_hostnqn("nqn.2026-12.io.ferrux:alpha"), 2);
    assert_eq!(table.count_by_hostnqn("nqn.2026-12.io.ferrux:beta"), 2);
    assert_eq!(table.count_by_hostnqn("nqn.2026-12.io.ferrux:none"), 0);

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("paused"), 1);
    assert_eq!(table.count_by_state("dropped"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_hostnqn("nqn.2026-12.io.ferrux:beta").map(|e| e.event_mask),
        Some("0x000f")
    );
    assert_eq!(
        table.find_by_ctrl_id(100).map(|e| e.hostnqn),
        Some("nqn.2026-12.io.ferrux:alpha")
    );
    assert_eq!(
        table.find_by_state("dropped").map(|e| e.drop_count),
        Some(20)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("HostNQN  Ctrl  EventMask  DropCount  RingDepth  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.test:h{i} {i} 0x00ff {i} 1024 active\n"));
    }
    let full = parse_host_audit_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.test:overflow 99 0x00ff 0 1024 active\n");
    assert_eq!(parse_host_audit_table(&input), Err(Errno::Eoverflow));
}
