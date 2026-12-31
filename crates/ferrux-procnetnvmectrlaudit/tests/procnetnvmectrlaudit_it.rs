use ferrux_procnetnvmectrlaudit::{CtrlAuditEntry, MAX_ENTRIES, parse_ctrl_audit_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  5\t0x00ff\t2\t2048\t10001\tactive  \r\n\r\n6 0x0001 0 512 10002 paused\r\n\r\n";
    let table = match parse_ctrl_audit_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(CtrlAuditEntry {
            ctrl_id: 5,
            event_mask: "0x00ff",
            drop_count: 2,
            ring_depth: 2048,
            last_seq: 10001,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(CtrlAuditEntry {
            ctrl_id: 6,
            event_mask: "0x0001",
            drop_count: 0,
            ring_depth: 512,
            last_seq: 10002,
            state: "paused",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_ctrl_audit_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_ctrl_audit_table("Ctrl  EventMask  DropCount  RingDepth  LastSeq  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Ctrl  EventMask  DropCount  RingDepth  LastSeq  State
100   0x00ff     0          1024       10       active
100   0x003f     1          1024       11       active
101   0x00ff     5          512        12       paused
102   0x0001     20         256        13       dropped
";
    let table = match parse_ctrl_audit_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_event_mask("0x00ff"), 2);
    assert_eq!(table.count_by_event_mask("0x003f"), 1);
    assert_eq!(table.count_by_event_mask("0xffff"), 0);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("paused"), 1);
    assert_eq!(table.count_by_state("dropped"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_ctrl_id(101).map(|e| e.event_mask),
        Some("0x00ff")
    );
    assert_eq!(
        table.find_by_event_mask("0x00ff").map(|e| e.ctrl_id),
        Some(100)
    );
    assert_eq!(
        table.find_by_state("dropped").map(|e| e.drop_count),
        Some(20)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("Ctrl  EventMask  DropCount  RingDepth  LastSeq  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} 0x00ff {i} 1024 {i} active\n"));
    }
    let full = parse_ctrl_audit_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 0x00ff 0 1024 99 active\n");
    assert_eq!(parse_ctrl_audit_table(&input), Err(Errno::Eoverflow));
}
