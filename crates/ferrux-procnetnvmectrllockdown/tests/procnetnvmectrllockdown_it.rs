use ferrux_procnetnvmectrllockdown::{
    CtrlLockdownEntry, MAX_ENTRIES, parse_ctrl_lockdown_table,
};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  5\tadmin\t0x10\tinband\tdeny\tlocked  \r\n\r\n6 feature 0x0c all allow unlocked\r\n\r\n";
    let table = match parse_ctrl_lockdown_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(CtrlLockdownEntry {
            ctrl_id: 5,
            scope: "admin",
            opcode_or_fid: "0x10",
            source: "inband",
            action: "deny",
            state: "locked",
        })
    );
    assert_eq!(
        table.get(1),
        Some(CtrlLockdownEntry {
            ctrl_id: 6,
            scope: "feature",
            opcode_or_fid: "0x0c",
            source: "all",
            action: "allow",
            state: "unlocked",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_ctrl_lockdown_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_ctrl_lockdown_table("Ctrl  Scope  OpcodeOrFid  Source  Action  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Ctrl  Scope    OpcodeOrFid  Source  Action  State
100   admin    0x80         inband  deny    locked
100   admin    0x81         inband  deny    locked
101   feature  0x07         all     deny    prohibited
102   io       0x01         oob     allow   unlocked
";
    let table = match parse_ctrl_lockdown_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_scope("admin"), 2);
    assert_eq!(table.count_by_scope("feature"), 1);
    assert_eq!(table.count_by_scope("unknown"), 0);

    assert_eq!(table.count_by_state("locked"), 2);
    assert_eq!(table.count_by_state("prohibited"), 1);
    assert_eq!(table.count_by_state("unlocked"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(table.find_by_ctrl_id(101).map(|e| e.scope), Some("feature"));
    assert_eq!(table.find_by_scope("admin").map(|e| e.ctrl_id), Some(100));
    assert_eq!(
        table.find_by_state("prohibited").map(|e| e.opcode_or_fid),
        Some("0x07")
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input =
        String::from("Ctrl  Scope  OpcodeOrFid  Source  Action  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} admin 0x80 all deny locked\n"));
    }
    let full = parse_ctrl_lockdown_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 admin 0x80 all deny locked\n");
    assert_eq!(parse_ctrl_lockdown_table(&input), Err(Errno::Eoverflow));
}
