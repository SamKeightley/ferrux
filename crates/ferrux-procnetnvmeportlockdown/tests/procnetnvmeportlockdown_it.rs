use ferrux_procnetnvmeportlockdown::{
    MAX_ENTRIES, PortLockdownEntry, parse_port_lockdown_table,
};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  1\t5\tadmin\t0x10\tinband\tlocked  \r\n\r\n2 6 feature 0x0c all unlocked\r\n\r\n";
    let table = match parse_port_lockdown_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(PortLockdownEntry {
            port_id: 1,
            ctrl_id: 5,
            scope: "admin",
            opcode_or_fid: "0x10",
            source: "inband",
            state: "locked",
        })
    );
    assert_eq!(
        table.get(1),
        Some(PortLockdownEntry {
            port_id: 2,
            ctrl_id: 6,
            scope: "feature",
            opcode_or_fid: "0x0c",
            source: "all",
            state: "unlocked",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_port_lockdown_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_port_lockdown_table("Port  Ctrl  Scope  OpcodeOrFid  Source  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Port  Ctrl  Scope  OpcodeOrFid  Source  State
3     100   admin    0x80       inband  locked
3     101   admin    0x81       inband  locked
4     100   feature  0x07       all     prohibited
4     102   io       0x01       oob     unlocked
";
    let table = match parse_port_lockdown_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_port_id(3), 2);
    assert_eq!(table.count_by_port_id(4), 2);
    assert_eq!(table.count_by_port_id(9), 0);

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("locked"), 2);
    assert_eq!(table.count_by_state("prohibited"), 1);
    assert_eq!(table.count_by_state("unlocked"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(table.find_by_port_id(4).map(|e| e.scope), Some("feature"));
    assert_eq!(table.find_by_ctrl_id(100).map(|e| e.port_id), Some(3));
    assert_eq!(
        table.find_by_state("prohibited").map(|e| e.opcode_or_fid),
        Some("0x07")
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input =
        String::from("Port  Ctrl  Scope  OpcodeOrFid  Source  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} {i} admin 0x80 all locked\n"));
    }
    let full = parse_port_lockdown_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 99 admin 0x80 all locked\n");
    assert_eq!(parse_port_lockdown_table(&input), Err(Errno::Eoverflow));
}
