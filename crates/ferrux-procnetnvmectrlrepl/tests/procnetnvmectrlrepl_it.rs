use ferrux_procnetnvmectrlrepl::{MAX_ENTRIES, parse_ctrl_repl_table};
use ferrux_types::Errno;

#[test]
fn empty_and_blank_only_inputs_return_empty_table() {
    let empty = parse_ctrl_repl_table("");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let blanks = parse_ctrl_repl_table("\r\n   \n\t\r\n");
    assert!(matches!(blanks, Ok(t) if t.is_empty()));
}

#[test]
fn headerless_table_and_lookups() -> Result<(), Errno> {
    let data = "\
0 ap-east 30 64 active
2 us-east 120 256 active
2 eu-west 600 1024 paused
";
    let table = parse_ctrl_repl_table(data)?;
    assert_eq!(table.len(), 3);
    assert_eq!(table.count_by_ctrl_id(0), 1);
    assert_eq!(table.count_by_ctrl_id(2), 2);
    assert_eq!(table.count_by_ctrl_id(77), 0);
    assert_eq!(table.count_by_site("ap-east"), 1);
    assert_eq!(table.count_by_site("us-east"), 1);
    assert_eq!(table.count_by_site("unknown"), 0);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("paused"), 1);
    assert_eq!(table.count_by_state("catching_up"), 0);

    let first_ctrl2 = table.find_by_ctrl_id(2);
    assert_eq!(first_ctrl2.map(|e| e.site), Some("us-east"));
    assert_eq!(first_ctrl2.map(|e| e.rpo_sec), Some(120));
    assert_eq!(first_ctrl2.map(|e| e.backlog_mb), Some(256));

    let first_eu = table.find_by_site("eu-west");
    assert_eq!(first_eu.map(|e| e.state), Some("paused"));
    assert_eq!(table.get(3), None);
    Ok(())
}

#[test]
fn rejects_wrong_column_counts_and_numeric_overflow() {
    let too_few = "0 us-west 60 128\n";
    assert_eq!(parse_ctrl_repl_table(too_few), Err(Errno::Einval));

    let too_many = "0 us-west 60 128 active extra\n";
    assert_eq!(parse_ctrl_repl_table(too_many), Err(Errno::Einval));

    let ctrl_overflow = "65536 us-west 60 128 active\n";
    assert_eq!(parse_ctrl_repl_table(ctrl_overflow), Err(Errno::Einval));

    let rpo_overflow = "0 us-west 4294967296 128 active\n";
    assert_eq!(parse_ctrl_repl_table(rpo_overflow), Err(Errno::Einval));

    let u64_overflow = "0 us-west 60 18446744073709551616 active\n";
    assert_eq!(parse_ctrl_repl_table(u64_overflow), Err(Errno::Einval));
}

#[test]
fn enforces_max_entries_capacity() {
    let mut buf = String::new();
    buf.push_str("Ctrl  Site  RpoSec  BacklogMB  State\n");
    for i in 0..MAX_ENTRIES {
        buf.push_str(&format!("{i} us-west {i} {i} active\n"));
    }
    let exact = parse_ctrl_repl_table(&buf);
    assert!(matches!(exact, Ok(t) if t.len() == MAX_ENTRIES));

    buf.push_str("64 us-west 64 64 active\n");
    assert_eq!(parse_ctrl_repl_table(&buf), Err(Errno::Eoverflow));
}
