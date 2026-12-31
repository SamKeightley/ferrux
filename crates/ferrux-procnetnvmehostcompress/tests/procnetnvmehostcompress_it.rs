use ferrux_procnetnvmehostcompress::{MAX_ENTRIES, parse_host_compress_table};
use ferrux_types::Errno;

#[test]
fn empty_and_blank_only_inputs_return_empty_table() {
    let empty = parse_host_compress_table("");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let blanks = parse_host_compress_table("\r\n   \n\t\r\n");
    assert!(matches!(blanks, Ok(t) if t.is_empty()));
}

#[test]
fn headerless_table_and_lookups() -> Result<(), Errno> {
    let data = "\
nqn.2014-08.org.nvmexpress:uuid:host-a 0 lz4 1 210 512 active
nqn.2014-08.org.nvmexpress:uuid:host-a 2 zstd 6 385 2048 active
nqn.2014-08.org.nvmexpress:uuid:host-b 2 none 0 100 0 disabled
";
    let table = parse_host_compress_table(data)?;
    assert_eq!(table.len(), 3);
    assert_eq!(
        table.count_by_hostnqn("nqn.2014-08.org.nvmexpress:uuid:host-a"),
        2
    );
    assert_eq!(
        table.count_by_hostnqn("nqn.2014-08.org.nvmexpress:uuid:host-b"),
        1
    );
    assert_eq!(table.count_by_hostnqn("nqn.missing"), 0);
    assert_eq!(table.count_by_ctrl_id(2), 2);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("disabled"), 1);
    assert_eq!(table.count_by_state("paused"), 0);

    let first_ctrl2 = table.find_by_ctrl_id(2);
    assert_eq!(first_ctrl2.map(|e| e.algo), Some("zstd"));
    assert_eq!(first_ctrl2.map(|e| e.level), Some(6));
    assert_eq!(first_ctrl2.map(|e| e.ratio_x100), Some(385));
    assert_eq!(first_ctrl2.map(|e| e.saved_mb), Some(2048));

    let first_disabled = table.find_by_state("disabled");
    assert_eq!(
        first_disabled.map(|e| e.hostnqn),
        Some("nqn.2014-08.org.nvmexpress:uuid:host-b")
    );
    assert_eq!(table.get(3), None);
    Ok(())
}

#[test]
fn rejects_wrong_column_counts_and_numeric_overflow() {
    let too_few = "nqn.h1 0 lz4 1 200 10\n";
    assert_eq!(parse_host_compress_table(too_few), Err(Errno::Einval));

    let too_many = "nqn.h1 0 lz4 1 200 10 active extra\n";
    assert_eq!(parse_host_compress_table(too_many), Err(Errno::Einval));

    let u16_overflow = "nqn.h1 65536 lz4 1 200 10 active\n";
    assert_eq!(parse_host_compress_table(u16_overflow), Err(Errno::Einval));

    let u32_overflow = "nqn.h1 0 lz4 1 4294967296 10 active\n";
    assert_eq!(parse_host_compress_table(u32_overflow), Err(Errno::Einval));

    let u64_overflow = "nqn.h1 0 lz4 1 200 18446744073709551616 active\n";
    assert_eq!(parse_host_compress_table(u64_overflow), Err(Errno::Einval));
}

#[test]
fn enforces_max_entries_capacity() {
    let mut buf = String::new();
    buf.push_str("HostNQN  Ctrl  Algo  Level  RatioX100  SavedMB  State\n");
    for i in 0..MAX_ENTRIES {
        buf.push_str(&format!("nqn.h{i} {i} lz4 1 200 {i} active\n"));
    }
    let exact = parse_host_compress_table(&buf);
    assert!(matches!(exact, Ok(t) if t.len() == MAX_ENTRIES));

    buf.push_str("nqn.overflow 64 lz4 1 200 64 active\n");
    assert_eq!(parse_host_compress_table(&buf), Err(Errno::Eoverflow));
}
