use ferrux_procnetnvmesubsyscompress::{MAX_ENTRIES, parse_subsys_compress_table};
use ferrux_types::Errno;

#[test]
fn empty_and_blank_only_inputs_return_empty_table() {
    let empty = parse_subsys_compress_table("");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let blanks = parse_subsys_compress_table("\r\n   \n\t\r\n");
    assert!(matches!(blanks, Ok(t) if t.is_empty()));
}

#[test]
fn headerless_table_and_lookups() -> Result<(), Errno> {
    let data = "\
nqn.2014-08.org.nvmexpress:subsys:a lz4 1 210 512 active
nqn.2014-08.org.nvmexpress:subsys:a zstd 6 385 2048 active
nqn.2014-08.org.nvmexpress:subsys:b none 0 100 0 disabled
";
    let table = parse_subsys_compress_table(data)?;
    assert_eq!(table.len(), 3);
    assert_eq!(
        table.count_by_subnqn("nqn.2014-08.org.nvmexpress:subsys:a"),
        2
    );
    assert_eq!(
        table.count_by_subnqn("nqn.2014-08.org.nvmexpress:subsys:b"),
        1
    );
    assert_eq!(table.count_by_subnqn("nqn.missing"), 0);
    assert_eq!(table.count_by_algo("lz4"), 1);
    assert_eq!(table.count_by_algo("zstd"), 1);
    assert_eq!(table.count_by_algo("brotli"), 0);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("disabled"), 1);
    assert_eq!(table.count_by_state("paused"), 0);

    let first_zstd = table.find_by_algo("zstd");
    assert_eq!(first_zstd.map(|e| e.level), Some(6));
    assert_eq!(first_zstd.map(|e| e.ratio_x100), Some(385));
    assert_eq!(first_zstd.map(|e| e.saved_mb), Some(2048));

    let first_disabled = table.find_by_state("disabled");
    assert_eq!(
        first_disabled.map(|e| e.subnqn),
        Some("nqn.2014-08.org.nvmexpress:subsys:b")
    );
    assert_eq!(table.find_by_algo("none").map(|e| e.saved_mb), Some(0));
    assert_eq!(table.get(3), None);
    Ok(())
}

#[test]
fn rejects_wrong_column_counts_and_numeric_overflow() {
    let too_few = "nqn.s1 lz4 1 200 10\n";
    assert_eq!(parse_subsys_compress_table(too_few), Err(Errno::Einval));

    let too_many = "nqn.s1 lz4 1 200 10 active extra\n";
    assert_eq!(parse_subsys_compress_table(too_many), Err(Errno::Einval));

    let level_overflow = "nqn.s1 lz4 4294967296 200 10 active\n";
    assert_eq!(
        parse_subsys_compress_table(level_overflow),
        Err(Errno::Einval)
    );

    let ratio_overflow = "nqn.s1 lz4 1 4294967296 10 active\n";
    assert_eq!(
        parse_subsys_compress_table(ratio_overflow),
        Err(Errno::Einval)
    );

    let u64_overflow = "nqn.s1 lz4 1 200 18446744073709551616 active\n";
    assert_eq!(parse_subsys_compress_table(u64_overflow), Err(Errno::Einval));
}

#[test]
fn enforces_max_entries_capacity() {
    let mut buf = String::new();
    buf.push_str("SubNQN  Algo  Level  RatioX100  SavedMB  State\n");
    for i in 0..MAX_ENTRIES {
        buf.push_str(&format!("nqn.s{i} lz4 1 200 {i} active\n"));
    }
    let exact = parse_subsys_compress_table(&buf);
    assert!(matches!(exact, Ok(t) if t.len() == MAX_ENTRIES));

    buf.push_str("nqn.overflow lz4 1 200 64 active\n");
    assert_eq!(parse_subsys_compress_table(&buf), Err(Errno::Eoverflow));
}
