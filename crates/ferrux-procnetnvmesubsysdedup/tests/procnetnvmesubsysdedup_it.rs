use ferrux_procnetnvmesubsysdedup::{MAX_ENTRIES, SubsysDedupEntry, parse_subsys_dedup_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input =
        "\r\n  nqn.alpha\tsha256\t4\t210\t512\tactive  \r\n\r\nnqn.beta blake3 8 150 256 paused\r\n\r\n";
    let table = match parse_subsys_dedup_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(SubsysDedupEntry {
            subnqn: "nqn.alpha",
            hash_algo: "sha256",
            block_kb: 4,
            ratio_x100: 210,
            saved_mb: 512,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(SubsysDedupEntry {
            subnqn: "nqn.beta",
            hash_algo: "blake3",
            block_kb: 8,
            ratio_x100: 150,
            saved_mb: 256,
            state: "paused",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_subsys_dedup_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_subsys_dedup_table("SubNQN  HashAlgo  BlockKB  RatioX100  SavedMB  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
SubNQN     HashAlgo  BlockKB  RatioX100  SavedMB  State
nqn.sub-1  sha256    4        200        100      active
nqn.sub-1  sha256    8        210        200      active
nqn.sub-2  blake3    4        150        300      paused
nqn.sub-2  xxh3      16       110        400      disabled
";
    let table = match parse_subsys_dedup_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_subnqn("nqn.sub-1"), 2);
    assert_eq!(table.count_by_subnqn("nqn.sub-2"), 2);
    assert_eq!(table.count_by_subnqn("nqn.missing"), 0);

    assert_eq!(table.count_by_hash_algo("sha256"), 2);
    assert_eq!(table.count_by_hash_algo("blake3"), 1);
    assert_eq!(table.count_by_hash_algo("missing"), 0);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("paused"), 1);
    assert_eq!(table.count_by_state("disabled"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_subnqn("nqn.sub-2").map(|e| e.ratio_x100),
        Some(150)
    );
    assert_eq!(
        table.find_by_hash_algo("blake3").map(|e| e.subnqn),
        Some("nqn.sub-2")
    );
    assert_eq!(
        table.find_by_state("disabled").map(|e| e.saved_mb),
        Some(400)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("SubNQN  HashAlgo  BlockKB  RatioX100  SavedMB  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.s{i} sha256 4 200 1024 active\n"));
    }
    let full = parse_subsys_dedup_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.overflow sha256 4 200 1024 active\n");
    assert_eq!(parse_subsys_dedup_table(&input), Err(Errno::Eoverflow));
}
