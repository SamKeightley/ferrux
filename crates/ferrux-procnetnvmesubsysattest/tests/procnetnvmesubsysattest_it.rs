use ferrux_procnetnvmesubsysattest::{MAX_ENTRIES, SubsysAttestEntry, parse_subsys_attest_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  nqn.2026-12.io.ferrux:s1\t5\t0\tspdm1.2\tsha384\tverified  \r\n\r\nnqn.2026-12.io.ferrux:s2 6 3 tls1.3 sha256 pending\r\n\r\n";
    let table = match parse_subsys_attest_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(SubsysAttestEntry {
            subnqn: "nqn.2026-12.io.ferrux:s1",
            ctrl_id: 5,
            slot_id: 0,
            proto: "spdm1.2",
            digest_alg: "sha384",
            state: "verified",
        })
    );
    assert_eq!(
        table.get(1),
        Some(SubsysAttestEntry {
            subnqn: "nqn.2026-12.io.ferrux:s2",
            ctrl_id: 6,
            slot_id: 3,
            proto: "tls1.3",
            digest_alg: "sha256",
            state: "pending",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_subsys_attest_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_subsys_attest_table("SubNQN  Ctrl  Slot  Proto  DigestAlg  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
SubNQN  Ctrl  Slot  Proto    DigestAlg  State
nqn.2026-12.io.ferrux:alpha  100  0  spdm1.2  sha384  verified
nqn.2026-12.io.ferrux:alpha  101  1  spdm1.2  sha384  verified
nqn.2026-12.io.ferrux:beta   100  2  tls1.3   sha256  pending
nqn.2026-12.io.ferrux:beta   102  3  spdm1.2  sha512  failed
";
    let table = match parse_subsys_attest_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_subnqn("nqn.2026-12.io.ferrux:alpha"), 2);
    assert_eq!(table.count_by_subnqn("nqn.2026-12.io.ferrux:beta"), 2);
    assert_eq!(table.count_by_subnqn("nqn.2026-12.io.ferrux:none"), 0);

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("verified"), 2);
    assert_eq!(table.count_by_state("pending"), 1);
    assert_eq!(table.count_by_state("failed"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_subnqn("nqn.2026-12.io.ferrux:beta").map(|e| e.proto),
        Some("tls1.3")
    );
    assert_eq!(
        table.find_by_ctrl_id(100).map(|e| e.subnqn),
        Some("nqn.2026-12.io.ferrux:alpha")
    );
    assert_eq!(
        table.find_by_state("failed").map(|e| e.digest_alg),
        Some("sha512")
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("SubNQN  Ctrl  Slot  Proto  DigestAlg  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.test:s{i} {i} 0 spdm1.2 sha384 verified\n"));
    }
    let full = parse_subsys_attest_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.test:overflow 99 0 spdm1.2 sha384 verified\n");
    assert_eq!(parse_subsys_attest_table(&input), Err(Errno::Eoverflow));
}
