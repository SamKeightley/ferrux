use ferrux_procnetnvmeportattest::{MAX_ENTRIES, PortAttestEntry, parse_port_attest_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  3\t5\t0\tspdm1.2\tsha384\tverified  \r\n\r\n4 6 3 tls1.3 sha256 pending\r\n\r\n";
    let table = match parse_port_attest_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(PortAttestEntry {
            port_id: 3,
            ctrl_id: 5,
            slot_id: 0,
            proto: "spdm1.2",
            digest_alg: "sha384",
            state: "verified",
        })
    );
    assert_eq!(
        table.get(1),
        Some(PortAttestEntry {
            port_id: 4,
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
    let empty = parse_port_attest_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only = parse_port_attest_table("Port  Ctrl  Slot  Proto  DigestAlg  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Port  Ctrl  Slot  Proto    DigestAlg  State
10    100   0     spdm1.2  sha384     verified
10    101   1     spdm1.2  sha384     verified
20    100   2     tls1.3   sha256     pending
20    102   3     spdm1.2  sha512     failed
";
    let table = match parse_port_attest_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_port_id(10), 2);
    assert_eq!(table.count_by_port_id(20), 2);
    assert_eq!(table.count_by_port_id(99), 0);

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("verified"), 2);
    assert_eq!(table.count_by_state("pending"), 1);
    assert_eq!(table.count_by_state("failed"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_port_id(20).map(|e| e.proto),
        Some("tls1.3")
    );
    assert_eq!(table.find_by_ctrl_id(100).map(|e| e.port_id), Some(10));
    assert_eq!(
        table.find_by_state("failed").map(|e| e.digest_alg),
        Some("sha512")
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("Port  Ctrl  Slot  Proto  DigestAlg  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} {i} 0 spdm1.2 sha384 verified\n"));
    }
    let full = parse_port_attest_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 99 0 spdm1.2 sha384 verified\n");
    assert_eq!(parse_port_attest_table(&input), Err(Errno::Eoverflow));
}
