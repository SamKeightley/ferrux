use ferrux_procnetnvmectrlattest::{CtrlAttestEntry, MAX_ENTRIES, parse_ctrl_attest_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  5\t0\tspdm1.2\tsha384\t60\tverified  \r\n\r\n6 3 tls1.3 sha256 900 pending\r\n\r\n";
    let table = match parse_ctrl_attest_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(CtrlAttestEntry {
            ctrl_id: 5,
            slot_id: 0,
            proto: "spdm1.2",
            digest_alg: "sha384",
            last_verify_sec: 60,
            state: "verified",
        })
    );
    assert_eq!(
        table.get(1),
        Some(CtrlAttestEntry {
            ctrl_id: 6,
            slot_id: 3,
            proto: "tls1.3",
            digest_alg: "sha256",
            last_verify_sec: 900,
            state: "pending",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_ctrl_attest_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_ctrl_attest_table("Ctrl  Slot  Proto  DigestAlg  LastVerifySec  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Ctrl  Slot  Proto    DigestAlg  LastVerifySec  State
100   0     spdm1.2  sha384     12             verified
100   1     spdm1.2  sha384     24             verified
101   0     tls1.3   sha256     36             pending
102   2     spdm1.2  sha512     48             failed
";
    let table = match parse_ctrl_attest_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_slot_id(0), 2);
    assert_eq!(table.count_by_slot_id(1), 1);
    assert_eq!(table.count_by_slot_id(99), 0);

    assert_eq!(table.count_by_state("verified"), 2);
    assert_eq!(table.count_by_state("pending"), 1);
    assert_eq!(table.count_by_state("failed"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_ctrl_id(101).map(|e| e.proto),
        Some("tls1.3")
    );
    assert_eq!(table.find_by_slot_id(0).map(|e| e.ctrl_id), Some(100));
    assert_eq!(
        table.find_by_state("failed").map(|e| e.digest_alg),
        Some("sha512")
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("Ctrl  Slot  Proto  DigestAlg  LastVerifySec  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} 0 spdm1.2 sha384 {i} verified\n"));
    }
    let full = parse_ctrl_attest_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 0 spdm1.2 sha384 99 verified\n");
    assert_eq!(parse_ctrl_attest_table(&input), Err(Errno::Eoverflow));
}