use ferrux_procnetnvmectrlauth::{
    NvmeCtrlAuthEntry, count_entries, find_by_auth_state, find_by_ctrl_id, find_by_subnqn,
    parse_into, parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Ctrl  SubNQN  Hash  DHGroup  AuthState  RekeyCnt
nvme0  nqn.2024-01.org.example:sub0  sha256  ffdhe2048  authenticated  4
nvme1  nqn.2024-01.org.example:sub1  sha384  ffdhe4096  rekeying  12
nvme2  nqn.2024-01.org.example:sub2  sha512  null  failed  0
";

#[test]
fn nvmectrlauth_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmeCtrlAuthEntry {
        ctrl_id: "",
        subnqn: "",
        hash_algo: "",
        dh_group: "",
        auth_state: "",
        rekey_cnt: 0,
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_ctrl = find_by_ctrl_id(SAMPLE, "nvme1")?;
    assert_eq!(
        by_ctrl,
        Some(NvmeCtrlAuthEntry {
            ctrl_id: "nvme1",
            subnqn: "nqn.2024-01.org.example:sub1",
            hash_algo: "sha384",
            dh_group: "ffdhe4096",
            auth_state: "rekeying",
            rekey_cnt: 12,
        })
    );
    assert_eq!(find_by_ctrl_id(SAMPLE, "nvme9")?, None);

    let by_sub = find_by_subnqn(SAMPLE, "nqn.2024-01.org.example:sub2")?;
    assert_eq!(by_sub.map(|e| e.hash_algo), Some("sha512"));
    assert_eq!(find_by_subnqn(SAMPLE, "missing")?, None);

    let by_state = find_by_auth_state(SAMPLE, "authenticated")?;
    assert_eq!(by_state.map(|e| e.rekey_cnt), Some(4));
    assert_eq!(find_by_auth_state(SAMPLE, "pending")?, None);

    let single = parse_line("nvme3 nqn.sub sha256 ffdhe2048 authenticated 999999999999")?;
    assert_eq!(single.rekey_cnt, 999_999_999_999);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Ctrl  SubNQN  Hash  DHGroup  AuthState  RekeyCnt\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmectrlauth_rejections() {
    // Missing field
    assert_eq!(
        parse_line("nvme0 nqn.sub sha256 ffdhe2048 authenticated"),
        Err(Errno::Einval)
    );
    // Extra field
    assert_eq!(
        parse_line("nvme0 nqn.sub sha256 ffdhe2048 authenticated 4 extra"),
        Err(Errno::Einval)
    );
    // Invalid rekey_cnt
    assert_eq!(
        parse_line("nvme0 nqn.sub sha256 ffdhe2048 authenticated -1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 nqn.sub sha256 ffdhe2048 authenticated nope"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "nvme0 nqn.sub sha256 ffdhe2048 authenticated 1\nCtrl SubNQN Hash DHGroup AuthState RekeyCnt\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmeCtrlAuthEntry {
        ctrl_id: "",
        subnqn: "",
        hash_algo: "",
        dh_group: "",
        auth_state: "",
        rekey_cnt: 0,
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
