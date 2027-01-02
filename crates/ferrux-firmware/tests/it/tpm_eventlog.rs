use ferrux_firmware::tpm::eventlog::{
    EventLogIter, SHA1, SHA256, SHA384, SHA512, SM3_256, digest_size, hash_state, parse_event2,
};
use ferrux_types::Errno;

fn push_event2(
    out: &mut Vec<u8>,
    pcr_index: u32,
    event_type: u32,
    digests: &[(u16, &[u8])],
    event_data: &[u8],
) {
    out.extend_from_slice(&pcr_index.to_le_bytes());
    out.extend_from_slice(&event_type.to_le_bytes());
    let count = u32::try_from(digests.len()).unwrap_or(0);
    out.extend_from_slice(&count.to_le_bytes());
    for &(alg_id, digest) in digests {
        out.extend_from_slice(&alg_id.to_le_bytes());
        out.extend_from_slice(digest);
    }
    let data_len = u32::try_from(event_data.len()).unwrap_or(0);
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(event_data);
}

#[test]
fn digest_size_lookup_and_unknown_algorithm() {
    assert_eq!(digest_size(SHA1), Ok(20));
    assert_eq!(digest_size(SHA256), Ok(32));
    assert_eq!(digest_size(SHA384), Ok(48));
    assert_eq!(digest_size(SHA512), Ok(64));
    assert_eq!(digest_size(SM3_256), Ok(32));
    assert_eq!(digest_size(0xFFFF), Err(Errno::Einval));
    assert_eq!(digest_size(0x0000), Err(Errno::Einval));
}

#[test]
fn parse_single_and_multi_digest_events() {
    let sha1_d = [0x11u8; 20];
    let sha256_d = [0x22u8; 32];
    let sha384_d = [0x33u8; 48];
    let sha512_d = [0x44u8; 64];
    let sm3_d = [0x55u8; 32];

    let mut log = Vec::new();
    push_event2(&mut log, 0, 0x0000_0008, &[(SHA256, &sha256_d)], b"cr-tm");
    push_event2(
        &mut log,
        7,
        0x8000_0001,
        &[
            (SHA1, &sha1_d),
            (SHA384, &sha384_d),
            (SHA512, &sha512_d),
            (SM3_256, &sm3_d),
        ],
        b"secure-boot",
    );

    let mut iter = EventLogIter::new(&log);

    let ev1_item = iter.next();
    assert!(matches!(ev1_item, Some(Ok(_))));
    let Some(Ok(ev1)) = ev1_item else {
        return;
    };
    assert_eq!(ev1.pcr_index, 0);
    assert_eq!(ev1.event_type, 0x0000_0008);
    assert_eq!(ev1.digest_count, 1);
    assert_eq!(ev1.event_data, b"cr-tm");
    let mut d1 = ev1.digests();
    let Some(Ok(entry)) = d1.next() else {
        return;
    };
    assert_eq!(entry.alg_id, SHA256);
    assert_eq!(entry.digest, &sha256_d);
    assert!(d1.next().is_none());

    let Some(Ok(ev2)) = iter.next() else {
        return;
    };
    assert_eq!(ev2.pcr_index, 7);
    assert_eq!(ev2.event_type, 0x8000_0001);
    assert_eq!(ev2.digest_count, 4);
    assert_eq!(ev2.event_data, b"secure-boot");

    let mut d2 = ev2.digests();
    let mut seen = [(0u16, 0usize); 4];
    let mut idx: usize = 0;
    for item in &mut d2 {
        let Ok(e) = item else {
            return;
        };
        if let Some(slot) = seen.get_mut(idx) {
            *slot = (e.alg_id, e.digest.len());
        }
        idx = idx.saturating_add(1);
    }
    assert_eq!(
        seen,
        [(SHA1, 20), (SHA384, 48), (SHA512, 64), (SM3_256, 32)]
    );
    assert!(iter.next().is_none());
}

#[test]
fn rejects_truncated_headers_digests_payloads_and_unknown_alg() {
    // Truncated header (< 12 bytes).
    assert_eq!(parse_event2(&[0u8; 11]), Err(Errno::Einval));

    let sha256_d = [0xAAu8; 32];
    let mut valid = Vec::new();
    push_event2(&mut valid, 2, 0x0D, &[(SHA256, &sha256_d)], b"payload");

    // Truncated digest (drop last 10 bytes of digest + payload).
    if let Some(trunc_digest) = valid.get(..20) {
        assert_eq!(parse_event2(trunc_digest), Err(Errno::Einval));
    }

    // Truncated payload (drop last byte).
    if let Some(trunc_payload) = valid.get(..valid.len().saturating_sub(1)) {
        assert_eq!(parse_event2(trunc_payload), Err(Errno::Einval));
    }

    // Unknown algorithm ID.
    let mut bad_alg = Vec::new();
    push_event2(&mut bad_alg, 0, 1, &[(0x1234, &[0u8; 16])], b"x");
    assert_eq!(parse_event2(&bad_alg), Err(Errno::Einval));
    assert_eq!(hash_state(&bad_alg), Err(Errno::Einval));
}

#[test]
fn deterministic_hash_state_matches_identical_logs() {
    let sha256_d = [0x42u8; 32];
    let mut log = Vec::new();
    push_event2(&mut log, 4, 0x08, &[(SHA256, &sha256_d)], b"kernel");

    let h1 = hash_state(&log);
    let h2 = hash_state(&log);
    assert_eq!(h1, h2);
    assert!(h1.is_ok());
    assert_ne!(h1, Ok(0));
}
