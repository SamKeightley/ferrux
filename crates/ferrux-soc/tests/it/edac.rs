use ferrux_soc::edac::{
    DecodeResult, DimmCounters, EdacController, EdacErrorEvent, ErrorSeverity, decode_secded,
    encode_secded,
};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn clean_encode_decode_roundtrip() {
    let words = [
        0u64,
        u64::MAX,
        0xDEAD_BEEF_CAFE_BABE,
        0x0123_4567_89AB_CDEF,
        0xAAAA_5555_AAAA_5555,
    ];
    for &w in &words {
        let ecc = encode_secded(w);
        assert_eq!(decode_secded(w, ecc), DecodeResult::Clean(w));
    }
}

#[test]
fn exhaustive_single_bit_flip_correction() {
    let word = 0x1357_9BDF_2468_ACE0u64;
    let ecc = encode_secded(word);

    // Every single data bit flip (0..=63) is detected and corrected with exact bit_pos
    for bit in 0u8..64 {
        let flipped = word ^ (1u64 << bit);
        assert_eq!(
            decode_secded(flipped, ecc),
            DecodeResult::Corrected {
                value: word,
                bit_pos: bit,
            }
        );
    }

    // Every single ECC check/parity bit flip (0..=7 -> bit_pos 64..=71) is corrected
    for ecc_bit in 0u8..8 {
        let flipped_ecc = ecc ^ (1u8 << ecc_bit);
        assert_eq!(
            decode_secded(word, flipped_ecc),
            DecodeResult::Corrected {
                value: word,
                bit_pos: 64u8.saturating_add(ecc_bit),
            }
        );
    }
}

#[test]
fn exhaustive_double_bit_flip_detection() {
    let word = 0xFEDC_BA98_7654_3210u64;
    let ecc = encode_secded(word);

    // All pairs across the 72-bit codeword (0..64 data, 64..72 ecc) are Uncorrectable
    for i in 0u8..72 {
        for j in i.saturating_add(1)..72 {
            let mut d = word;
            let mut e = ecc;
            if i < 64 {
                d ^= 1u64 << i;
            } else {
                e ^= 1u8 << i.saturating_sub(64);
            }
            if j < 64 {
                d ^= 1u64 << j;
            } else {
                e ^= 1u8 << j.saturating_sub(64);
            }
            assert_eq!(decode_secded(d, e), DecodeResult::Uncorrectable);
        }
    }
}

#[test]
fn controller_counters_bounded_log_and_reset() {
    let mut ctrl: EdacController<4, 2> = EdacController::new();
    let word = 0x4242_4242_4242_4242u64;
    let ecc = encode_secded(word);

    // Invalid DIMM rejected
    assert_eq!(ctrl.check_word(4, 0x1000, word, ecc), Err(Errno::Einval));
    assert_eq!(ctrl.counters(4), Err(Errno::Einval));

    // Clean read records no error
    assert_eq!(
        ctrl.check_word(1, 0x1000, word, ecc),
        Ok(DecodeResult::Clean(word))
    );
    assert_eq!(
        ctrl.counters(1),
        Ok(DimmCounters {
            ce_count: 0,
            ue_count: 0,
        })
    );

    // Single-bit flip increments CE counter and logs event
    assert_eq!(
        ctrl.check_word(1, 0x2000, word ^ (1u64 << 5), ecc),
        Ok(DecodeResult::Corrected {
            value: word,
            bit_pos: 5,
        })
    );
    // Double-bit flip increments UE counter and logs event
    assert_eq!(
        ctrl.check_word(1, 0x3000, word ^ (1u64 << 1) ^ (1u64 << 9), ecc),
        Ok(DecodeResult::Uncorrectable)
    );
    // Third error overflows bounded log capacity 2
    assert_eq!(
        ctrl.check_word(2, 0x4000, word ^ (1u64 << 0), ecc),
        Ok(DecodeResult::Corrected {
            value: word,
            bit_pos: 0,
        })
    );

    assert_eq!(
        ctrl.counters(1),
        Ok(DimmCounters {
            ce_count: 1,
            ue_count: 1,
        })
    );
    assert_eq!(
        ctrl.counters(2),
        Ok(DimmCounters {
            ce_count: 1,
            ue_count: 0,
        })
    );
    assert_eq!(ctrl.log_len(), 2);
    assert_eq!(ctrl.log_dropped(), 1);
    assert_eq!(
        ctrl.pop_event(),
        Some(EdacErrorEvent {
            dimm: 1,
            addr: 0x2000,
            severity: ErrorSeverity::Corrected,
            bit_pos: Some(5),
        })
    );
    assert_eq!(
        ctrl.pop_event(),
        Some(EdacErrorEvent {
            dimm: 1,
            addr: 0x3000,
            severity: ErrorSeverity::Uncorrectable,
            bit_pos: None,
        })
    );

    // Reset clears counters, log, and dropped count
    ctrl.reset_counters();
    assert_eq!(
        ctrl.counters(1),
        Ok(DimmCounters {
            ce_count: 0,
            ue_count: 0,
        })
    );
    assert_eq!(ctrl.log_len(), 0);
    assert_eq!(ctrl.log_dropped(), 0);
}

#[test]
fn hash_state_is_deterministic_and_sensitive_to_changes() {
    let mut c1: EdacController<4, 4> = EdacController::new();
    let mut c2: EdacController<4, 4> = EdacController::new();
    let word = 0xCAFE_BABEu64;
    let ecc = encode_secded(word);

    for c in [&mut c1, &mut c2] {
        let _ = c.check_word(0, 0x100, word ^ (1u64 << 3), ecc);
    }

    let mut h1 = DeterministicHasher::new();
    c1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    c2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    c2.reset_counters();
    let mut h3 = DeterministicHasher::new();
    c2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
