use ferrux_ras::{CperRecord, RasSeverity, RasTracker, SectionType, SeverityCounters};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn push_pop_monotonic_ids_and_severity_counters() {
    let mut ras: RasTracker<4, 32> = RasTracker::new();
    assert!(ras.is_empty());

    // Payload exceeding PAYLOAD_CAP rejected
    assert_eq!(
        ras.push_record(10, RasSeverity::Fatal, SectionType::Memory, &[0u8; 33]),
        Err(Errno::Einval)
    );

    assert_eq!(
        ras.push_record(100, RasSeverity::Corrected, SectionType::Memory, b"ecc-ce"),
        Ok(1)
    );
    assert_eq!(
        ras.push_record(200, RasSeverity::Recoverable, SectionType::Pcie, b"aer"),
        Ok(2)
    );
    assert_eq!(
        ras.push_record(300, RasSeverity::Fatal, SectionType::Processor, b"mce"),
        Ok(3)
    );
    assert_eq!(
        ras.push_record(
            400,
            RasSeverity::Informational,
            SectionType::Firmware,
            b"info"
        ),
        Ok(4)
    );

    assert_eq!(ras.len(), 4);
    assert_eq!(
        ras.counters(),
        SeverityCounters {
            recoverable: 1,
            fatal: 1,
            corrected: 1,
            informational: 1,
        }
    );

    let first = ras.pop_record();
    assert!(first.is_ok());
    if let Ok(Some(rec)) = first {
        assert_eq!(rec.id, 1);
        assert_eq!(rec.timestamp_ns, 100);
        assert_eq!(rec.severity, RasSeverity::Corrected);
        assert_eq!(rec.section, SectionType::Memory);
        assert_eq!(rec.payload_bytes(), b"ecc-ce");
        assert_eq!(rec.verify_integrity(), Ok(()));
    }
    assert_eq!(ras.len(), 3);
}

#[test]
fn ring_eviction_keeps_newest_records_and_total_counters() {
    let mut ras: RasTracker<2, 16> = RasTracker::new();

    assert_eq!(
        ras.push_record(10, RasSeverity::Corrected, SectionType::Memory, b"r1"),
        Ok(1)
    );
    assert_eq!(
        ras.push_record(20, RasSeverity::Fatal, SectionType::Platform, b"r2"),
        Ok(2)
    );
    // Third record evicts record 1
    assert_eq!(
        ras.push_record(30, RasSeverity::Recoverable, SectionType::Pcie, b"r3"),
        Ok(3)
    );

    assert_eq!(ras.len(), 2);
    assert_eq!(ras.evicted_count(), 1);
    assert_eq!(ras.counters().corrected, 1);
    assert_eq!(ras.counters().fatal, 1);
    assert_eq!(ras.counters().recoverable, 1);

    assert_eq!(ras.pop_record().ok().flatten().map(|r| r.id), Some(2));
    assert_eq!(ras.pop_record().ok().flatten().map(|r| r.id), Some(3));
    assert_eq!(ras.pop_record(), Ok(None));
}

#[test]
fn corruption_detection_returns_eio() {
    let mut rec: CperRecord<16> =
        match CperRecord::new(7, 999, RasSeverity::Fatal, SectionType::Memory, b"data") {
            Ok(r) => r,
            Err(_) => return,
        };
    assert_eq!(rec.verify_integrity(), Ok(()));

    // Tamper with payload byte -> EIO
    if let Some(b) = rec.payload.first_mut() {
        *b ^= 0xFF;
    }
    assert_eq!(rec.verify_integrity(), Err(Errno::Eio));

    // Inside RasTracker, popping a corrupted record returns Err(Errno::Eio)
    let mut ras: RasTracker<4, 16> = RasTracker::new();
    assert_eq!(
        ras.push_record(50, RasSeverity::Corrected, SectionType::Processor, b"ok"),
        Ok(1)
    );
    if let Some(stored) = ras.record_mut(0) {
        stored.timestamp_ns = 999_999;
    }
    assert_eq!(ras.pop_record(), Err(Errno::Eio));
}

#[test]
fn hash_state_is_deterministic_and_sensitive_to_changes() {
    let mut r1: RasTracker<4, 16> = RasTracker::new();
    let mut r2: RasTracker<4, 16> = RasTracker::new();

    for r in [&mut r1, &mut r2] {
        assert_eq!(
            r.push_record(100, RasSeverity::Informational, SectionType::Memory, b"m"),
            Ok(1)
        );
    }

    let mut h1 = DeterministicHasher::new();
    r1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    r2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    assert_eq!(
        r2.push_record(200, RasSeverity::Fatal, SectionType::Platform, b"f"),
        Ok(2)
    );
    let mut h3 = DeterministicHasher::new();
    r2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
