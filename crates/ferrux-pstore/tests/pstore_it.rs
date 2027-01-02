use ferrux_pstore::{Pstore, RecordId, RecordKind};
use ferrux_types::Errno;

#[test]
fn write_read_list_and_erase() {
    let mut store: Pstore<4, 64> = Pstore::new();
    assert!(store.is_empty());

    let id1 = store.write(RecordKind::Dmesg, 1000, b"boot ok");
    let id2 = store.write(RecordKind::Panic, 2000, b"kernel panic: oom");
    assert_eq!(id1, Ok(RecordId(1)));
    assert_eq!(id2, Ok(RecordId(2)));
    assert_eq!(store.len(), 2);

    // Oversized payload rejected.
    let big = [0xAAu8; 65];
    assert_eq!(store.write(RecordKind::Oops, 3000, &big), Err(Errno::E2big));

    let read = store.read_record(RecordId(2));
    assert!(read.is_ok());
    if let Ok((hdr, data)) = read {
        assert_eq!(hdr.id, RecordId(2));
        assert_eq!(hdr.kind, RecordKind::Panic);
        assert_eq!(hdr.timestamp_ns, 2000);
        assert_eq!(data, b"kernel panic: oom");
    }

    let ids: Vec<u64> = store.list_records().iter().map(|h| h.id.0).collect();
    assert_eq!(ids, vec![1, 2]);

    assert_eq!(store.erase(RecordId(1)), Ok(()));
    assert_eq!(store.erase(RecordId(1)), Err(Errno::Enoent));
    assert_eq!(store.read_record(RecordId(1)), Err(Errno::Enoent));
    assert_eq!(store.len(), 1);
}

#[test]
fn ring_eviction_removes_oldest_first() {
    let mut store: Pstore<3, 32> = Pstore::new();
    assert_eq!(
        store.write(RecordKind::Console, 10, b"one"),
        Ok(RecordId(1))
    );
    assert_eq!(
        store.write(RecordKind::Console, 20, b"two"),
        Ok(RecordId(2))
    );
    assert_eq!(
        store.write(RecordKind::Console, 30, b"three"),
        Ok(RecordId(3))
    );
    assert_eq!(store.evicted_count(), 0);

    // Fourth write evicts record 1.
    assert_eq!(store.write(RecordKind::Oops, 40, b"four"), Ok(RecordId(4)));
    assert_eq!(store.evicted_count(), 1);
    assert_eq!(store.read_record(RecordId(1)), Err(Errno::Enoent));

    // Fifth write evicts record 2.
    assert_eq!(store.write(RecordKind::Panic, 50, b"five"), Ok(RecordId(5)));
    assert_eq!(store.evicted_count(), 2);

    let ids: Vec<u64> = store.list_records().iter().map(|h| h.id.0).collect();
    assert_eq!(ids, vec![3, 4, 5]);
}

#[test]
fn checksum_corruption_detected_on_read() {
    let mut store: Pstore<4, 32> = Pstore::new();
    let id = store.write(RecordKind::Oops, 999, b"oops payload").ok();
    let Some(id) = id else { return };

    assert!(store.read_record(id).is_ok());

    // Flip one bit inside the stored payload.
    if let Some(rec) = store.record_mut(id)
        && let Some(byte) = rec.raw_payload_mut().first_mut()
    {
        *byte ^= 0x01;
    }

    assert_eq!(store.read_record(id), Err(Errno::Eio));
}

#[test]
fn hash_state_is_deterministic() {
    let mut s1: Pstore<4, 32> = Pstore::new();
    let mut s2: Pstore<4, 32> = Pstore::new();

    assert_eq!(s1.write(RecordKind::Dmesg, 1, b"alpha"), Ok(RecordId(1)));
    assert_eq!(s1.write(RecordKind::Panic, 2, b"beta"), Ok(RecordId(2)));

    assert_eq!(s2.write(RecordKind::Dmesg, 1, b"alpha"), Ok(RecordId(1)));
    assert_eq!(s2.write(RecordKind::Panic, 2, b"beta"), Ok(RecordId(2)));

    assert_eq!(s1.state_hash(), s2.state_hash());

    assert_eq!(s2.erase(RecordId(1)), Ok(()));
    assert_ne!(s1.state_hash(), s2.state_hash());
}
