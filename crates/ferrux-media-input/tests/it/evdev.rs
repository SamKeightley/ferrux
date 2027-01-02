use ferrux_media_input::evdev::{
    EV_ABS, EV_KEY, EV_REL, EV_SYN, EvdevQueue, INPUT_EVENT_SIZE, InputEvent, SYN_DROPPED,
    SYN_REPORT,
};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn input_event_24_byte_le_roundtrip() {
    let ev = InputEvent::new(1_700_000_000, 123_456, EV_KEY, 30, 1);
    let bytes = ev.to_le_bytes();
    assert_eq!(bytes.len(), INPUT_EVENT_SIZE);
    assert_eq!(bytes.len(), 24);
    assert_eq!(
        bytes.get(0..8),
        Some(1_700_000_000i64.to_le_bytes().as_slice())
    );
    assert_eq!(bytes.get(8..16), Some(123_456i64.to_le_bytes().as_slice()));
    assert_eq!(bytes.get(16..18), Some(EV_KEY.to_le_bytes().as_slice()));
    assert_eq!(bytes.get(18..20), Some(30u16.to_le_bytes().as_slice()));
    assert_eq!(bytes.get(20..24), Some(1i32.to_le_bytes().as_slice()));

    assert_eq!(InputEvent::decode_le(&bytes), Ok(ev));
    assert_eq!(
        InputEvent::decode_le(&[0u8; INPUT_EVENT_SIZE - 1]),
        Err(Errno::Einval)
    );
}

#[test]
fn fifo_ordering_and_nonblocking_eagain() {
    let mut q: EvdevQueue<4> = EvdevQueue::new();
    assert_eq!(q.read_event(), Err(Errno::Eagain));

    let e1 = InputEvent::new(1, 10, EV_REL, 0, -5);
    let e2 = InputEvent::new(1, 20, EV_ABS, 1, 512);
    let e3 = InputEvent::syn_report(1, 30);

    assert!(q.push(e1));
    assert!(q.push(e2));
    assert!(q.push(e3));
    assert_eq!(q.pending_len(), 3);

    assert_eq!(q.read_event(), Ok(e1));
    assert_eq!(q.read_event(), Ok(e2));
    assert_eq!(q.read_event(), Ok(e3));
    assert_eq!(q.read_event(), Err(Errno::Eagain));
    assert!(q.is_empty());
    assert_eq!(q.verify_invariants(), Ok(()));
}

#[test]
fn overrun_emits_syn_dropped_and_resets_cleanly() {
    let mut q: EvdevQueue<2> = EvdevQueue::new();
    let e1 = InputEvent::new(10, 1, EV_KEY, 1, 1);
    let e2 = InputEvent::new(10, 2, EV_KEY, 2, 1);
    let overflow_ev = InputEvent::new(10, 3, EV_KEY, 3, 1);
    let after_ev = InputEvent::new(10, 4, EV_SYN, SYN_REPORT, 0);

    assert!(q.push(e1));
    assert!(q.push(e2));
    assert!(!q.push(overflow_ev));
    assert!(q.has_syn_dropped());
    assert_eq!(q.dropped_count(), 1);
    assert_eq!(q.pending_len(), 1);

    // Next event queues cleanly behind SYN_DROPPED.
    assert!(q.push(after_ev));
    assert_eq!(q.pending_len(), 2);

    let first = q.read_event();
    assert_eq!(first, Ok(InputEvent::new(10, 3, EV_SYN, SYN_DROPPED, 0)));
    assert!(!q.has_syn_dropped());

    let mut raw = [0u8; INPUT_EVENT_SIZE];
    assert_eq!(q.read_into(&mut raw), Ok(INPUT_EVENT_SIZE));
    assert_eq!(InputEvent::decode_le(&raw), Ok(after_ev));
    assert_eq!(q.read_event(), Err(Errno::Eagain));
    assert_eq!(q.verify_invariants(), Ok(()));
}

#[test]
fn hash_state_is_deterministic_and_tracks_changes() {
    let mut q1: EvdevQueue<4> = EvdevQueue::new();
    let mut q2: EvdevQueue<4> = EvdevQueue::new();
    let ev = InputEvent::new(5, 50, EV_KEY, 28, 1);

    assert!(q1.push(ev));
    assert!(q2.push(ev));

    let mut h1 = DeterministicHasher::new();
    let mut h2 = DeterministicHasher::new();
    q1.hash_state(&mut h1);
    q2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
    assert_eq!(q1.state_hash(), q2.state_hash());

    assert_eq!(q2.read_event(), Ok(ev));
    assert_ne!(q1.state_hash(), q2.state_hash());
}
