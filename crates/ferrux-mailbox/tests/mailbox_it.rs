// SPDX-License-Identifier: GPL-2.0-only

use ferrux_mailbox::{
    MBOX_MAX_MSG_LEN, MBOX_RX_QUEUE_CAP, MBOX_TX_QUEUE_CAP, MailboxChan,
};
use ferrux_types::Errno;

#[test]
fn fifo_ordering_and_in_flight_state_machine() {
    let mut chan = MailboxChan::new();
    assert_eq!(chan.tx_done(), Err(Errno::Einval));
    assert_eq!(chan.start_tx(), Ok(None));
    assert!(chan.peek_head().is_none());

    assert_eq!(chan.send_message(b"first"), Ok(()));
    assert_eq!(chan.send_message(b"second"), Ok(()));
    assert_eq!(chan.tx_len(), 2);
    assert_eq!(chan.peek_head().map(|m| m.as_bytes()), Some(&b"first"[..]));

    // Oversized payload rejected without mutating queue or dropped count
    let too_big = [0xaa_u8; MBOX_MAX_MSG_LEN + 1];
    assert_eq!(chan.send_message(&too_big), Err(Errno::Einval));
    assert_eq!(chan.dropped_count(), 0);

    // Pop first into flight
    let m1 = chan.start_tx().unwrap_or_else(|_| unreachable!());
    assert_eq!(m1.as_ref().map(|m| m.as_bytes()), Some(&b"first"[..]));
    assert!(chan.in_flight());
    assert_eq!(chan.start_tx(), Err(Errno::Ebusy));

    // Complete first, then send second
    assert_eq!(chan.tx_done(), Ok(()));
    assert!(!chan.in_flight());
    assert_eq!(chan.tx_done_count(), 1);
    assert_eq!(chan.tx_done(), Err(Errno::Einval));

    let m2 = chan.start_tx().unwrap_or_else(|_| unreachable!());
    assert_eq!(m2.as_ref().map(|m| m.as_bytes()), Some(&b"second"[..]));
    assert_eq!(chan.tx_done(), Ok(()));
    assert_eq!(chan.tx_done_count(), 2);
    assert_eq!(chan.tx_len(), 0);
    assert!(chan.verify_invariants());
}

#[test]
fn ring_wraparound_and_backpressure() {
    let mut chan = MailboxChan::new();

    // Fill TX queue to capacity and trigger EAGAIN overflow
    for i in 0..MBOX_TX_QUEUE_CAP {
        let byte = u8::try_from(i).unwrap_or(0);
        assert_eq!(chan.send_message(&[byte]), Ok(()));
    }
    assert_eq!(chan.send_message(b"overflow"), Err(Errno::Eagain));
    assert_eq!(chan.dropped_count(), 1);

    // Drain half, enqueue more to force ring wraparound
    for i in 0..(MBOX_TX_QUEUE_CAP / 2) {
        let expected = u8::try_from(i).unwrap_or(0);
        let msg = chan.start_tx().unwrap_or_else(|_| unreachable!());
        assert_eq!(msg.as_ref().map(|m| m.as_bytes()), Some(&[expected][..]));
        assert_eq!(chan.tx_done(), Ok(()));
    }
    for i in 0..(MBOX_TX_QUEUE_CAP / 2) {
        let byte = u8::try_from(100 + i).unwrap_or(0);
        assert_eq!(chan.send_message(&[byte]), Ok(()));
    }

    // Drain remaining and verify strict FIFO order across wraparound
    for i in (MBOX_TX_QUEUE_CAP / 2)..MBOX_TX_QUEUE_CAP {
        let expected = u8::try_from(i).unwrap_or(0);
        let msg = chan.start_tx().unwrap_or_else(|_| unreachable!());
        assert_eq!(msg.as_ref().map(|m| m.as_bytes()), Some(&[expected][..]));
        assert_eq!(chan.tx_done(), Ok(()));
    }
    for i in 0..(MBOX_TX_QUEUE_CAP / 2) {
        let expected = u8::try_from(100 + i).unwrap_or(0);
        let msg = chan.start_tx().unwrap_or_else(|_| unreachable!());
        assert_eq!(msg.as_ref().map(|m| m.as_bytes()), Some(&[expected][..]));
        assert_eq!(chan.tx_done(), Ok(()));
    }
    assert_eq!(chan.tx_len(), 0);
    assert!(chan.verify_invariants());
}

#[test]
fn rx_queue_and_overflow() {
    let mut chan = MailboxChan::new();
    for i in 0..MBOX_RX_QUEUE_CAP {
        let byte = u8::try_from(i).unwrap_or(0);
        assert_eq!(chan.receive_message(&[byte]), Ok(()));
    }
    assert_eq!(chan.rx_count(), MBOX_RX_QUEUE_CAP as u64);
    assert_eq!(chan.receive_message(b"full"), Err(Errno::Enospc));
    assert_eq!(chan.dropped_count(), 1);

    for i in 0..MBOX_RX_QUEUE_CAP {
        let expected = u8::try_from(i).unwrap_or(0);
        let msg = chan.dequeue_rx();
        assert_eq!(msg.as_ref().map(|m| m.as_bytes()), Some(&[expected][..]));
    }
    assert!(chan.dequeue_rx().is_none());
    assert!(chan.verify_invariants());
}

#[test]
fn hash_state_is_deterministic() {
    let run = || {
        let mut chan = MailboxChan::new();
        let h0 = chan.hash_state();
        let _ = chan.send_message(b"ping");
        let h1 = chan.hash_state();
        let _ = chan.start_tx();
        let _ = chan.tx_done();
        let _ = chan.receive_message(b"pong");
        let h2 = chan.hash_state();
        (h0, h1, h2)
    };

    let (a0, a1, a2) = run();
    let (b0, b1, b2) = run();
    assert_eq!((a0, a1, a2), (b0, b1, b2));
    assert_ne!(a0, a1);
    assert_ne!(a1, a2);
}
