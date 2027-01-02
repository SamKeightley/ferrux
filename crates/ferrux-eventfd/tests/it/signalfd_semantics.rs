use ferrux_eventfd::signalfd::{
    SFD_CLOEXEC, SFD_NONBLOCK, SIGKILL, SIGRTMIN, SIGSTOP, SignalMask, Signalfd, SignalfdFlags,
    SignalfdSiginfo,
};
use ferrux_types::{Errno, Pid, Uid};

#[test]
fn uncatchable_mask_sanitization_and_enqueue_linux() {
    let mut mask = SignalMask::EMPTY;
    assert_eq!(mask.insert(SIGKILL), Ok(()));
    assert_eq!(mask.insert(SIGSTOP), Ok(()));
    assert_eq!(mask.insert(15), Ok(())); // SIGTERM
    assert_eq!(mask.insert(SIGRTMIN), Ok(()));

    let sanitized = mask.without_uncatchable();
    assert!(!sanitized.contains(SIGKILL));
    assert!(!sanitized.contains(SIGSTOP));
    assert!(sanitized.contains(15));
    assert!(sanitized.contains(SIGRTMIN));

    let flags = SignalfdFlags::from_raw(SFD_NONBLOCK | SFD_CLOEXEC).expect("valid flags");
    let mut sfd: Signalfd<8> = Signalfd::new(mask, flags);

    // Uncatchable signals are never enqueued even if set in raw mask.
    assert_eq!(
        sfd.enqueue_linux(SignalfdSiginfo::new(SIGKILL, Pid(1), Uid(0))),
        Ok(false)
    );
    assert_eq!(
        sfd.enqueue_linux(SignalfdSiginfo::new(SIGSTOP, Pid(1), Uid(0))),
        Ok(false)
    );
    assert_eq!(
        sfd.enqueue_linux(SignalfdSiginfo::new(0, Pid(1), Uid(0))),
        Err(Errno::Einval)
    );

    // Standard signals coalesce to a single pending entry.
    assert_eq!(
        sfd.enqueue_linux(SignalfdSiginfo::new(15, Pid(2), Uid(1000))),
        Ok(true)
    );
    assert_eq!(
        sfd.enqueue_linux(SignalfdSiginfo::new(15, Pid(3), Uid(1000))),
        Ok(false)
    );

    // Real-time signals queue distinctly in FIFO order.
    let mut rt1 = SignalfdSiginfo::new(SIGRTMIN, Pid(4), Uid(1000));
    rt1.ssi_int = 11;
    let mut rt2 = SignalfdSiginfo::new(SIGRTMIN, Pid(5), Uid(1000));
    rt2.ssi_int = 22;
    assert_eq!(sfd.enqueue_linux(rt1), Ok(true));
    assert_eq!(sfd.enqueue_linux(rt2), Ok(true));
    assert_eq!(sfd.pending_len(), 3);
    assert!(sfd.contains_pending_signo(15));
    assert!(sfd.contains_pending_signo(SIGRTMIN));

    // Narrow mask and retain only masked entries.
    let mut narrowed = SignalMask::EMPTY;
    assert_eq!(narrowed.insert(SIGRTMIN), Ok(()));
    sfd.set_mask(narrowed);
    assert_eq!(sfd.retain_masked(), 1);
    assert_eq!(sfd.pending_len(), 2);
    assert_eq!(sfd.read_one().expect("rt1").ssi_int, 11);
    assert_eq!(sfd.read_one().expect("rt2").ssi_int, 22);
    assert_eq!(sfd.verify_invariants(), Ok(()));
}
