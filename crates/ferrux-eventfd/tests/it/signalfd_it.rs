use ferrux_eventfd::signalfd::{
    POLLIN, SFD_CLOEXEC, SFD_NONBLOCK, SIGNALFD_SIGINFO_SIZE, SignalMask, Signalfd, SignalfdFlags,
    SignalfdSiginfo,
};
use ferrux_types::{DeterministicHasher, Errno, Pid, Uid};

const SIGINT: u32 = 2;
const SIGUSR1: u32 = 10;
const SIGTERM: u32 = 15;
const SIGCHLD: u32 = 17;

#[test]
fn siginfo_le_abi_layout_and_roundtrip() {
    let info = SignalfdSiginfo {
        ssi_signo: SIGCHLD,
        ssi_errno: -5,
        ssi_code: 1,
        ssi_pid: 1234,
        ssi_uid: 1000,
        ssi_fd: 7,
        ssi_tid: 1235,
        ssi_band: 0x0001_0002,
        ssi_overrun: 3,
        ssi_trapno: 14,
        ssi_status: 42,
        ssi_int: -99,
        ssi_ptr: 0x0102_0304_0506_0708,
        ssi_utime: 111,
        ssi_stime: 222,
        ssi_addr: 0xdead_beef_cafe_babe,
        ssi_addr_lsb: 12,
        ssi_syscall: 59,
        ssi_call_addr: 0x7fff_0000_1234,
        ssi_arch: 0xc000_003e,
    };

    let bytes = info.to_le_bytes();
    assert_eq!(bytes.len(), 128);
    assert_eq!(bytes.get(0..4), Some(SIGCHLD.to_le_bytes().as_slice()));
    assert_eq!(bytes.get(4..8), Some((-5i32).to_le_bytes().as_slice()));
    assert_eq!(bytes.get(8..12), Some(1i32.to_le_bytes().as_slice()));
    assert_eq!(bytes.get(12..16), Some(1234u32.to_le_bytes().as_slice()));
    assert_eq!(bytes.get(16..20), Some(1000u32.to_le_bytes().as_slice()));
    assert_eq!(bytes.get(40..44), Some(42i32.to_le_bytes().as_slice()));
    assert_eq!(
        bytes.get(48..56),
        Some(0x0102_0304_0506_0708u64.to_le_bytes().as_slice())
    );
    assert_eq!(bytes.get(80..82), Some(12u16.to_le_bytes().as_slice()));
    assert_eq!(bytes.get(82..84), Some([0u8; 2].as_slice()));
    assert_eq!(bytes.get(84..88), Some(59i32.to_le_bytes().as_slice()));
    assert_eq!(
        bytes.get(96..100),
        Some(0xc000_003eu32.to_le_bytes().as_slice())
    );
    assert_eq!(bytes.get(100..128), Some([0u8; 28].as_slice()));

    let decoded = SignalfdSiginfo::decode_le(&bytes);
    assert_eq!(decoded, Ok(info));
}

#[test]
fn flags_validation_and_mask_updates() {
    assert_eq!(SignalfdFlags::from_raw(0x1), Err(Errno::Einval));
    assert_eq!(SignalfdFlags::from_raw(u32::MAX), Err(Errno::Einval));

    let flags = SignalfdFlags::from_raw(SFD_NONBLOCK | SFD_CLOEXEC);
    assert!(flags.is_ok());
    if let Ok(f) = flags {
        assert!(f.is_nonblock());
        assert!(f.is_cloexec());
    }

    let mut mask = SignalMask::EMPTY;
    assert_eq!(mask.insert(0), Err(Errno::Einval));
    assert_eq!(mask.insert(65), Err(Errno::Einval));
    assert_eq!(mask.insert(SIGUSR1), Ok(()));
    assert!(mask.contains(SIGUSR1));
    assert!(!mask.contains(SIGTERM));

    let mut sfd: Signalfd<4> = Signalfd::new(mask, SignalfdFlags::default());
    assert_eq!(
        sfd.enqueue(SignalfdSiginfo::new(SIGTERM, Pid(10), Uid(0))),
        Ok(false)
    );
    assert_eq!(
        sfd.enqueue(SignalfdSiginfo::new(SIGUSR1, Pid(10), Uid(0))),
        Ok(true)
    );

    let mut new_mask = SignalMask::EMPTY;
    assert_eq!(new_mask.insert(SIGTERM), Ok(()));
    assert_eq!(sfd.update_mask(new_mask, 0x4), Err(Errno::Einval));
    assert_eq!(sfd.mask(), mask);
    assert_eq!(
        sfd.update_mask(new_mask, SFD_NONBLOCK | SFD_CLOEXEC),
        Ok(())
    );
    assert!(sfd.flags().is_nonblock());
    assert!(sfd.flags().is_cloexec());
    assert_eq!(
        sfd.enqueue(SignalfdSiginfo::new(SIGTERM, Pid(11), Uid(0))),
        Ok(true)
    );
    assert_eq!(sfd.verify_invariants(), Ok(()));
}

#[test]
fn queue_overflow_and_fifo_order() {
    let mut mask = SignalMask::EMPTY;
    assert_eq!(mask.insert(SIGINT), Ok(()));
    assert_eq!(mask.insert(SIGUSR1), Ok(()));

    let mut sfd: Signalfd<2> = Signalfd::new(mask, SignalfdFlags::default());
    assert_eq!(sfd.poll_events(), 0);

    let first = SignalfdSiginfo::new(SIGINT, Pid(1), Uid(100));
    let second = SignalfdSiginfo::new(SIGUSR1, Pid(2), Uid(200));
    let third = SignalfdSiginfo::new(SIGINT, Pid(3), Uid(300));

    assert_eq!(sfd.enqueue(first), Ok(true));
    assert_eq!(sfd.enqueue(second), Ok(true));
    assert_eq!(sfd.enqueue(third), Err(Errno::Eagain));
    assert_eq!(sfd.dropped_count(), 1);
    assert_eq!(sfd.pending_len(), 2);
    assert_eq!(sfd.poll_events(), POLLIN);

    assert_eq!(sfd.read_one(), Ok(first));
    assert_eq!(sfd.enqueue(third), Ok(true));
    assert_eq!(sfd.read_one(), Ok(second));
    assert_eq!(sfd.read_one(), Ok(third));
    assert_eq!(sfd.read_one(), Err(Errno::Eagain));
    assert_eq!(sfd.poll_events(), 0);
    assert_eq!(sfd.verify_invariants(), Ok(()));
}

#[test]
fn read_into_errors_and_multi_record_drain() {
    let mut mask = SignalMask::EMPTY;
    assert_eq!(mask.insert(SIGUSR1), Ok(()));
    let sfd_res = Signalfd::<4>::from_raw_flags(mask, SFD_NONBLOCK);
    assert!(sfd_res.is_ok());
    let Ok(mut sfd) = sfd_res else {
        return;
    };

    let mut small = [0u8; SIGNALFD_SIGINFO_SIZE - 1];
    assert_eq!(sfd.read_into(&mut small), Err(Errno::Einval));

    let mut exact = [0u8; SIGNALFD_SIGINFO_SIZE];
    assert_eq!(sfd.read_into(&mut exact), Err(Errno::Eagain));

    let a = SignalfdSiginfo::new(SIGUSR1, Pid(10), Uid(1000));
    let b = SignalfdSiginfo::new(SIGUSR1, Pid(20), Uid(1001));
    assert_eq!(sfd.enqueue(a), Ok(true));
    assert_eq!(sfd.enqueue(b), Ok(true));

    assert_eq!(sfd.read_into(&mut small), Err(Errno::Einval));
    assert_eq!(sfd.pending_len(), 2);

    let mut multi = [0u8; SIGNALFD_SIGINFO_SIZE * 3];
    assert_eq!(sfd.read_into(&mut multi), Ok(SIGNALFD_SIGINFO_SIZE * 2));
    assert!(sfd.is_empty());

    let Some(first_slice) = multi.get(0..SIGNALFD_SIGINFO_SIZE) else {
        return;
    };
    let Some(second_slice) = multi.get(SIGNALFD_SIGINFO_SIZE..SIGNALFD_SIGINFO_SIZE * 2) else {
        return;
    };
    assert_eq!(SignalfdSiginfo::decode_le(first_slice), Ok(a));
    assert_eq!(SignalfdSiginfo::decode_le(second_slice), Ok(b));
    assert_eq!(
        SignalfdSiginfo::decode_le(&[0u8; SIGNALFD_SIGINFO_SIZE - 1]),
        Err(Errno::Einval)
    );
}

#[test]
fn hash_state_is_deterministic_and_sensitive_to_state() {
    let mut mask = SignalMask::EMPTY;
    assert_eq!(mask.insert(SIGUSR1), Ok(()));
    assert_eq!(mask.insert(SIGTERM), Ok(()));

    let mut sfd1: Signalfd<4> = Signalfd::new(mask, SignalfdFlags::default());
    let mut sfd2: Signalfd<4> = Signalfd::new(mask, SignalfdFlags::default());

    let sig = SignalfdSiginfo::new(SIGUSR1, Pid(50), Uid(0));
    assert_eq!(sfd1.enqueue(sig), Ok(true));
    assert_eq!(sfd2.enqueue(sig), Ok(true));

    let mut h1 = DeterministicHasher::new();
    let mut h2 = DeterministicHasher::new();
    sfd1.hash_state(&mut h1);
    sfd2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
    assert_eq!(sfd1.state_hash(), sfd2.state_hash());

    assert_eq!(
        sfd2.enqueue(SignalfdSiginfo::new(SIGTERM, Pid(51), Uid(0))),
        Ok(true)
    );
    assert_ne!(sfd1.state_hash(), sfd2.state_hash());
}
