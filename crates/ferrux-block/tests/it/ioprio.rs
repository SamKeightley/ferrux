use ferrux_block::ioprio::{
    IOPRIO_CLASS_BE, IOPRIO_CLASS_IDLE, IOPRIO_CLASS_NONE, IOPRIO_CLASS_RT, IOPRIO_CLASS_SHIFT,
    Ioprio, IoprioClass, IoprioScheduler,
};
use ferrux_types::{DeterministicHasher, Errno, Pid};

#[test]
fn class_level_encode_decode_and_rejection() {
    for (class, raw_class) in [
        (IoprioClass::None, IOPRIO_CLASS_NONE),
        (IoprioClass::Rt, IOPRIO_CLASS_RT),
        (IoprioClass::Be, IOPRIO_CLASS_BE),
        (IoprioClass::Idle, IOPRIO_CLASS_IDLE),
    ] {
        for level in 0..=7u16 {
            let prio = Ioprio::new(class, level);
            assert!(prio.is_ok());
            if let Ok(p) = prio {
                let expected_raw = (raw_class << IOPRIO_CLASS_SHIFT) | level;
                assert_eq!(p.encode(), expected_raw);
                assert_eq!(Ioprio::decode(expected_raw), Ok(p));
            }
        }
        assert_eq!(Ioprio::new(class, 8), Err(Errno::Einval));
    }

    // Unknown class (4) and out-of-range level (8).
    assert_eq!(Ioprio::decode(4 << IOPRIO_CLASS_SHIFT), Err(Errno::Einval));
    assert_eq!(
        Ioprio::decode((IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | 8),
        Err(Errno::Einval)
    );
}

#[test]
fn strict_class_and_level_ordering_with_fifo_ties() {
    let mut sched: IoprioScheduler<8, 8> = IoprioScheduler::new();

    let p_idle = Pid(1);
    let p_be_low = Pid(2);
    let p_be_high = Pid(3);
    let p_rt_low = Pid(4);
    let p_rt_high = Pid(5);
    let p_default = Pid(6);

    assert_eq!(
        sched.set_ioprio_raw(p_idle, IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT),
        Ok(())
    );
    assert_eq!(
        sched.set_ioprio_raw(p_be_low, (IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | 6),
        Ok(())
    );
    assert_eq!(
        sched.set_ioprio_raw(p_be_high, (IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | 1),
        Ok(())
    );
    assert_eq!(
        sched.set_ioprio_raw(p_rt_low, (IOPRIO_CLASS_RT << IOPRIO_CLASS_SHIFT) | 5),
        Ok(())
    );
    assert_eq!(
        sched.set_ioprio_raw(p_rt_high, IOPRIO_CLASS_RT << IOPRIO_CLASS_SHIFT),
        Ok(())
    );
    // Reject invalid raw priority without altering table.
    assert_eq!(
        sched.set_ioprio_raw(p_default, 7 << IOPRIO_CLASS_SHIFT),
        Err(Errno::Einval)
    );
    assert_eq!(sched.get_ioprio(p_default), Ioprio::DEFAULT);

    // Enqueue out of priority order, including two FIFO ties on p_rt_high.
    assert_eq!(sched.enqueue_req(10, p_idle, 0, 512), Ok(1));
    assert_eq!(sched.enqueue_req(20, p_be_low, 8, 512), Ok(2));
    assert_eq!(sched.enqueue_req(30, p_default, 16, 512), Ok(3));
    assert_eq!(sched.enqueue_req(40, p_be_high, 24, 512), Ok(4));
    assert_eq!(sched.enqueue_req(50, p_rt_low, 32, 512), Ok(5));
    assert_eq!(sched.enqueue_req(60, p_rt_high, 40, 512), Ok(6));
    assert_eq!(sched.enqueue_req(70, p_rt_high, 48, 512), Ok(7));

    let order = [
        sched.next_dispatch().map(|r| r.req_id),
        sched.next_dispatch().map(|r| r.req_id),
        sched.next_dispatch().map(|r| r.req_id),
        sched.next_dispatch().map(|r| r.req_id),
        sched.next_dispatch().map(|r| r.req_id),
        sched.next_dispatch().map(|r| r.req_id),
        sched.next_dispatch().map(|r| r.req_id),
    ];
    // Rt(0) FIFO: 60, 70; Rt(5): 50; Be(1): 40; None->Be(4): 30; Be(6): 20; Idle(0): 10.
    assert_eq!(
        order,
        [
            Some(60),
            Some(70),
            Some(50),
            Some(40),
            Some(30),
            Some(20),
            Some(10),
        ]
    );
    assert!(sched.next_dispatch().is_none());
    assert!(sched.is_empty());
    assert_eq!(sched.verify_invariants(), Ok(()));
}

#[test]
fn hash_state_is_deterministic_and_tracks_changes() {
    let mut s1: IoprioScheduler<4, 4> = IoprioScheduler::new();
    let mut s2: IoprioScheduler<4, 4> = IoprioScheduler::new();

    let Ok(rt2) = Ioprio::new(IoprioClass::Rt, 2) else {
        return;
    };
    assert_eq!(s1.set_ioprio(Pid(9), rt2), Ok(()));
    assert_eq!(s2.set_ioprio(Pid(9), rt2), Ok(()));
    assert_eq!(s1.enqueue_req(100, Pid(9), 10, 4096), Ok(1));
    assert_eq!(s2.enqueue_req(100, Pid(9), 10, 4096), Ok(1));

    let mut h1 = DeterministicHasher::new();
    let mut h2 = DeterministicHasher::new();
    s1.hash_state(&mut h1);
    s2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
    assert_eq!(s1.state_hash(), s2.state_hash());

    let _ = s2.next_dispatch();
    assert_ne!(s1.state_hash(), s2.state_hash());
}
