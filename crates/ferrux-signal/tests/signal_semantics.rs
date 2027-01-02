use ferrux_signal::{
    DefaultAction, DeliveryPlan, MAX_RT_PENDING_SIGNALS, MINSIGSTKSZ, RtDeliveryOutcome,
    SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SA_RESTART, SIGRTMAX, SIGRTMIN, SS_DISABLE, SS_ONSTACK,
    SigAction, SigAltStack, SigCode, SigDisposition, SigHow, SigInfo, SigSet, SigVal, Signal,
    SignalDeliveryHook, SignalNum, SignalProvider, SignalTable,
};
use ferrux_types::{DeterministicHasher, Errno, Pid, VirtAddr};

#[derive(Default)]
struct RecordingHook {
    terminated: Vec<(Pid, SignalNum, bool)>,
    stopped: Vec<(Pid, SignalNum)>,
    continued: Vec<Pid>,
    frames: Vec<(Pid, DeliveryPlan)>,
}

impl SignalDeliveryHook for RecordingHook {
    fn on_terminate(&mut self, pid: Pid, signal: SignalNum, core_dump: bool) {
        self.terminated.push((pid, signal, core_dump));
    }

    fn on_stop(&mut self, pid: Pid, signal: SignalNum) {
        self.stopped.push((pid, signal));
    }

    fn on_continue(&mut self, pid: Pid) {
        self.continued.push(pid);
    }

    fn on_handler_frame(&mut self, pid: Pid, plan: &DeliveryPlan) -> Result<(), Errno> {
        self.frames.push((pid, *plan));
        Ok(())
    }
}

#[test]
fn sigset_64bit_masking_and_rt_bounds() {
    let rt_min = SignalNum::from_realtime(SIGRTMIN).expect("valid SIGRTMIN");
    let rt_max = SignalNum::from_realtime(SIGRTMAX).expect("valid SIGRTMAX");
    assert_eq!(SignalNum::from_realtime(31), Err(Errno::Einval));
    assert_eq!(SignalNum::from_realtime(65), Err(Errno::Einval));
    assert_eq!(SignalNum::from_num(0), Err(Errno::Einval));
    assert_eq!(SignalNum::from_num(65), Err(Errno::Einval));
    assert!(rt_min.is_realtime());
    assert!(rt_max.is_realtime());
    assert!(!rt_min.is_standard());
    assert_eq!(rt_min.rt_index(), Some(0));
    assert_eq!(rt_max.rt_index(), Some(32));

    let mut set = SigSet::EMPTY;
    set.insert_num(rt_min);
    set.insert_num(rt_max);
    assert!(set.contains_realtime());
    assert!(set.contains_num(rt_min));
    assert!(set.contains_num(rt_max));
    assert_eq!(set.lowest_num(), Some(rt_min));
    assert!(set.is_subset_of(SigSet::ALL_REALTIME));
    assert!(!set.is_subset_of(SigSet::ALL_STANDARD));

    let mut with_std = set.union_full(SigSet::from_raw(Signal::Sigint.bit()));
    assert_eq!(
        with_std.lowest_num(),
        Some(SignalNum::from_standard(Signal::Sigint))
    );
    let comp = with_std.complement_full();
    assert!(!comp.contains_num(rt_min));
    assert!(comp.contains_num(SignalNum::from_standard(Signal::Sigterm)));
    with_std.remove_num(SignalNum::from_standard(Signal::Sigint));
    assert_eq!(with_std.lowest_num(), Some(rt_min));
}

#[test]
fn uncatchable_invariants_across_rt_apis() {
    let mut table = SignalTable::new();
    let pid = Pid(42);
    assert!(table.register_process(pid).is_ok());

    let sigkill = SignalNum::from_standard(Signal::Sigkill);
    let sigstop = SignalNum::from_standard(Signal::Sigstop);
    let rt35 = SignalNum::from_realtime(35).expect("valid rt");

    let handler = SigAction::new(SigDisposition::Handler(VirtAddr(0x40_2000)), SigSet::ALL, 0)
        .expect("valid handler");
    assert!(!handler.mask.contains(Signal::Sigkill));
    assert!(!handler.mask.contains(Signal::Sigstop));
    assert!(handler.mask.contains_num(rt35));

    assert_eq!(
        table.rt_sigaction(pid, sigkill, Some(handler)),
        Err(Errno::Einval)
    );
    assert_eq!(
        table.rt_sigaction(pid, sigstop, Some(handler)),
        Err(Errno::Einval)
    );
    assert!(table.rt_sigaction(pid, rt35, Some(handler)).is_ok());

    // Blocking ALL (1..=64) must still strip SIGKILL and SIGSTOP while blocking RT 35.
    assert_eq!(
        table.rt_sigprocmask(pid, SigHow::SetMask, Some(SigSet::ALL)),
        Ok(SigSet::EMPTY)
    );
    let blocked = table.blocked_signals(pid).expect("blocked");
    assert!(!blocked.contains(Signal::Sigkill));
    assert!(!blocked.contains(Signal::Sigstop));
    assert!(blocked.contains_num(rt35));

    // sigreturn also strips uncatchables.
    assert!(table.sigreturn(pid, SigSet::ALL).is_ok());
    let after_ret = table.blocked_signals(pid).expect("blocked after sigreturn");
    assert!(!after_ret.contains(Signal::Sigkill));
    assert!(!after_ret.contains(Signal::Sigstop));
    assert!(after_ret.contains_num(rt35));
    assert_eq!(table.verify_invariants(), Ok(()));
}

#[test]
fn rt_signals_fifo_queue_and_standard_coalescing() {
    let mut table = SignalTable::new();
    let pid = Pid(7);
    assert!(table.register_process(pid).is_ok());

    let rt34 = SignalNum::from_realtime(34).expect("rt34");
    let rt36 = SignalNum::from_realtime(36).expect("rt36");
    let handler = SigAction::new(
        SigDisposition::Handler(VirtAddr(0x50_0000)),
        SigSet::EMPTY,
        SA_RESTART | SA_NODEFER,
    )
    .expect("valid handler");
    assert!(table.rt_sigaction(pid, rt34, Some(handler)).is_ok());
    assert!(table.rt_sigaction(pid, rt36, Some(handler)).is_ok());

    // Queue RT36 first, then two instances of RT34, then duplicate standard SIGUSR1.
    assert_eq!(
        table.sigqueue(pid, rt36, Pid(10), 1000, SigVal::Ptr(0xdead)),
        Ok(true)
    );
    assert_eq!(
        table.sigqueue(pid, rt34, Pid(11), 1001, SigVal::Int(1)),
        Ok(true)
    );
    assert_eq!(
        table.sigqueue(pid, rt34, Pid(12), 1002, SigVal::Int(2)),
        Ok(true)
    );
    assert_eq!(table.kill(pid, Signal::Sigusr1, Pid(20)), Ok(true));
    assert_eq!(table.kill(pid, Signal::Sigusr1, Pid(21)), Ok(false)); // coalesced

    // Standard SIGUSR1 (10) delivers before RT34 (34), which delivers FIFO before RT36 (36).
    let d1 = table.deliver_next_with_rt(pid).expect("d1");
    assert_eq!(
        d1,
        RtDeliveryOutcome::Default {
            signal: SignalNum::from_standard(Signal::Sigusr1),
            action: DefaultAction::Terminate,
            info: SigInfo::user(SignalNum::from_standard(Signal::Sigusr1), Pid(20), 4),
        }
    );

    let d2 = table.deliver_next_with_rt(pid).expect("d2");
    match d2 {
        RtDeliveryOutcome::InvokeHandler(plan) => {
            assert_eq!(plan.signal, rt34);
            assert_eq!(plan.info.code, SigCode::SiQueue);
            assert_eq!(plan.info.value, SigVal::Int(1));
            assert_eq!(plan.info.sender_pid, Pid(11));
            assert!(plan.restart_syscall);
            assert!(!plan.on_altstack);
        }
        other => panic!("expected handler plan for first rt34, got {other:?}"),
    }

    let d3 = table.deliver_next_with_rt(pid).expect("d3");
    match d3 {
        RtDeliveryOutcome::InvokeHandler(plan) => {
            assert_eq!(plan.signal, rt34);
            assert_eq!(plan.info.value, SigVal::Int(2));
            assert_eq!(plan.info.sender_pid, Pid(12));
        }
        other => panic!("expected handler plan for second rt34, got {other:?}"),
    }

    let d4 = table.deliver_next_with_rt(pid).expect("d4");
    match d4 {
        RtDeliveryOutcome::InvokeHandler(plan) => {
            assert_eq!(plan.signal, rt36);
            assert_eq!(plan.info.value, SigVal::Ptr(0xdead));
            assert_eq!(plan.info.sender_pid, Pid(10));
        }
        other => panic!("expected handler plan for rt36, got {other:?}"),
    }

    assert_eq!(table.deliver_next_with_rt(pid), Ok(RtDeliveryOutcome::None));
    assert_eq!(table.verify_invariants(), Ok(()));
}

#[test]
fn rt_pending_queue_returns_eagain_when_full() {
    let mut table = SignalTable::new();
    let pid = Pid(9);
    assert!(table.register_process(pid).is_ok());

    let rt40 = SignalNum::from_realtime(40).expect("rt40");
    for i in 0..MAX_RT_PENDING_SIGNALS {
        let val = i32::try_from(i).expect("fits i32");
        assert_eq!(
            table.sigqueue(pid, rt40, Pid(1), 0, SigVal::Int(val)),
            Ok(true)
        );
    }
    assert_eq!(
        table.sigqueue(pid, rt40, Pid(1), 0, SigVal::Int(999)),
        Err(Errno::Eagain)
    );
    assert_eq!(table.verify_invariants(), Ok(()));
}

#[test]
fn sigaltstack_validation_onstack_delivery_and_sigreturn() {
    // Reject invalid sizes, null pointers, unknown flags, and overflow.
    assert_eq!(
        SigAltStack::new(VirtAddr(0), MINSIGSTKSZ, 0),
        Err(Errno::Einval)
    );
    assert_eq!(
        SigAltStack::new(VirtAddr(0x8000), MINSIGSTKSZ - 1, 0),
        Err(Errno::Enomem)
    );
    assert_eq!(
        SigAltStack::new(VirtAddr(0x8000), MINSIGSTKSZ, 0x10),
        Err(Errno::Einval)
    );
    assert_eq!(
        SigAltStack::new(VirtAddr(u64::MAX - 10), MINSIGSTKSZ, 0),
        Err(Errno::Einval)
    );

    let ss = SigAltStack::new(VirtAddr(0x7000_0000), 4096, 0).expect("valid altstack");
    assert_eq!(ss.top(), Some(VirtAddr(0x7000_1000)));
    assert!(ss.contains_sp(VirtAddr(0x7000_0800)));
    assert!(!ss.contains_sp(VirtAddr(0x7000_1000)));
    assert_eq!(ss.effective_flags(VirtAddr(0x7000_0800)), SS_ONSTACK);
    assert_eq!(ss.effective_flags(VirtAddr(0x5000_0000)), 0);

    let mut table = SignalTable::new();
    let pid = Pid(15);
    assert!(table.register_process(pid).is_ok());

    let prev = table
        .configure_altstack(pid, Some(ss), VirtAddr(0x5000_0000))
        .expect("set altstack");
    assert_eq!(prev.flags, SS_DISABLE);

    let rt33 = SignalNum::from_realtime(33).expect("rt33");
    let act = SigAction::new(
        SigDisposition::Handler(VirtAddr(0x40_8000)),
        SigSet::EMPTY,
        SA_ONSTACK | SA_RESETHAND,
    )
    .expect("valid act");
    assert!(table.rt_sigaction(pid, rt33, Some(act)).is_ok());
    assert_eq!(
        table.sigqueue(pid, rt33, Pid(2), 0, SigVal::Int(7)),
        Ok(true)
    );

    let mut hook = RecordingHook::default();
    let outcome = table.dispatch_with_hook(pid, &mut hook).expect("dispatch");
    let saved_mask = match outcome {
        RtDeliveryOutcome::InvokeHandler(plan) => {
            assert!(plan.on_altstack);
            assert_eq!(plan.altstack_top, Some(VirtAddr(0x7000_1000)));
            plan.saved_mask
        }
        other => panic!("expected handler outcome, got {other:?}"),
    };
    assert_eq!(hook.frames.len(), 1);

    // Modifying altstack while executing on it must fail with EPERM.
    assert_eq!(
        table.configure_altstack(pid, Some(SigAltStack::disabled()), VirtAddr(0x5000_0000)),
        Err(Errno::Eperm)
    );

    // SA_RESETHAND must reset RT33 back to Default.
    assert_eq!(
        table.get(pid).expect("proc").action_for(rt33).disposition,
        SigDisposition::Default
    );

    // sigreturn restores saved mask and exits altstack.
    assert_eq!(table.sigreturn(pid, saved_mask), Ok(SigSet::EMPTY));
    let cur = table
        .configure_altstack(pid, Some(SigAltStack::disabled()), VirtAddr(0x5000_0000))
        .expect("disable altstack after sigreturn");
    assert_eq!(cur.flags, 0);
    assert_eq!(table.verify_invariants(), Ok(()));
}

#[test]
fn deterministic_hash_covers_rt_and_altstack_state() {
    let mut a = SignalTable::new();
    let mut b = SignalTable::new();
    let pid = Pid(3);
    assert!(a.register_process(pid).is_ok());
    assert!(b.register_process(pid).is_ok());

    let rt38 = SignalNum::from_realtime(38).expect("rt38");
    let ss = SigAltStack::new(VirtAddr(0x6000_0000), MINSIGSTKSZ, 0).expect("valid");
    assert!(a.sigaltstack(pid, Some(ss), VirtAddr(0x1000)).is_ok());
    assert!(b.sigaltstack(pid, Some(ss), VirtAddr(0x1000)).is_ok());
    assert_eq!(a.sigqueue(pid, rt38, Pid(1), 0, SigVal::Int(5)), Ok(true));
    assert_eq!(b.sigqueue(pid, rt38, Pid(1), 0, SigVal::Int(5)), Ok(true));

    let mut ha = DeterministicHasher::new();
    let mut hb = DeterministicHasher::new();
    a.hash_state(&mut ha);
    b.hash_state(&mut hb);
    assert_eq!(ha.finish(), hb.finish());

    // Diverging RT payload must change the hash.
    assert_eq!(b.sigqueue(pid, rt38, Pid(1), 0, SigVal::Int(6)), Ok(true));
    let mut hb2 = DeterministicHasher::new();
    b.hash_state(&mut hb2);
    assert_ne!(ha.finish(), hb2.finish());
}
