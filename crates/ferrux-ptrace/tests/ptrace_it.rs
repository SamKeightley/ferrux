use ferrux_ptrace::{
    PTRACE_EVENT_EXIT, PTRACE_EVENT_FORK, PtraceRequest, PtraceResponse, PtraceTable, RegSet,
    SIGSTOP, SIGTRAP, StopReason, TraceeState,
};
use ferrux_types::{Errno, Pid, VirtAddr};

const BASE_ADDR: VirtAddr = VirtAddr(0x0040_0000);

fn sample_regs(rip: u64) -> RegSet {
    RegSet {
        rax: 1,
        rbx: 2,
        rcx: 3,
        rdx: 4,
        rsi: 5,
        rdi: 6,
        rbp: 0x7fff_0100,
        rsp: 0x7fff_0000,
        rip,
        rflags: 0x202,
        orig_rax: 0,
    }
}

#[test]
fn attach_stop_step_syscall_detach_lifecycle() {
    let mut table: PtraceTable<8, 64> = PtraceTable::new();
    let tracer = Pid(10);
    let tracee = Pid(20);

    table.register_process(tracer, BASE_ADDR, sample_regs(0x1000)).unwrap();
    table.register_process(tracee, BASE_ADDR, sample_regs(0x2000)).unwrap();

    // Attach stops tracee with SIGSTOP.
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::Attach),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(table.tracer_of(tracee), Ok(Some(tracer)));
    assert_eq!(
        table.state_of(tracee),
        Ok(TraceeState::Stopped {
            stop: StopReason::Signal(SIGSTOP)
        })
    );

    // Single-step resumes tracee with injected SIGTRAP.
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::SingleStep { signal: SIGTRAP }),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(table.state_of(tracee), Ok(TraceeState::Running));
    assert_eq!(table.pending_signal_of(tracee), Ok(SIGTRAP));

    // Stop for single-step, then continue in syscall-trace mode.
    table.stop_tracee(tracee, StopReason::SingleStep).unwrap();
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::Syscall { signal: 0 }),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(table.pending_signal_of(tracee), Ok(0));

    // Syscall enter stop, then PTRACE_EVENT_FORK message check.
    table
        .stop_tracee(tracee, StopReason::SyscallEnter { nr: 57 })
        .unwrap();
    table
        .stop_tracee(
            tracee,
            StopReason::Event {
                kind: PTRACE_EVENT_FORK,
                msg: 30,
            },
        )
        .unwrap();
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::GetEventMsg),
        Ok(PtraceResponse::EventMsg(30))
    );

    // Detach releases ownership and resumes tracee.
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::Detach { signal: 0 }),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(table.tracer_of(tracee), Ok(None));
    assert_eq!(table.state_of(tracee), Ok(TraceeState::Running));
}

#[test]
fn double_attach_and_self_attach_and_unknown_pid_errors() {
    let mut table: PtraceTable<8, 64> = PtraceTable::new();
    let t1 = Pid(1);
    let t2 = Pid(2);
    let target = Pid(3);
    let unknown = Pid(999);

    table.register_process(t1, BASE_ADDR, sample_regs(0x10)).unwrap();
    table.register_process(t2, BASE_ADDR, sample_regs(0x20)).unwrap();
    table.register_process(target, BASE_ADDR, sample_regs(0x30)).unwrap();

    // Unknown PIDs yield ESRCH.
    assert_eq!(
        table.ptrace(t1, unknown, PtraceRequest::Attach),
        Err(Errno::Esrch)
    );
    assert_eq!(
        table.ptrace(unknown, target, PtraceRequest::Attach),
        Err(Errno::Esrch)
    );

    // Self-attach yields EPERM.
    assert_eq!(
        table.ptrace(t1, t1, PtraceRequest::Attach),
        Err(Errno::Eperm)
    );

    // First attach succeeds; second attach (same or different tracer) yields EBUSY.
    assert_eq!(
        table.ptrace(t1, target, PtraceRequest::Attach),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(
        table.ptrace(t1, target, PtraceRequest::Attach),
        Err(Errno::Ebusy)
    );
    assert_eq!(
        table.ptrace(t2, target, PtraceRequest::Seize),
        Err(Errno::Ebusy)
    );

    // Non-owner tracer yields EPERM.
    assert_eq!(
        table.ptrace(t2, target, PtraceRequest::GetRegs),
        Err(Errno::Eperm)
    );
}

#[test]
fn non_stopped_tracee_rejects_inspection_with_eperm() {
    let mut table: PtraceTable<8, 64> = PtraceTable::new();
    let tracer = Pid(10);
    let tracee = Pid(20);

    table.register_process(tracer, BASE_ADDR, sample_regs(0x100)).unwrap();
    table.register_process(tracee, BASE_ADDR, sample_regs(0x200)).unwrap();

    // Seize attaches without stopping the tracee.
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::Seize),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(table.state_of(tracee), Ok(TraceeState::Running));

    // Requests requiring stopped state must return EPERM while Running.
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::GetRegs),
        Err(Errno::Eperm)
    );
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::PeekData { addr: BASE_ADDR }),
        Err(Errno::Eperm)
    );
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::Cont { signal: 0 }),
        Err(Errno::Eperm)
    );

    // Once stopped via SeizeStop, inspection succeeds.
    table.stop_tracee(tracee, StopReason::SeizeStop).unwrap();
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::GetRegs),
        Ok(PtraceResponse::Regs(sample_regs(0x200)))
    );
}

#[test]
fn register_and_bounded_memory_inspection() {
    let mut table: PtraceTable<4, 32> = PtraceTable::new();
    let tracer = Pid(5);
    let tracee = Pid(6);
    let initial = 0x1122_3344_5566_7788u64.to_le_bytes();

    table.register_process(tracer, BASE_ADDR, sample_regs(0x100)).unwrap();
    table
        .register_process_with_mem(tracee, BASE_ADDR, &initial, sample_regs(0x200))
        .unwrap();

    table.ptrace(tracer, tracee, PtraceRequest::Attach).unwrap();

    // Peek initial word.
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::PeekData { addr: BASE_ADDR }),
        Ok(PtraceResponse::Word(0x1122_3344_5566_7788))
    );

    // Poke at offset 8 and read back.
    let addr8 = VirtAddr(BASE_ADDR.0 + 8);
    assert_eq!(
        table.ptrace(
            tracer,
            tracee,
            PtraceRequest::PokeData {
                addr: addr8,
                value: 0xDEAD_BEEF_CAFE_BABE,
            }
        ),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::PeekData { addr: addr8 }),
        Ok(PtraceResponse::Word(0xDEAD_BEEF_CAFE_BABE))
    );

    // Out-of-bounds memory access fails with EIO.
    assert_eq!(
        table.ptrace(
            tracer,
            tracee,
            PtraceRequest::PeekData {
                addr: VirtAddr(BASE_ADDR.0 + 28),
            }
        ),
        Err(Errno::Eio)
    );
    assert_eq!(
        table.ptrace(
            tracer,
            tracee,
            PtraceRequest::PeekData {
                addr: VirtAddr(BASE_ADDR.0 - 8),
            }
        ),
        Err(Errno::Eio)
    );

    // Modify and read back registers.
    let updated = sample_regs(0x4242);
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::SetRegs(updated)),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(
        table.ptrace(tracer, tracee, PtraceRequest::GetRegs),
        Ok(PtraceResponse::Regs(updated))
    );
}

#[test]
fn tracer_exit_and_tracee_exit_cleanup() {
    let mut table: PtraceTable<8, 32> = PtraceTable::new();
    let tracer = Pid(100);
    let child_a = Pid(101);
    let child_b = Pid(102);

    table.register_process(tracer, BASE_ADDR, sample_regs(0x1)).unwrap();
    table.register_process(child_a, BASE_ADDR, sample_regs(0x2)).unwrap();
    table.register_process(child_b, BASE_ADDR, sample_regs(0x3)).unwrap();

    table.ptrace(tracer, child_a, PtraceRequest::Attach).unwrap();
    table.ptrace(tracer, child_b, PtraceRequest::Attach).unwrap();

    // Tracee exit clears its tracer and records exit event.
    table
        .stop_tracee(
            child_a,
            StopReason::Event {
                kind: PTRACE_EVENT_EXIT,
                msg: 7,
            },
        )
        .unwrap();
    assert_eq!(
        table.ptrace(tracer, child_a, PtraceRequest::GetEventMsg),
        Ok(PtraceResponse::EventMsg(7))
    );
    assert_eq!(table.deliver_exit(child_a, 7), Ok(0));
    assert_eq!(table.tracer_of(child_a), Ok(None));
    assert_eq!(table.state_of(child_a), Ok(TraceeState::Exited { code: 7 }));

    // Attaching to exited process fails with ESRCH.
    assert_eq!(
        table.ptrace(tracer, child_a, PtraceRequest::Attach),
        Err(Errno::Esrch)
    );

    // Tracer exit automatically detaches and resumes remaining tracees.
    assert_eq!(table.deliver_exit(tracer, 0), Ok(1));
    assert_eq!(table.tracer_of(child_b), Ok(None));
    assert_eq!(table.state_of(child_b), Ok(TraceeState::Running));
}

#[test]
fn capacity_limit_and_deterministic_hash_state() {
    let mut t1: PtraceTable<2, 16> = PtraceTable::new();
    let mut t2: PtraceTable<2, 16> = PtraceTable::new();

    // Register in opposite orders; hash_state must still match identically.
    t1.register_process(Pid(10), BASE_ADDR, sample_regs(0x10)).unwrap();
    t1.register_process(Pid(20), BASE_ADDR, sample_regs(0x20)).unwrap();
    assert_eq!(
        t1.register_process(Pid(30), BASE_ADDR, sample_regs(0x30)),
        Err(Errno::Enomem)
    );

    t2.register_process(Pid(20), BASE_ADDR, sample_regs(0x20)).unwrap();
    t2.register_process(Pid(10), BASE_ADDR, sample_regs(0x10)).unwrap();

    assert_eq!(t1.hash_state(), t2.hash_state());

    // Identical state transition preserves hash parity; diverging transition changes it.
    t1.ptrace(Pid(10), Pid(20), PtraceRequest::Attach).unwrap();
    assert_ne!(t1.hash_state(), t2.hash_state());

    t2.ptrace(Pid(10), Pid(20), PtraceRequest::Attach).unwrap();
    assert_eq!(t1.hash_state(), t2.hash_state());
}

#[test]
fn setoptions_exitkill_interrupt_and_invariants() {
    use ferrux_ptrace::{PTRACE_O_EXITKILL, PTRACE_O_TRACEFORK, SIGKILL};

    let mut table: PtraceTable<8, 32> = PtraceTable::new();
    let tracer = Pid(50);
    let tracee_kill = Pid(51);
    let tracee_free = Pid(52);

    table.register_process(tracer, BASE_ADDR, sample_regs(0x10)).unwrap();
    table.register_process(tracee_kill, BASE_ADDR, sample_regs(0x20)).unwrap();
    table.register_process(tracee_free, BASE_ADDR, sample_regs(0x30)).unwrap();

    // Seize tracee_kill without stopping, then PTRACE_INTERRUPT stops it with SeizeStop.
    assert_eq!(
        table.ptrace(tracer, tracee_kill, PtraceRequest::Seize),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(table.state_of(tracee_kill), Ok(TraceeState::Running));
    assert_eq!(
        table.ptrace(tracer, tracee_kill, PtraceRequest::Interrupt),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(
        table.state_of(tracee_kill),
        Ok(TraceeState::Stopped {
            stop: StopReason::SeizeStop
        })
    );

    // Unknown option bits rejected with EINVAL.
    assert_eq!(
        table.ptrace(tracer, tracee_kill, PtraceRequest::SetOptions(1 << 31)),
        Err(Errno::Einval)
    );

    // Set PTRACE_O_EXITKILL | PTRACE_O_TRACEFORK on tracee_kill.
    let opts = PTRACE_O_EXITKILL | PTRACE_O_TRACEFORK;
    assert_eq!(
        table.ptrace(tracer, tracee_kill, PtraceRequest::SetOptions(opts)),
        Ok(PtraceResponse::Ok)
    );
    assert_eq!(table.options_of(tracee_kill), Ok(opts));

    // Attach to tracee_free without EXITKILL; PTRACE_INTERRUPT fails with EIO because not seized.
    table.ptrace(tracer, tracee_free, PtraceRequest::Attach).unwrap();
    assert_eq!(
        table.ptrace(tracer, tracee_free, PtraceRequest::Interrupt),
        Err(Errno::Eio)
    );
    assert_eq!(table.verify_invariants(), Ok(()));

    // Tracer exit kills tracee_kill (-SIGKILL) and detaches/resumes tracee_free.
    assert_eq!(table.deliver_exit(tracer, 0), Ok(2));
    assert_eq!(
        table.state_of(tracee_kill),
        Ok(TraceeState::Exited {
            code: -SIGKILL.cast_signed()
        })
    );
    assert_eq!(table.tracer_of(tracee_kill), Ok(None));
    assert_eq!(table.state_of(tracee_free), Ok(TraceeState::Running));
    assert_eq!(table.tracer_of(tracee_free), Ok(None));
    assert_eq!(table.verify_invariants(), Ok(()));
}
