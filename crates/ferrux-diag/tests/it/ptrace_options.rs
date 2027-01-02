use ferrux_diag::ptrace::{
    PTRACE_O_EXITKILL, PTRACE_O_TRACEFORK, PTRACE_O_TRACESYSGOOD, PtraceOptions, PtraceRequest,
    PtraceTable, RegSet, StopReason, TraceeState,
};
use ferrux_types::{Errno, Pid, VirtAddr};

#[test]
fn seize_interrupt_options_and_invariants() {
    let opts =
        PtraceOptions::from_raw(PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_EXITKILL)
            .expect("valid options");
    assert!(opts.contains(PTRACE_O_TRACESYSGOOD));
    assert!(opts.contains(PTRACE_O_TRACEFORK));
    assert!(opts.contains(PTRACE_O_EXITKILL));
    assert_eq!(PtraceOptions::from_raw(1 << 31), Err(Errno::Einval));

    let mut tbl: PtraceTable<4, 32> = PtraceTable::new();
    let tracer = Pid(10);
    let tracee = Pid(20);
    tbl.register_process(tracer, VirtAddr(0x1000), RegSet::default())
        .expect("tracer");
    tbl.register_process(tracee, VirtAddr(0x2000), RegSet::default())
        .expect("tracee");

    // Regular attach cannot be interrupted via PTRACE_INTERRUPT.
    tbl.ptrace(tracer, tracee, PtraceRequest::Attach)
        .expect("attach");
    assert_eq!(tbl.is_seized(tracee), Ok(false));
    assert_eq!(tbl.interrupt(tracer, tracee), Err(Errno::Eio));
    tbl.ptrace(tracer, tracee, PtraceRequest::Detach { signal: 15 })
        .expect("detach");
    assert_eq!(tbl.take_pending_signal(tracee), Ok(15));
    assert_eq!(tbl.take_pending_signal(tracee), Ok(0));

    // Seize allows PTRACE_INTERRUPT -> StopReason::SeizeStop.
    tbl.ptrace(tracer, tracee, PtraceRequest::Seize)
        .expect("seize");
    assert_eq!(tbl.is_seized(tracee), Ok(true));
    assert_eq!(tbl.state_of(tracee), Ok(TraceeState::Running));
    assert_eq!(tbl.interrupt(tracer, tracee), Ok(()));
    assert_eq!(
        tbl.state_of(tracee),
        Ok(TraceeState::Stopped {
            stop: StopReason::SeizeStop
        })
    );
    assert_eq!(tbl.verify_invariants(), Ok(()));
}
