use ferrux_diag::perf::{EventKind, PerfConfig, PerfIoctl, PerfSample, PerfScope, PerfTable};
use ferrux_types::{Errno, LogicalTick, Pid};

#[test]
fn ioctl_lifecycle_period_scaling_and_group_teardown() {
    let mut perf: PerfTable<8, 4> = PerfTable::new();
    let leader = perf
        .open(
            PerfConfig::new(EventKind::Cycles)
                .with_pid(Pid(5))
                .with_disabled(true)
                .with_sample_period(100),
            None,
            LogicalTick(0),
        )
        .expect("open leader");
    let member = perf
        .open(
            PerfConfig::new(EventKind::Instructions)
                .with_pid(Pid(5))
                .with_disabled(true),
            Some(leader),
            LogicalTick(0),
        )
        .expect("open member");

    // Reject zero period.
    assert_eq!(
        perf.ioctl(
            leader,
            PerfIoctl::Period(0),
            PerfScope::Single,
            LogicalTick(1)
        ),
        Err(Errno::Einval)
    );

    // Enable whole group via ioctl.
    assert!(
        perf.ioctl(leader, PerfIoctl::Enable, PerfScope::Group, LogicalTick(10))
            .is_ok()
    );
    assert!(
        perf.record(leader, 120, LogicalTick(20), 0x401000)
            .expect("sample")
    );

    // Pause output (not running) for ticks 20..40, then read scaled value.
    assert!(
        perf.ioctl(
            leader,
            PerfIoctl::PauseOutput(true),
            PerfScope::Single,
            LogicalTick(20)
        )
        .is_ok()
    );
    let snap = perf.read(leader, LogicalTick(40)).expect("read");
    assert_eq!(snap.time_enabled, 30);
    assert_eq!(snap.time_running, 10);
    assert_eq!(snap.scaled_value(), 360);

    // Change sample period and emit new sample after resuming.
    assert!(
        perf.ioctl(
            leader,
            PerfIoctl::PauseOutput(false),
            PerfScope::Single,
            LogicalTick(40)
        )
        .is_ok()
    );
    assert!(
        perf.ioctl(
            leader,
            PerfIoctl::Period(50),
            PerfScope::Single,
            LogicalTick(40)
        )
        .is_ok()
    );
    assert!(
        perf.record(leader, 60, LogicalTick(50), 0x402000)
            .expect("sample2")
    );

    let mut samples = [PerfSample {
        id: leader,
        kind: EventKind::Cycles,
        tick: LogicalTick(0),
        value: 0,
        period: 0,
        ip: 0,
    }; 4];
    let drained = perf.drain_samples(&mut samples);
    assert_eq!(drained, 2);
    assert_eq!(samples[0].period, 100);
    assert_eq!(samples[1].period, 50);
    assert_eq!(perf.sample_count(), 0);
    assert_eq!(perf.verify_invariants(), Ok(()));

    // Close member and leader atomically via group teardown.
    assert_eq!(perf.detach_and_close_group(member), Ok(2));
    assert!(perf.is_empty());
    assert_eq!(perf.verify_invariants(), Ok(()));
}
