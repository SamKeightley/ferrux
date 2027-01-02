use ferrux_soc::irq::{CpuMask, Hwirq, IrqDispatch, IrqDomain, IrqTrigger, Virq};
use ferrux_types::Errno;

#[test]
fn hwirq_virq_bijection_and_double_map_rejection() {
    let mut dom: IrqDomain<2> = IrqDomain::new();

    assert_eq!(dom.map(Virq(10), Hwirq(100), IrqTrigger::LevelHigh), Ok(()));
    assert_eq!(
        dom.map(Virq(10), Hwirq(101), IrqTrigger::EdgeRising),
        Err(Errno::Eexist)
    );
    assert_eq!(
        dom.map(Virq(11), Hwirq(100), IrqTrigger::EdgeFalling),
        Err(Errno::Eexist)
    );
    assert_eq!(dom.map(Virq(11), Hwirq(101), IrqTrigger::EdgeBoth), Ok(()));
    assert_eq!(
        dom.map(Virq(12), Hwirq(102), IrqTrigger::LevelLow),
        Err(Errno::Enospc)
    );

    assert_eq!(dom.lookup_virq(Hwirq(100)), Some(Virq(10)));
    assert_eq!(dom.lookup_hwirq(Virq(11)), Some(Hwirq(101)));

    assert_eq!(dom.unmap(Virq(10)), Ok(()));
    assert_eq!(dom.unmap(Virq(10)), Err(Errno::Enoent));
    assert_eq!(dom.lookup_virq(Hwirq(100)), None);
}

#[test]
fn nested_disable_depth_and_unbalanced_enable() {
    let mut dom: IrqDomain = IrqDomain::new();
    let v = Virq(5);
    let hw = Hwirq(50);

    assert_eq!(dom.map(v, hw, IrqTrigger::EdgeRising), Ok(()));
    assert_eq!(dom.enable(v), Err(Errno::Einval));
    assert_eq!(dom.disable(v), Ok(1));
    assert_eq!(dom.disable(v), Ok(2));

    assert_eq!(dom.raise(hw), Ok(()));
    assert_eq!(dom.ack_next_pending(), None);

    assert_eq!(dom.enable(v), Ok(1));
    assert_eq!(dom.ack_next_pending(), None);

    assert_eq!(dom.enable(v), Ok(0));
    assert_eq!(dom.ack_next_pending(), Some(v));
}

#[test]
fn mask_pending_priority_and_eoi_transitions() {
    let mut dom: IrqDomain = IrqDomain::new();
    assert_eq!(dom.map(Virq(20), Hwirq(2), IrqTrigger::LevelHigh), Ok(()));
    assert_eq!(dom.map(Virq(5), Hwirq(1), IrqTrigger::EdgeRising), Ok(()));

    assert_eq!(dom.raise(Hwirq(2)), Ok(()));
    assert_eq!(dom.raise(Hwirq(1)), Ok(()));

    // Mask higher-priority Virq(5); Virq(20) is acked first.
    assert_eq!(dom.mask(Virq(5)), Ok(()));
    assert_eq!(dom.ack_next_pending(), Some(Virq(20)));
    assert_eq!(dom.ack_next_pending(), None);

    // Unmask Virq(5) and ack it.
    assert_eq!(dom.unmask(Virq(5)), Ok(()));
    assert_eq!(dom.ack_next_pending(), Some(Virq(5)));

    // EOI clears in_service; duplicate EOI fails.
    assert_eq!(dom.eoi(Virq(20)), Ok(()));
    assert_eq!(dom.eoi(Virq(20)), Err(Errno::Einval));
    assert_eq!(dom.eoi(Virq(99)), Err(Errno::Enoent));
}

#[test]
fn cpu_mask_bounds_and_affinity_invariants() {
    assert_eq!(CpuMask::single(64), Err(Errno::Einval));
    assert!(!CpuMask::ALL.contains(64));
    assert!(CpuMask::EMPTY.is_empty());

    let mask = CpuMask::single(1).and_then(|m| m.with(3));
    assert!(mask.is_ok());
    if let Ok(m) = mask {
        assert_eq!(m.count(), 2);
        assert_eq!(m.first_cpu(), Some(1));
        assert!(m.contains(1));
        assert!(m.contains(3));
        assert!(!m.contains(0));
        assert_eq!(m.with(64), Err(Errno::Einval));
        assert_eq!(m.without(64), Err(Errno::Einval));
        assert_eq!(m.without(1), CpuMask::single(3));
    }

    let mut dom: IrqDomain = IrqDomain::new();
    assert_eq!(dom.map(Virq(8), Hwirq(80), IrqTrigger::LevelHigh), Ok(()));
    assert_eq!(dom.affinity(Virq(8)), Ok(CpuMask::ALL));
    assert_eq!(
        dom.set_affinity(Virq(8), CpuMask::EMPTY),
        Err(Errno::Einval)
    );
    assert_eq!(dom.set_affinity(Virq(99), CpuMask::ALL), Err(Errno::Enoent));
    assert_eq!(dom.affinity(Virq(99)), Err(Errno::Enoent));
}

#[test]
fn deterministic_per_cpu_dispatch_respects_affinity_mask_and_eoi() {
    let mut dom: IrqDomain = IrqDomain::new();
    assert_eq!(dom.map(Virq(3), Hwirq(30), IrqTrigger::EdgeRising), Ok(()));
    assert_eq!(dom.map(Virq(7), Hwirq(70), IrqTrigger::LevelHigh), Ok(()));
    assert_eq!(
        dom.map(Virq(12), Hwirq(120), IrqTrigger::EdgeFalling),
        Ok(())
    );

    let Ok(cpu1) = CpuMask::single(1) else {
        return;
    };
    let Ok(cpu2) = CpuMask::single(2) else {
        return;
    };
    assert_eq!(dom.set_affinity(Virq(3), cpu1), Ok(()));
    assert_eq!(dom.set_affinity(Virq(7), cpu2), Ok(()));
    assert_eq!(dom.set_affinity(Virq(12), cpu1), Ok(()));

    assert_eq!(dom.raise(Hwirq(30)), Ok(()));
    assert_eq!(dom.raise(Hwirq(70)), Ok(()));
    assert_eq!(dom.raise(Hwirq(120)), Ok(()));
    assert_eq!(dom.pending_count(), 3);
    assert_eq!(dom.in_service_count(), 0);

    // Out-of-range CPU never receives interrupts.
    assert_eq!(dom.dispatch_next_for_cpu(64), None);
    assert!(!dom.is_deliverable(Virq(3), 2));
    assert!(dom.is_deliverable(Virq(3), 1));

    // CPU 2 receives only Virq(7).
    assert_eq!(
        dom.dispatch_next_for_cpu(2),
        Some(IrqDispatch {
            virq: Virq(7),
            hwirq: Hwirq(70),
            trigger: IrqTrigger::LevelHigh,
            cpu: 2,
        })
    );
    assert_eq!(dom.dispatch_next_for_cpu(2), None);
    assert_eq!(dom.pending_count(), 2);
    assert_eq!(dom.in_service_count(), 1);

    // CPU 1 receives lowest-virq eligible line Virq(3), then Virq(12).
    assert_eq!(dom.ack_next_pending_for_cpu(1), Some(Virq(3)));
    assert_eq!(dom.ack_next_pending_for_cpu(1), Some(Virq(12)));
    assert_eq!(dom.ack_next_pending_for_cpu(1), None);
    assert_eq!(dom.pending_count(), 0);
    assert_eq!(dom.in_service_count(), 3);

    // Re-raising an in-service line stays pending until EOI.
    assert_eq!(dom.raise(Hwirq(30)), Ok(()));
    assert_eq!(dom.dispatch_next_for_cpu(1), None);
    assert_eq!(dom.eoi(Virq(3)), Ok(()));
    assert_eq!(dom.ack_next_pending_for_cpu(1), Some(Virq(3)));
}

#[test]
fn hash_state_independent_of_insertion_order_and_tracks_affinity() {
    let mut d1: IrqDomain = IrqDomain::new();
    let mut d2: IrqDomain = IrqDomain::new();

    assert_eq!(d1.map(Virq(1), Hwirq(10), IrqTrigger::LevelHigh), Ok(()));
    assert_eq!(d1.map(Virq(2), Hwirq(20), IrqTrigger::EdgeRising), Ok(()));

    assert_eq!(d2.map(Virq(2), Hwirq(20), IrqTrigger::EdgeRising), Ok(()));
    assert_eq!(d2.map(Virq(1), Hwirq(10), IrqTrigger::LevelHigh), Ok(()));

    assert_eq!(d1.state_hash(), d2.state_hash());

    if let Ok(cpu0) = CpuMask::single(0) {
        assert_eq!(d1.set_affinity(Virq(1), cpu0), Ok(()));
        assert_ne!(d1.state_hash(), d2.state_hash());
    }
}
