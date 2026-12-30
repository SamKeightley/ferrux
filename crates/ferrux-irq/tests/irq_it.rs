use ferrux_irq::{Hwirq, IrqDomain, IrqTrigger, Virq};
use ferrux_types::Errno;

#[test]
fn hwirq_virq_bijection_and_double_map_rejection() {
    let mut dom: IrqDomain<2> = IrqDomain::new();

    assert_eq!(dom.map(Virq(10), Hwirq(100), IrqTrigger::LevelHigh), Ok(()));
    assert_eq!(dom.map(Virq(10), Hwirq(101), IrqTrigger::EdgeRising), Err(Errno::Eexist));
    assert_eq!(dom.map(Virq(11), Hwirq(100), IrqTrigger::EdgeFalling), Err(Errno::Eexist));
    assert_eq!(dom.map(Virq(11), Hwirq(101), IrqTrigger::EdgeBoth), Ok(()));
    assert_eq!(dom.map(Virq(12), Hwirq(102), IrqTrigger::LevelLow), Err(Errno::Enospc));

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
fn hash_state_independent_of_insertion_order() {
    let mut d1: IrqDomain = IrqDomain::new();
    let mut d2: IrqDomain = IrqDomain::new();

    assert_eq!(d1.map(Virq(1), Hwirq(10), IrqTrigger::LevelHigh), Ok(()));
    assert_eq!(d1.map(Virq(2), Hwirq(20), IrqTrigger::EdgeRising), Ok(()));

    assert_eq!(d2.map(Virq(2), Hwirq(20), IrqTrigger::EdgeRising), Ok(()));
    assert_eq!(d2.map(Virq(1), Hwirq(10), IrqTrigger::LevelHigh), Ok(()));

    assert_eq!(d1.state_hash(), d2.state_hash());
}
EOF
