#![forbid(unsafe_code)]

use ferrux_epoll::{
    EpollEvent, EpollFlags, EpollInstance, EpollTable, MAX_EPOLL_INSTANCES, MAX_EPOLL_WATCHES,
};
use ferrux_types::{DeterministicHasher, Errno, Fd};

fn hash_instance(inst: &EpollInstance) -> u64 {
    let mut h = DeterministicHasher::new();
    inst.hash_state(&mut h);
    h.finish()
}

fn hash_table(table: &EpollTable) -> u64 {
    let mut h = DeterministicHasher::new();
    table.hash_state(&mut h);
    h.finish()
}

#[test]
fn flags_parsing_and_effective_interest() {
    let empty = EpollFlags::empty();
    assert!(empty.is_empty());
    assert!(!empty.is_edge_triggered());
    assert!(!empty.is_oneshot());

    let unknown_bit = 1u32 << 20;
    assert_eq!(EpollFlags::from_bits(unknown_bit), None);
    assert_eq!(
        EpollFlags::from_bits_truncate(EpollFlags::EPOLLIN.bits() | unknown_bit),
        EpollFlags::EPOLLIN
    );

    let mut flags = EpollFlags::EPOLLIN;
    flags |= EpollFlags::EPOLLET | EpollFlags::EPOLLONESHOT;
    assert!(flags.is_edge_triggered());
    assert!(flags.is_oneshot());
    assert!(flags.contains(EpollFlags::EPOLLIN));
    assert!(flags.intersects(EpollFlags::EPOLLET));
    assert_eq!(flags.readiness_bits(), EpollFlags::EPOLLIN);

    let eff = flags.effective_interest();
    assert!(eff.contains(EpollFlags::EPOLLIN));
    assert!(eff.contains(EpollFlags::EPOLLERR));
    assert!(eff.contains(EpollFlags::EPOLLHUP));
    assert!(!eff.is_edge_triggered());
    assert!(!eff.is_oneshot());

    flags &= EpollFlags::EPOLLIN | EpollFlags::EPOLLOUT;
    assert_eq!(flags, EpollFlags::EPOLLIN);
}

#[test]
fn interest_list_crud_capacity_and_sorted_order() -> Result<(), Errno> {
    let mut ep = EpollInstance::default();
    assert!(ep.is_empty());
    assert_eq!(ep.capacity(), MAX_EPOLL_WATCHES);

    for i in (0..MAX_EPOLL_WATCHES).rev() {
        let fd = Fd(u32::try_from(i).map_err(|_| Errno::Einval)?);
        ep.ctl_add(fd, EpollEvent::new(EpollFlags::EPOLLIN, u64::from(fd.0)))?;
    }
    assert_eq!(ep.len(), MAX_EPOLL_WATCHES);
    assert_eq!(
        ep.ctl_add(Fd(500), EpollEvent::new(EpollFlags::EPOLLIN, 500)),
        Err(Errno::Enospc)
    );
    assert_eq!(
        ep.ctl_add(Fd(0), EpollEvent::new(EpollFlags::EPOLLIN, 999)),
        Err(Errno::Eexist)
    );

    ep.ctl_del(Fd(10))?;
    assert_eq!(ep.len(), MAX_EPOLL_WATCHES.saturating_sub(1));
    assert_eq!(ep.ctl_del(Fd(10)), Err(Errno::Enoent));
    assert_eq!(
        ep.ctl_mod(Fd(10), EpollEvent::new(EpollFlags::EPOLLOUT, 10)),
        Err(Errno::Enoent)
    );

    ep.ctl_add(Fd(500), EpollEvent::new(EpollFlags::EPOLLOUT, 500))?;
    assert_eq!(ep.len(), MAX_EPOLL_WATCHES);
    assert_eq!(
        ep.get(Fd(500)),
        Some(EpollEvent::new(EpollFlags::EPOLLOUT, 500))
    );
    ep.verify_invariants()
}

#[test]
fn level_triggered_masking_and_always_reported_err_hup() -> Result<(), Errno> {
    let mut ep = EpollInstance::new();
    ep.ctl_add(Fd(20), EpollEvent::new(EpollFlags::EPOLLIN, 20))?;
    ep.ctl_add(Fd(5), EpollEvent::new(EpollFlags::EPOLLOUT, 5))?;
    ep.ctl_add(Fd(12), EpollEvent::new(EpollFlags::empty(), 12))?;

    let mut zero: [EpollEvent; 0] = [];
    assert_eq!(ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut zero), 0);

    let mut out = [EpollEvent::empty(); 4];
    let n1 = ep.poll_ready(
        |fd| match fd.0 {
            5 => EpollFlags::EPOLLIN, // unrequested
            12 => EpollFlags::EPOLLHUP | EpollFlags::EPOLLIN,
            20 => EpollFlags::EPOLLIN | EpollFlags::EPOLLERR,
            _ => EpollFlags::empty(),
        },
        &mut out,
    );
    assert_eq!(n1, 2);
    assert_eq!(
        out.first().copied(),
        Some(EpollEvent::new(EpollFlags::EPOLLHUP, 12))
    );
    assert_eq!(
        out.get(1).copied(),
        Some(EpollEvent::new(
            EpollFlags::EPOLLIN | EpollFlags::EPOLLERR,
            20
        ))
    );

    // Level-triggered stays ready on subsequent polls.
    let n2 = ep.poll_ready(
        |fd| match fd.0 {
            20 => EpollFlags::EPOLLIN,
            _ => EpollFlags::empty(),
        },
        &mut out,
    );
    assert_eq!(n2, 1);
    assert_eq!(
        out.first().copied(),
        Some(EpollEvent::new(EpollFlags::EPOLLIN, 20))
    );
    ep.verify_invariants()
}

#[test]
fn edge_triggered_rising_bits_truncation_and_ctl_mod_reset() -> Result<(), Errno> {
    let mut ep = EpollInstance::new();
    let et_in_out = EpollFlags::EPOLLIN | EpollFlags::EPOLLOUT | EpollFlags::EPOLLET;
    ep.ctl_add(Fd(1), EpollEvent::new(et_in_out, 1))?;
    ep.ctl_add(
        Fd(2),
        EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLET, 2),
    )?;

    // Output buffer of length 1 preserves Fd(2)'s pending edge.
    let mut one = [EpollEvent::empty(); 1];
    assert_eq!(ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut one), 1);
    assert_eq!(
        one.first().copied(),
        Some(EpollEvent::new(EpollFlags::EPOLLIN, 1))
    );

    // Next poll delivers Fd(2); Fd(1) stays suppressed (1 -> 1).
    assert_eq!(ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut one), 1);
    assert_eq!(
        one.first().copied(),
        Some(EpollEvent::new(EpollFlags::EPOLLIN, 2))
    );

    // Steady ready state produces nothing.
    let mut two = [EpollEvent::empty(); 2];
    assert_eq!(ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut two), 0);

    // New rising bit (EPOLLOUT) on Fd(1) triggers again.
    assert_eq!(
        ep.poll_ready(
            |fd| {
                if fd == Fd(1) {
                    EpollFlags::EPOLLIN | EpollFlags::EPOLLOUT
                } else {
                    EpollFlags::EPOLLIN
                }
            },
            &mut two,
        ),
        1
    );
    assert_eq!(
        two.first().copied(),
        Some(EpollEvent::new(
            EpollFlags::EPOLLIN | EpollFlags::EPOLLOUT,
            1
        ))
    );

    // `ctl_mod` resets edge state so currently-ready Fd(2) reports again.
    ep.ctl_mod(
        Fd(2),
        EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLET, 22),
    )?;
    assert_eq!(
        ep.poll_ready(
            |fd| if fd == Fd(2) {
                EpollFlags::EPOLLIN
            } else {
                EpollFlags::empty()
            },
            &mut two,
        ),
        1
    );
    assert_eq!(
        two.first().copied(),
        Some(EpollEvent::new(EpollFlags::EPOLLIN, 22))
    );
    ep.verify_invariants()
}

#[test]
fn oneshot_and_et_disarm_and_rearm_via_ctl_mod() -> Result<(), Errno> {
    let mut ep = EpollInstance::new();
    let flags = EpollFlags::EPOLLIN | EpollFlags::EPOLLET | EpollFlags::EPOLLONESHOT;
    ep.ctl_add(Fd(4), EpollEvent::new(flags, 40))?;
    assert_eq!(ep.is_armed(Fd(4)), Some(true));
    assert_eq!(ep.is_armed(Fd(99)), None);

    let mut out = [EpollEvent::empty(); 2];
    assert_eq!(ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out), 1);
    assert_eq!(ep.is_armed(Fd(4)), Some(false));

    // Even dropping and rising again while disarmed must not fire.
    assert_eq!(ep.poll_ready(|_| EpollFlags::empty(), &mut out), 0);
    assert_eq!(ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out), 0);

    // Re-arming via `ctl_mod` restores delivery.
    ep.ctl_mod(Fd(4), EpollEvent::new(flags, 41))?;
    assert_eq!(ep.is_armed(Fd(4)), Some(true));
    assert_eq!(ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out), 1);
    assert_eq!(out.first().map(|e| e.data), Some(41));
    assert_eq!(ep.is_armed(Fd(4)), Some(false));
    ep.verify_invariants()
}

#[test]
fn table_generational_slot_reuse_and_capacity() -> Result<(), Errno> {
    let mut table = EpollTable::default();
    assert!(table.is_empty());

    let mut ids = [None; MAX_EPOLL_INSTANCES];
    for slot in &mut ids {
        *slot = Some(table.create()?);
    }
    assert_eq!(table.len(), MAX_EPOLL_INSTANCES);
    assert!(table.create().is_err());

    let victim = ids.first().copied().flatten().ok_or(Errno::Einval)?;
    table.ctl_add(victim, Fd(3), EpollEvent::new(EpollFlags::EPOLLIN, 33))?;
    let before_remove = hash_table(&table);

    assert!(table.remove(victim).is_some());
    assert_eq!(table.len(), MAX_EPOLL_INSTANCES.saturating_sub(1));
    assert!(table.get(victim).is_none());
    assert!(table.get_mut(victim).is_none());
    assert!(table.remove(victim).is_none());

    let mut out = [EpollEvent::empty(); 2];
    assert_eq!(
        table.ctl_add(victim, Fd(4), EpollEvent::new(EpollFlags::EPOLLIN, 44)),
        Err(Errno::Ebadf)
    );
    assert_eq!(
        table.ctl_mod(victim, Fd(3), EpollEvent::new(EpollFlags::EPOLLOUT, 33)),
        Err(Errno::Ebadf)
    );
    assert_eq!(table.ctl_del(victim, Fd(3)), Err(Errno::Ebadf));
    assert_eq!(
        table.poll_ready(victim, |_| EpollFlags::EPOLLIN, &mut out),
        Err(Errno::Ebadf)
    );

    // Reallocate reuses the exact slot index with a strictly different generation.
    let reused = table.create()?;
    assert_eq!(reused.index(), victim.index());
    assert_ne!(reused.generation(), victim.generation());
    assert_ne!(hash_table(&table), before_remove);

    // Stale handle must still be rejected and cannot perturb the new instance.
    assert_eq!(
        table.ctl_add(victim, Fd(7), EpollEvent::new(EpollFlags::EPOLLIN, 77)),
        Err(Errno::Ebadf)
    );
    assert_eq!(
        table.poll_ready(reused, |_| EpollFlags::EPOLLIN, &mut out)?,
        0
    );
    table.ctl_add(reused, Fd(7), EpollEvent::new(EpollFlags::EPOLLIN, 700))?;
    assert_eq!(
        table.poll_ready(reused, |_| EpollFlags::EPOLLIN, &mut out)?,
        1
    );
    assert_eq!(out.first().map(|e| e.data), Some(700));
    table.verify_invariants()
}

#[test]
fn hash_state_order_independence() -> Result<(), Errno> {
    let mut a = EpollInstance::new();
    let mut b = EpollInstance::new();

    for (fd, data) in [(Fd(9), 90u64), (Fd(2), 20), (Fd(5), 50)] {
        a.ctl_add(fd, EpollEvent::new(EpollFlags::EPOLLIN, data))?;
    }
    for (fd, data) in [(Fd(2), 20u64), (Fd(5), 50), (Fd(9), 90)] {
        b.ctl_add(fd, EpollEvent::new(EpollFlags::EPOLLIN, data))?;
    }
    assert_eq!(hash_instance(&a), hash_instance(&b));

    let mut out = [EpollEvent::empty(); 4];
    assert_eq!(
        a.poll_ready(
            |fd| if fd == Fd(2) {
                EpollFlags::EPOLLIN
            } else {
                EpollFlags::empty()
            },
            &mut out
        ),
        1
    );
    assert_ne!(hash_instance(&a), hash_instance(&b));
    assert_eq!(
        b.poll_ready(
            |fd| if fd == Fd(2) {
                EpollFlags::EPOLLIN
            } else {
                EpollFlags::empty()
            },
            &mut out
        ),
        1
    );
    assert_eq!(hash_instance(&a), hash_instance(&b));
    Ok(())
}
