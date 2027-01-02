use ferrux_audit::{
    AuditAction, AuditEvent, AuditFilterRule, AuditKind, AuditSubsystem, RateLimit,
};
use ferrux_types::{DeterministicHasher, Errno, LogicalTick, Pid, Uid};

const ARCH_X86_64: u32 = 0xc000_003e;
const ARCH_AARCH64: u32 = 0xc000_00b7;

#[test]
fn filter_rules_suppress_never_and_allow_always() {
    let mut audit: AuditSubsystem<8, 4> = AuditSubsystem::default();

    // Suppress getpid (39) for uid 1000 on x86_64.
    assert_eq!(
        audit.add_rule(AuditFilterRule {
            syscall: Some(39),
            uid: Some(Uid(1000)),
            pid: None,
            arch: Some(ARCH_X86_64),
            action: AuditAction::Never,
        }),
        Ok(0)
    );
    // Explicitly allow all pid 42 events (checked after the Never rule above).
    assert_eq!(
        audit.add_rule(AuditFilterRule {
            syscall: None,
            uid: None,
            pid: Some(Pid(42)),
            arch: None,
            action: AuditAction::Always,
        }),
        Ok(1)
    );

    let suppressed = AuditEvent::new(AuditKind::Syscall, 39, Pid(42), Uid(1000), ARCH_X86_64, true);
    assert_eq!(audit.emit(suppressed, LogicalTick(100)), Ok(None));
    assert_eq!(audit.pending_len(), 0);
    assert_eq!(audit.next_seq(), 1);

    // Different arch does not match the Never rule.
    let other_arch = AuditEvent::new(AuditKind::Syscall, 39, Pid(42), Uid(1000), ARCH_AARCH64, true);
    assert_eq!(audit.emit(other_arch, LogicalTick(200)), Ok(Some(1)));
    assert_eq!(audit.pending_len(), 1);

    // Different uid does not match the Never rule.
    let other_uid = AuditEvent::new(AuditKind::Syscall, 39, Pid(99), Uid(0), ARCH_X86_64, true);
    assert_eq!(audit.emit(other_uid, LogicalTick(300)), Ok(Some(2)));
    assert_eq!(audit.pending_len(), 2);
    assert_eq!(audit.verify_invariants(), Ok(()));
}

#[test]
fn backlog_overflow_tracks_lost_count_and_preserves_fifo() {
    let mut audit: AuditSubsystem<2, 4> = AuditSubsystem::default();

    let e1 = AuditEvent::new(AuditKind::Execve, 59, Pid(10), Uid(0), ARCH_X86_64, true);
    let e2 = AuditEvent::new(AuditKind::Path, 257, Pid(10), Uid(0), ARCH_X86_64, true);
    let e3 = AuditEvent::new(AuditKind::Avc, 257, Pid(10), Uid(1000), ARCH_X86_64, false);

    assert_eq!(audit.emit(e1, LogicalTick(1)), Ok(Some(1)));
    assert_eq!(audit.emit(e2, LogicalTick(2)), Ok(Some(2)));
    assert_eq!(audit.emit(e3, LogicalTick(3)), Err(Errno::Enospc));
    assert_eq!(audit.lost_count(), 1);
    assert_eq!(audit.pending_len(), 2);

    let r1 = audit.pop();
    assert_eq!(r1.map(|r| (r.seq, r.kind)), Some((1, AuditKind::Execve)));

    assert_eq!(audit.emit(e3, LogicalTick(4)), Ok(Some(3)));
    let r2 = audit.pop();
    let r3 = audit.pop();
    assert_eq!(r2.map(|r| (r.seq, r.kind)), Some((2, AuditKind::Path)));
    assert_eq!(r3.map(|r| (r.seq, r.kind)), Some((3, AuditKind::Avc)));
    assert!(audit.pop().is_none());
    assert_eq!(audit.verify_invariants(), Ok(()));
}

#[test]
fn rate_limit_window_drops_excess_and_resets() {
    let limiter = RateLimit::new(1_000, 2);
    let mut audit: AuditSubsystem<8, 2> = AuditSubsystem::new(limiter);
    let ev = AuditEvent::new(AuditKind::UserAuth, 0, Pid(7), Uid(0), ARCH_X86_64, true);

    assert_eq!(audit.emit(ev, LogicalTick(100)), Ok(Some(1)));
    assert_eq!(audit.emit(ev, LogicalTick(500)), Ok(Some(2)));
    assert_eq!(audit.emit(ev, LogicalTick(900)), Err(Errno::Eagain));
    assert_eq!(audit.rate_limited_count(), 1);
    assert_eq!(audit.lost_count(), 1);

    // Advance past window boundary -> counter resets.
    assert_eq!(audit.emit(ev, LogicalTick(1_000)), Ok(Some(3)));
    assert_eq!(audit.pending_len(), 3);
    assert_eq!(audit.verify_invariants(), Ok(()));
}

#[test]
fn deterministic_formatting_and_state_hashing() {
    let mut a1: AuditSubsystem<4, 2> = AuditSubsystem::default();
    let mut a2: AuditSubsystem<4, 2> = AuditSubsystem::default();

    let ev_res = AuditEvent::new(
        AuditKind::ConfigChange,
        0,
        Pid(12),
        Uid(0),
        ARCH_X86_64,
        true,
    )
    .with_message(b"audit_enabled=1");
    assert!(ev_res.is_ok());
    let Ok(ev) = ev_res else {
        return;
    };

    let tick = LogicalTick(2_005_000_000);
    assert_eq!(a1.emit(ev, tick), Ok(Some(1)));
    assert_eq!(a2.emit(ev, tick), Ok(Some(1)));

    let mut h1 = DeterministicHasher::new();
    let mut h2 = DeterministicHasher::new();
    a1.hash_state(&mut h1);
    a2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
    assert_eq!(a1.state_hash(), a2.state_hash());

    // Undersized buffer returns Enospc without consuming the record.
    let mut tiny = [0u8; 8];
    assert_eq!(a1.pop_formatted(&mut tiny), Err(Errno::Enospc));
    assert_eq!(a1.pending_len(), 1);

    let mut buf1 = [0u8; 256];
    let mut buf2 = [0u8; 256];
    let len1 = a1.pop_formatted(&mut buf1);
    let len2 = a2.pop_formatted(&mut buf2);
    assert_eq!(len1, len2);
    assert!(matches!(len1, Ok(Some(_))));
    if let Ok(Some(n)) = len1 {
        let s1 = buf1.get(0..n).and_then(|b| core::str::from_utf8(b).ok());
        let s2 = buf2.get(0..n).and_then(|b| core::str::from_utf8(b).ok());
        assert_eq!(s1, s2);
        assert_eq!(
            s1,
            Some(
                "type=CONFIG_CHANGE msg=audit(2.005:1): arch=0xc000003e syscall=0 success=yes pid=12 uid=0 msg=\"audit_enabled=1\"\n"
            )
        );
    }
    assert!(a1.is_empty());
}

#[test]
fn immutable_lock_status_and_rule_removal() {
    let mut audit: AuditSubsystem<4, 4> = AuditSubsystem::default();

    let r0 = AuditFilterRule {
        syscall: Some(1),
        uid: None,
        pid: None,
        arch: None,
        action: AuditAction::Never,
    };
    let r1 = AuditFilterRule {
        syscall: Some(2),
        uid: None,
        pid: None,
        arch: None,
        action: AuditAction::Always,
    };
    assert_eq!(audit.add_rule(r0), Ok(0));
    assert_eq!(audit.add_rule(r1), Ok(1));
    assert_eq!(audit.remove_rule(0), Ok(r0));
    assert_eq!(audit.rule_count(), 1);
    assert_eq!(audit.remove_rule(1), Err(Errno::Enoent));

    // Verify from_code round-trip.
    assert_eq!(AuditKind::from_code(AuditKind::Syscall.code()), Some(AuditKind::Syscall));
    assert_eq!(AuditKind::from_code(9999), None);

    let before = audit.state_hash();
    assert_eq!(audit.try_set_enabled(false), Ok(()));
    assert!(!audit.is_enabled());
    assert_eq!(audit.try_set_enabled(true), Ok(()));

    // Locking immutable keeps auditing enabled and rejects further toggles/rule removals.
    audit.lock_immutable();
    assert!(audit.is_locked());
    assert!(audit.is_enabled());
    assert_ne!(audit.state_hash(), before);
    assert_eq!(audit.try_set_enabled(false), Err(Errno::Eperm));
    assert_eq!(audit.remove_rule(0), Err(Errno::Eperm));

    let status = audit.status();
    assert!(status.enabled);
    assert!(status.locked);
    assert_eq!(status.rule_count, 1);
    assert_eq!(status.backlog_limit, 4);
    assert_eq!(audit.verify_invariants(), Ok(()));
}
