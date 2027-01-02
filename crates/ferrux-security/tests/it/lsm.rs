use ferrux_security::cred::{
    CAP_LAST_CAP, CAP_NET_BIND_SERVICE, CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_SYS_PTRACE,
    CAP_SYS_RAWIO,
};
use ferrux_security::lsm::{
    CAP_BPF, CAP_MAC_ADMIN, CAP_MAC_OVERRIDE, CAP_SYS_BOOT, DefaultAllowPolicy, LsmDecision,
    LsmHook, LsmPolicy, StrictPolicy, is_strict_restricted_cap,
};
use ferrux_types::{DeterministicHasher, Errno, Pid, Uid};

#[test]
fn lsm_default_allow_and_strict_policies() {
    let allow = DefaultAllowPolicy;
    let strict = StrictPolicy;
    let pid = Pid(42);

    assert_eq!(allow.verify_invariants(), Ok(()));
    assert_eq!(strict.verify_invariants(), Ok(()));

    let hooks = [
        LsmHook::TaskAlloc { pid },
        LsmHook::TaskExec {
            pid,
            uid: Uid(1000),
            no_new_privs: true,
        },
        LsmHook::FileOpen {
            pid,
            inode: 7,
            write: true,
            exec: false,
        },
        LsmHook::SocketCreate {
            pid,
            family: 2,
            sock_type: 1,
        },
        LsmHook::CapCheck {
            pid,
            cap: CAP_NET_BIND_SERVICE,
        },
        LsmHook::Syscall { pid, nr: 0 },
    ];

    for hook in hooks {
        let allow_decision = allow.check(hook);
        let strict_decision = strict.check(hook);
        assert_eq!(allow_decision, LsmDecision::Allow);
        assert_eq!(strict_decision, LsmDecision::Allow);
        assert!(allow_decision.is_allowed());
        assert_eq!(strict_decision.into_result(), Ok(()));
    }

    let wx = strict.check(LsmHook::FileOpen {
        pid,
        inode: 7,
        write: true,
        exec: true,
    });
    assert_eq!(wx, LsmDecision::Deny(Errno::Eacces));
    assert!(!wx.is_allowed());
    assert_eq!(wx.into_result(), Err(Errno::Eacces));

    assert_eq!(
        strict.check(LsmHook::PtraceAccess {
            tracer: pid,
            target: Pid(1),
        }),
        LsmDecision::Deny(Errno::Eperm)
    );
    assert_eq!(
        strict.check(LsmHook::BpfLoad { pid }),
        LsmDecision::Deny(Errno::Eperm)
    );

    for cap in [
        CAP_SYS_MODULE,
        CAP_SYS_RAWIO,
        CAP_SYS_PTRACE,
        CAP_SYS_ADMIN,
        CAP_SYS_BOOT,
        CAP_MAC_OVERRIDE,
        CAP_MAC_ADMIN,
        CAP_BPF,
    ] {
        assert!(is_strict_restricted_cap(cap));
        assert_eq!(
            strict.check(LsmHook::CapCheck { pid, cap }),
            LsmDecision::Deny(Errno::Eperm)
        );
    }

    assert_eq!(
        strict.check(LsmHook::CapCheck {
            pid,
            cap: CAP_LAST_CAP.saturating_add(1),
        }),
        LsmDecision::Deny(Errno::Einval)
    );
}

#[test]
fn lsm_hash_state_is_deterministic_and_policy_sensitive() {
    let hash_policy = |policy: &dyn LsmPolicy| {
        let mut h = DeterministicHasher::new();
        policy.hash_state(&mut h);
        h.finish()
    };

    assert_eq!(
        hash_policy(&DefaultAllowPolicy),
        hash_policy(&DefaultAllowPolicy)
    );
    assert_eq!(hash_policy(&StrictPolicy), hash_policy(&StrictPolicy));
    assert_ne!(hash_policy(&DefaultAllowPolicy), hash_policy(&StrictPolicy));
}
