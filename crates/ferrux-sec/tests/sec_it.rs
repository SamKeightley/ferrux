use ferrux_sec::{
    BpfInsn, Cap, CapSet, DefaultAllowPolicy, LsmDecision, LsmHook, LsmPolicy, ProcessCaps,
    SeccompAction, SeccompArch, SeccompData, SeccompFilter, SeccompState, StrictPolicy,
};
use ferrux_types::{DeterministicHasher, Errno, Pid, Uid};

fn sample_data(nr: u32, arch: SeccompArch, arg0: u64) -> SeccompData {
    SeccompData {
        nr,
        arch,
        instruction_pointer: 0x0000_5555_0000_1234,
        args: [arg0, 0, 0, 0, 0, 0],
    }
}

fn build_arch_and_syscall_filter() -> Result<SeccompFilter, Errno> {
    // Allow read(0) and exit_group(231) on x86_64; return EPERM on write(1);
    // trace openat(257); kill on wrong architecture or anything else.
    SeccompFilter::new(&[
        // 0: load arch
        BpfInsn::LoadAbs {
            offset: SeccompData::OFFSET_ARCH,
        },
        // 1: if arch == x86_64 jump to 3 (+1), else jump to 2 (+0)
        BpfInsn::JumpEq {
            imm: SeccompArch::X86_64.raw(),
            jt: 1,
            jf: 0,
        },
        // 2: kill wrong arch
        BpfInsn::Ret(SeccompAction::Kill),
        // 3: load syscall nr
        BpfInsn::LoadAbs {
            offset: SeccompData::OFFSET_NR,
        },
        // 4: if nr == 0 -> Allow (6)
        BpfInsn::JumpEq {
            imm: 0,
            jt: 1,
            jf: 0,
        },
        // 5: if nr == 1 -> Eperm (7), else check next (8)
        BpfInsn::JumpEq {
            imm: 1,
            jt: 1,
            jf: 2,
        },
        // 6:
        BpfInsn::Ret(SeccompAction::Allow),
        // 7:
        BpfInsn::Ret(SeccompAction::Errno(Errno::Eperm)),
        // 8: if nr == 257 -> Trace(42) (9), else check exit_group (10)
        BpfInsn::JumpEq {
            imm: 257,
            jt: 0,
            jf: 1,
        },
        // 9:
        BpfInsn::Ret(SeccompAction::Trace(42)),
        // 10: if nr == 231 -> Allow (11), else Kill (12)
        BpfInsn::JumpEq {
            imm: 231,
            jt: 0,
            jf: 1,
        },
        // 11:
        BpfInsn::Ret(SeccompAction::Allow),
        // 12:
        BpfInsn::Ret(SeccompAction::Kill),
    ])
}

#[test]
fn capability_lifecycle_and_exec_transform() -> Result<(), Errno> {
    let mut inh = CapSet::empty();
    inh.insert(Cap::CapNetBindService);
    inh.insert(Cap::CapKill);

    let mut caps = ProcessCaps::new(CapSet::empty(), inh, inh, CapSet::all())?;
    assert_eq!(caps.verify_invariants(), Ok(()));

    caps.raise_effective(Cap::CapKill)?;
    assert!(caps.has_effective(Cap::CapKill));

    caps.drop_effective(Cap::CapKill);
    assert!(!caps.has_effective(Cap::CapKill));
    assert!(caps.permitted().contains(Cap::CapKill));

    caps.drop_permitted(Cap::CapKill);
    assert!(!caps.permitted().contains(Cap::CapKill));

    // Exec transform grants intersection of inheritable + bounded file permitted.
    let mut file_perm = CapSet::empty();
    file_perm.insert(Cap::CapNetRaw);
    let mut file_inh = CapSet::empty();
    file_inh.insert(Cap::CapNetBindService);

    caps.exec_transform(file_perm, file_inh, true)?;
    assert!(caps.effective().contains(Cap::CapNetBindService));
    assert!(caps.effective().contains(Cap::CapNetRaw));
    assert!(!caps.effective().contains(Cap::CapKill));
    assert_eq!(caps.verify_invariants(), Ok(()));

    // Bounding drop requires CAP_SETPCAP.
    assert_eq!(caps.drop_bounding(Cap::CapSysAdmin), Err(Errno::Eperm));
    let mut root = ProcessCaps::privileged();
    root.drop_bounding(Cap::CapSysAdmin)?;
    assert!(!root.bounding().contains(Cap::CapSysAdmin));
    assert_eq!(root.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn seccomp_filter_evaluates_all_actions() -> Result<(), Errno> {
    let filter = build_arch_and_syscall_filter()?;
    assert_eq!(filter.verify_invariants(), Ok(()));

    assert_eq!(
        filter.eval(&sample_data(0, SeccompArch::X86_64, 0))?,
        SeccompAction::Allow
    );
    assert_eq!(
        filter.eval(&sample_data(1, SeccompArch::X86_64, 0))?,
        SeccompAction::Errno(Errno::Eperm)
    );
    assert_eq!(
        filter.eval(&sample_data(257, SeccompArch::X86_64, 0))?,
        SeccompAction::Trace(42)
    );
    assert_eq!(
        filter.eval(&sample_data(231, SeccompArch::X86_64, 0))?,
        SeccompAction::Allow
    );
    assert_eq!(
        filter.eval(&sample_data(999, SeccompArch::X86_64, 0))?,
        SeccompAction::Kill
    );
    assert_eq!(
        filter.eval(&sample_data(0, SeccompArch::Aarch64, 0))?,
        SeccompAction::Kill
    );
    Ok(())
}

#[test]
fn seccomp_alu_and_arg_word_inspection() -> Result<(), Errno> {
    // Reject arg0 when (arg0 & 0x0f) > 5 after shifting.
    let filter: SeccompFilter = SeccompFilter::new(&[
        BpfInsn::LoadAbs {
            offset: SeccompData::OFFSET_ARGS,
        },
        BpfInsn::AndImm { value: 0xff },
        BpfInsn::RshImm { shift: 4 },
        BpfInsn::AddImm { value: 1 },
        BpfInsn::JumpGt {
            imm: 2,
            jt: 0,
            jf: 1,
        },
        BpfInsn::Ret(SeccompAction::Errno(Errno::Eacces)),
        BpfInsn::Ret(SeccompAction::Allow),
    ])?;

    assert_eq!(
        filter.eval(&sample_data(10, SeccompArch::X86_64, 0x20))?,
        SeccompAction::Errno(Errno::Eacces)
    );
    assert_eq!(
        filter.eval(&sample_data(10, SeccompArch::X86_64, 0x10))?,
        SeccompAction::Allow
    );
    Ok(())
}

#[test]
fn seccomp_stack_precedence_and_nnp_requirement() -> Result<(), Errno> {
    let mut state: SeccompState<4, 64> = SeccompState::new();
    let allow_filter = SeccompFilter::allow_all();
    let errno_filter = SeccompFilter::new(&[BpfInsn::Ret(SeccompAction::Errno(Errno::Eperm))])?;
    let trace_filter = SeccompFilter::new(&[BpfInsn::Ret(SeccompAction::Trace(7))])?;
    let kill_filter = SeccompFilter::new(&[BpfInsn::Ret(SeccompAction::Kill)])?;

    assert_eq!(state.push_filter(allow_filter, false), Err(Errno::Eacces));
    state.set_no_new_privs();
    assert!(state.no_new_privs());

    state.push_filter(allow_filter, false)?;
    state.push_filter(trace_filter, false)?;
    let data = sample_data(0, SeccompArch::X86_64, 0);
    assert_eq!(state.eval(&data)?, SeccompAction::Trace(7));

    state.push_filter(errno_filter, false)?;
    assert_eq!(state.eval(&data)?, SeccompAction::Errno(Errno::Eperm));

    state.push_filter(kill_filter, false)?;
    assert_eq!(state.eval(&data)?, SeccompAction::Kill);
    assert_eq!(state.filter_count(), 4);
    assert_eq!(state.push_filter(allow_filter, false), Err(Errno::Enospc));
    assert_eq!(state.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn lsm_default_allow_and_strict_policies() {
    let allow = DefaultAllowPolicy;
    let strict = StrictPolicy;
    let pid = Pid(42);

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
            cap: Cap::CapNetBindService,
        },
        LsmHook::Syscall { pid, nr: 0 },
    ];

    for hook in hooks {
        assert_eq!(allow.check(hook), LsmDecision::Allow);
        assert_eq!(strict.check(hook), LsmDecision::Allow);
    }

    assert_eq!(
        strict.check(LsmHook::FileOpen {
            pid,
            inode: 7,
            write: true,
            exec: true,
        }),
        LsmDecision::Deny(Errno::Eacces)
    );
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
    assert_eq!(
        strict.check(LsmHook::CapCheck {
            pid,
            cap: Cap::CapSysAdmin,
        }),
        LsmDecision::Deny(Errno::Eperm)
    );
}

#[test]
fn hash_state_is_deterministic_and_state_sensitive() -> Result<(), Errno> {
    let caps1 = ProcessCaps::unprivileged();
    let mut caps2 = ProcessCaps::unprivileged();
    let _ = caps2.drop_bounding(Cap::CapKill); // no-op without CAP_SETPCAP
    let mut root = ProcessCaps::privileged();
    root.drop_bounding(Cap::CapKill)?;

    let hash_caps = |c: &ProcessCaps| {
        let mut h = DeterministicHasher::new();
        c.hash_state(&mut h);
        h.finish()
    };
    assert_eq!(hash_caps(&caps1), hash_caps(&caps2));
    assert_ne!(hash_caps(&caps1), hash_caps(&root));

    let f1 = build_arch_and_syscall_filter()?;
    let f2 = SeccompFilter::allow_all();
    let hash_filter = |f: &SeccompFilter| {
        let mut h = DeterministicHasher::new();
        f.hash_state(&mut h);
        h.finish()
    };
    assert_eq!(hash_filter(&f1), hash_filter(&f1));
    assert_ne!(hash_filter(&f1), hash_filter(&f2));

    let mut h_allow = DeterministicHasher::new();
    DefaultAllowPolicy.hash_state(&mut h_allow);
    let mut h_strict = DeterministicHasher::new();
    StrictPolicy.hash_state(&mut h_strict);
    assert_ne!(h_allow.finish(), h_strict.finish());
    Ok(())
}

#[test]
fn drop_bounding_requires_effective_setpcap_and_cap_bounds() -> Result<(), Errno> {
    assert_eq!(Cap::from_raw(40), Ok(Cap::CapCheckpointRestore));
    assert_eq!(Cap::from_raw(41), Err(Errno::Einval));
    assert_eq!(CapSet::from_raw(1u64 << 41), Err(Errno::Einval));

    // CAP_SETPCAP in permitted only (dropped from effective) must fail drop_bounding with EPERM.
    let mut caps = ProcessCaps::privileged();
    caps.drop_effective(Cap::CapSetpcap);
    assert_eq!(caps.drop_bounding(Cap::CapNetRaw), Err(Errno::Eperm));
    assert!(caps.bounding().contains(Cap::CapNetRaw));

    caps.raise_effective(Cap::CapSetpcap)?;
    caps.drop_bounding(Cap::CapNetRaw)?;
    assert!(!caps.bounding().contains(Cap::CapNetRaw));
    Ok(())
}

#[test]
fn seccomp_state_newest_filter_wins_on_equal_severity() -> Result<(), Errno> {
    let mut state: SeccompState<4, 16> = SeccompState::new();
    state.set_no_new_privs();
    let older = SeccompFilter::new(&[BpfInsn::Ret(SeccompAction::Errno(Errno::Eperm))])?;
    let newer = SeccompFilter::new(&[BpfInsn::Ret(SeccompAction::Errno(Errno::Enoent))])?;
    state.push_filter(older, false)?;
    state.push_filter(newer, false)?;

    let data = sample_data(1, SeccompArch::X86_64, 0);
    assert_eq!(state.eval(&data)?, SeccompAction::Errno(Errno::Enoent));
    Ok(())
}
