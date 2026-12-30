use ferrux_seccomp::{
    BPF_ADD, BPF_JEQ, BPF_JGE, BpfInsn, OFFSET_ARGS, OFFSET_NR, SECCOMP_RET_ALLOW,
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG,
    SECCOMP_RET_TRACE, SECCOMP_RET_TRAP, SYS_EXIT_X86_64, SYS_READ_X86_64,
    SYS_RT_SIGRETURN_X86_64, SYS_WRITE_X86_64, SeccompAction, SeccompData, SeccompError,
    SeccompFilter, SeccompMode, SeccompStack,
};

const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

#[test]
fn strict_mode_allows_only_four_syscalls() {
    let mut stack = SeccompStack::new();
    assert_eq!(stack.mode(), SeccompMode::Disabled);
    assert_eq!(
        stack.evaluate(&SeccompData::new(59, AUDIT_ARCH_X86_64)),
        Ok(SeccompAction::Allow)
    );

    assert!(stack.enable_strict().is_ok());
    assert_eq!(stack.mode(), SeccompMode::Strict);

    for allowed in [
        SYS_READ_X86_64,
        SYS_WRITE_X86_64,
        SYS_RT_SIGRETURN_X86_64,
        SYS_EXIT_X86_64,
    ] {
        assert_eq!(
            stack.evaluate(&SeccompData::new(allowed, AUDIT_ARCH_X86_64)),
            Ok(SeccompAction::Allow)
        );
    }

    for denied in [2, 3, 59, 100, -1] {
        assert_eq!(
            stack.evaluate(&SeccompData::new(denied, AUDIT_ARCH_X86_64)),
            Ok(SeccompAction::KillThread)
        );
    }
}

#[test]
fn classic_bpf_syscall_allow_and_deny_rules() {
    // 0: LD nr
    // 1: JEQ read  -> 4 (Allow)
    // 2: JEQ write -> 4 (Allow)
    // 3: JEQ 59    -> 6 (Errno EPERM) / 5 (KillThread)
    // 4: RET Allow
    // 5: RET KillThread
    // 6: RET Errno(1)
    let filter = SeccompFilter::from_slice(&[
        BpfInsn::ld_abs_w(OFFSET_NR),
        BpfInsn::jmp_k(BPF_JEQ, SYS_READ_X86_64 as u32, 2, 0),
        BpfInsn::jmp_k(BPF_JEQ, SYS_WRITE_X86_64 as u32, 1, 0),
        BpfInsn::jmp_k(BPF_JEQ, 59, 2, 1),
        BpfInsn::ret_k(SECCOMP_RET_ALLOW),
        BpfInsn::ret_k(SECCOMP_RET_KILL_THREAD),
        BpfInsn::ret_k(SECCOMP_RET_ERRNO | 1),
    ]);
    assert!(filter.is_ok());
    let Ok(filter) = filter else { return };

    assert_eq!(
        filter.evaluate(&SeccompData::new(SYS_READ_X86_64, AUDIT_ARCH_X86_64)),
        Ok(SeccompAction::Allow)
    );
    assert_eq!(
        filter.evaluate(&SeccompData::new(SYS_WRITE_X86_64, AUDIT_ARCH_X86_64)),
        Ok(SeccompAction::Allow)
    );
    assert_eq!(
        filter.evaluate(&SeccompData::new(59, AUDIT_ARCH_X86_64)),
        Ok(SeccompAction::Errno(1))
    );
    assert_eq!(
        filter.evaluate(&SeccompData::new(2, AUDIT_ARCH_X86_64)),
        Ok(SeccompAction::KillThread)
    );
}

#[test]
fn bpf_alu_and_arg_inspection_work() {
    // Load args[0] low word, add 1, if >= 10 return Trap else Allow.
    let filter = SeccompFilter::from_slice(&[
        BpfInsn::ld_abs_w(OFFSET_ARGS),
        BpfInsn::alu_k(BPF_ADD, 1),
        BpfInsn::jmp_k(BPF_JGE, 10, 1, 0),
        BpfInsn::ret_k(SECCOMP_RET_ALLOW),
        BpfInsn::ret_k(SECCOMP_RET_TRAP),
    ]);
    assert!(filter.is_ok());
    let Ok(filter) = filter else { return };

    let mut data = SeccompData::new(SYS_WRITE_X86_64, AUDIT_ARCH_X86_64);
    data.args = [8, 0, 0, 0, 0, 0];
    assert_eq!(filter.evaluate(&data), Ok(SeccompAction::Allow));

    data.args = [9, 0, 0, 0, 0, 0];
    assert_eq!(filter.evaluate(&data), Ok(SeccompAction::Trap));
}

#[test]
fn backward_jump_is_rejected() {
    // Classic BPF JA with high bit set encodes a negative / backward jump offset.
    let res = SeccompFilter::from_slice(&[
        BpfInsn::ld_abs_w(OFFSET_NR),
        BpfInsn::jmp_ja(u32::MAX),
        BpfInsn::ret_k(SECCOMP_RET_ALLOW),
    ]);
    assert_eq!(res, Err(SeccompError::BackwardJump { index: 1 }));
}

#[test]
fn invalid_data_offset_is_rejected() {
    // Offset 64 is outside the 64-byte seccomp_data struct.
    let res_oob = SeccompFilter::from_slice(&[
        BpfInsn::ld_abs_w(64),
        BpfInsn::ret_k(SECCOMP_RET_ALLOW),
    ]);
    assert_eq!(
        res_oob,
        Err(SeccompError::InvalidDataOffset {
            index: 0,
            offset: 64
        })
    );

    // Offset 62 with a 4-byte read overflows past byte 64.
    let res_partial = SeccompFilter::from_slice(&[
        BpfInsn::ld_abs_w(62),
        BpfInsn::ret_k(SECCOMP_RET_ALLOW),
    ]);
    assert_eq!(
        res_partial,
        Err(SeccompError::InvalidDataOffset {
            index: 0,
            offset: 62
        })
    );
}

#[test]
fn filter_stacking_returns_most_restrictive_action() {
    let actions = [
        (SECCOMP_RET_ALLOW, SeccompAction::Allow),
        (SECCOMP_RET_LOG, SeccompAction::Log),
        (SECCOMP_RET_TRACE | 7, SeccompAction::Trace(7)),
        (SECCOMP_RET_ERRNO | 13, SeccompAction::Errno(13)),
        (SECCOMP_RET_TRAP, SeccompAction::Trap),
        (SECCOMP_RET_KILL_THREAD, SeccompAction::KillThread),
        (SECCOMP_RET_KILL_PROCESS, SeccompAction::KillProcess),
    ];

    let mut stack = SeccompStack::new();
    let probe = SeccompData::new(SYS_READ_X86_64, AUDIT_ARCH_X86_64);

    for (raw, expected) in actions {
        let filter = SeccompFilter::from_slice(&[BpfInsn::ret_k(raw)]);
        assert!(filter.is_ok());
        let Ok(filter) = filter else { return };
        assert!(stack.push_filter(filter).is_ok());
        assert_eq!(stack.evaluate(&probe), Ok(expected));
    }

    // Adding Allow after KillProcess must never weaken the decision.
    let allow_filter = SeccompFilter::from_slice(&[BpfInsn::ret_k(SECCOMP_RET_ALLOW)]);
    assert!(allow_filter.is_ok());
    let Ok(allow_filter) = allow_filter else { return };
    assert!(stack.push_filter(allow_filter).is_ok());
    assert_eq!(stack.evaluate(&probe), Ok(SeccompAction::KillProcess));
}

#[test]
fn cannot_push_filter_after_strict_mode() {
    let mut stack = SeccompStack::new();
    assert!(stack.enable_strict().is_ok());
    let allow_filter = SeccompFilter::from_slice(&[BpfInsn::ret_k(SECCOMP_RET_ALLOW)]);
    assert!(allow_filter.is_ok());
    let Ok(allow_filter) = allow_filter else { return };
    assert_eq!(
        stack.push_filter(allow_filter),
        Err(SeccompError::InvalidModeTransition)
    );
}
