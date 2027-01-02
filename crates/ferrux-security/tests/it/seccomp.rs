use ferrux_security::seccomp::{
    BPF_ADD, BPF_JEQ, BPF_JGE, BpfInsn, OFFSET_ARGS, OFFSET_NR, SECCOMP_RET_ALLOW,
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG,
    SECCOMP_RET_TRACE, SECCOMP_RET_TRAP, SYS_EXIT_X86_64, SYS_READ_X86_64, SYS_RT_SIGRETURN_X86_64,
    SYS_WRITE_X86_64, SeccompAction, SeccompData, SeccompError, SeccompFilter, SeccompMode,
    SeccompStack,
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
    let res_oob =
        SeccompFilter::from_slice(&[BpfInsn::ld_abs_w(64), BpfInsn::ret_k(SECCOMP_RET_ALLOW)]);
    assert_eq!(
        res_oob,
        Err(SeccompError::InvalidDataOffset {
            index: 0,
            offset: 64
        })
    );

    // Offset 62 with a 4-byte read overflows past byte 64.
    let res_partial =
        SeccompFilter::from_slice(&[BpfInsn::ld_abs_w(62), BpfInsn::ret_k(SECCOMP_RET_ALLOW)]);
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
    let Ok(allow_filter) = allow_filter else {
        return;
    };
    assert!(stack.push_filter(allow_filter).is_ok());
    assert_eq!(stack.evaluate(&probe), Ok(SeccompAction::KillProcess));
}

#[test]
fn cannot_push_filter_after_strict_mode() {
    let mut stack = SeccompStack::new();
    assert!(stack.enable_strict().is_ok());
    let allow_filter = SeccompFilter::from_slice(&[BpfInsn::ret_k(SECCOMP_RET_ALLOW)]);
    assert!(allow_filter.is_ok());
    let Ok(allow_filter) = allow_filter else {
        return;
    };
    assert_eq!(
        stack.push_filter(allow_filter),
        Err(SeccompError::InvalidModeTransition)
    );
}

#[test]
fn push_filter_checked_requires_nnp_or_cap_sys_admin() {
    let mut stack = SeccompStack::new();
    let allow = SeccompFilter::from_slice(&[BpfInsn::ret_k(SECCOMP_RET_ALLOW)]).unwrap();
    assert!(stack.verify_invariants());

    // Neither no_new_privs nor CAP_SYS_ADMIN -> rejected.
    assert_eq!(
        stack.push_filter_checked(allow, false),
        Err(SeccompError::NoNewPrivsRequired)
    );
    assert_eq!(stack.mode(), SeccompMode::Disabled);
    assert_eq!(stack.filter_count(), 0);
    assert!(stack.verify_invariants());

    // CAP_SYS_ADMIN alone allows installation.
    assert!(stack.push_filter_checked(allow, true).is_ok());
    assert_eq!(stack.filter_count(), 1);
    assert!(stack.verify_invariants());

    // Fresh stack with no_new_privs latched allows unprivileged installation.
    let mut unpriv = SeccompStack::new();
    let before = unpriv.hash_state();
    unpriv.set_no_new_privs();
    assert!(unpriv.no_new_privs());
    assert_ne!(unpriv.hash_state(), before);
    assert!(unpriv.push_filter_checked(allow, false).is_ok());
    assert!(unpriv.verify_invariants());
}

#[test]
fn total_instruction_budget_and_stack_limit_enforced() {
    use ferrux_security::seccomp::{MAX_FILTER_INSNS, MAX_STACK_FILTERS, MAX_TOTAL_STACK_INSNS};

    // Build a valid MAX_FILTER_INSNS-long filter: (MAX_FILTER_INSNS - 1) NOP loads + RET Allow.
    let mut prog = vec![BpfInsn::ld_imm(0); MAX_FILTER_INSNS];
    if let Some(last) = prog.last_mut() {
        *last = BpfInsn::ret_k(SECCOMP_RET_ALLOW);
    }
    let big = SeccompFilter::from_slice(&prog).unwrap();
    assert_eq!(big.len(), MAX_FILTER_INSNS);

    let mut stack = SeccompStack::new();
    let max_big_filters = MAX_TOTAL_STACK_INSNS / MAX_FILTER_INSNS;
    for _ in 0..max_big_filters {
        assert!(stack.push_filter(big).is_ok());
    }
    assert_eq!(
        stack.total_instructions(),
        max_big_filters * MAX_FILTER_INSNS
    );
    assert_eq!(
        stack.push_filter(big),
        Err(SeccompError::TotalInstructionLimitExceeded)
    );
    assert!(stack.verify_invariants());

    // Verify MAX_STACK_FILTERS limit with 1-instruction filters.
    let tiny = SeccompFilter::from_slice(&[BpfInsn::ret_k(SECCOMP_RET_ALLOW)]).unwrap();
    let mut tiny_stack = SeccompStack::new();
    for _ in 0..MAX_STACK_FILTERS {
        assert!(tiny_stack.push_filter(tiny).is_ok());
    }
    assert_eq!(
        tiny_stack.push_filter(tiny),
        Err(SeccompError::FilterStackFull)
    );
    assert!(tiny_stack.verify_invariants());
}

#[test]
fn fail_closed_on_runtime_error_and_unknown_raw_action() {
    use ferrux_security::seccomp::{BPF_DIV, BPF_X};

    // Unknown SECCOMP_RET_* action tag fails closed to KillProcess.
    assert_eq!(
        SeccompAction::from_raw(0x1234_0000),
        SeccompAction::KillProcess
    );

    // Runtime division by zero via register X returns Err on evaluate() and KillProcess on evaluate_fail_closed().
    let div_by_x = SeccompFilter::from_slice(&[
        BpfInsn::ld_imm(10),
        BpfInsn::ldx_imm(0),
        BpfInsn {
            code: ferrux_security::seccomp::BPF_ALU | BPF_DIV | BPF_X,
            jt: 0,
            jf: 0,
            k: 0,
        },
        BpfInsn::ret_k(SECCOMP_RET_ALLOW),
    ])
    .unwrap();

    let mut stack = SeccompStack::new();
    stack.push_filter(div_by_x).unwrap();
    let probe = SeccompData::new(SYS_READ_X86_64, AUDIT_ARCH_X86_64);
    assert_eq!(
        stack.evaluate(&probe),
        Err(SeccompError::DivisionByZero { index: 2 })
    );
    assert_eq!(
        stack.evaluate_fail_closed(&probe),
        SeccompAction::KillProcess
    );
}

#[test]
fn seccomp_hash_state_is_deterministic_and_sensitive() {
    let mut a = SeccompStack::new();
    let mut b = SeccompStack::new();
    assert_eq!(a.hash_state(), b.hash_state());

    let allow = SeccompFilter::from_slice(&[BpfInsn::ret_k(SECCOMP_RET_ALLOW)]).unwrap();
    a.push_filter(allow).unwrap();
    assert_ne!(a.hash_state(), b.hash_state());

    b.push_filter(allow).unwrap();
    assert_eq!(a.hash_state(), b.hash_state());
}

#[test]
fn stacked_filter_tie_break_newest_wins_on_equal_severity() {
    let older_errno = SeccompFilter::from_slice(&[BpfInsn::ret_k(SECCOMP_RET_ERRNO | 1)]).unwrap();
    let newer_errno = SeccompFilter::from_slice(&[BpfInsn::ret_k(SECCOMP_RET_ERRNO | 13)]).unwrap();
    let mut stack = SeccompStack::new();
    stack.push_filter(older_errno).unwrap();
    stack.push_filter(newer_errno).unwrap();

    let probe = SeccompData::new(SYS_READ_X86_64, AUDIT_ARCH_X86_64);
    assert_eq!(stack.evaluate(&probe), Ok(SeccompAction::Errno(13)));

    // Also verify equal Trace severity picks the newest filter's data tag.
    let older_trace = SeccompFilter::from_slice(&[BpfInsn::ret_k(SECCOMP_RET_TRACE | 10)]).unwrap();
    let newer_trace = SeccompFilter::from_slice(&[BpfInsn::ret_k(SECCOMP_RET_TRACE | 20)]).unwrap();
    let mut trace_stack = SeccompStack::new();
    trace_stack.push_filter(older_trace).unwrap();
    trace_stack.push_filter(newer_trace).unwrap();
    assert_eq!(trace_stack.evaluate(&probe), Ok(SeccompAction::Trace(20)));
}

#[test]
fn upper_byte_opcodes_and_invalid_st_stx_encodings_rejected() {
    use ferrux_security::seccomp::{BPF_MEMWORDS, BPF_ST, BPF_STX};

    // Upper byte set in u16 opcode must be rejected.
    let upper_ret = BpfInsn {
        code: 0x0100 | ferrux_security::seccomp::BPF_RET | ferrux_security::seccomp::BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    assert_eq!(
        SeccompFilter::from_slice(&[upper_ret]),
        Err(SeccompError::UnsupportedInstruction {
            index: 0,
            code: upper_ret.code
        })
    );

    // Extra mode/size bits on BPF_ST or BPF_STX must be rejected.
    let bad_st = BpfInsn {
        code: BPF_ST | 0x20,
        jt: 0,
        jf: 0,
        k: 0,
    };
    assert_eq!(
        SeccompFilter::from_slice(&[bad_st, BpfInsn::ret_k(SECCOMP_RET_ALLOW)]),
        Err(SeccompError::UnsupportedInstruction {
            index: 0,
            code: bad_st.code
        })
    );

    let bad_stx = BpfInsn {
        code: BPF_STX | 0x40,
        jt: 0,
        jf: 0,
        k: 0,
    };
    assert_eq!(
        SeccompFilter::from_slice(&[bad_stx, BpfInsn::ret_k(SECCOMP_RET_ALLOW)]),
        Err(SeccompError::UnsupportedInstruction {
            index: 0,
            code: bad_stx.code
        })
    );

    // Out-of-range scratch slot index on valid BPF_ST / BPF_STX must be rejected.
    let oob_st = BpfInsn {
        code: BPF_ST,
        jt: 0,
        jf: 0,
        k: BPF_MEMWORDS as u32,
    };
    assert_eq!(
        SeccompFilter::from_slice(&[oob_st, BpfInsn::ret_k(SECCOMP_RET_ALLOW)]),
        Err(SeccompError::InvalidScratchSlot {
            index: 0,
            slot: BPF_MEMWORDS as u32
        })
    );

    // Direct SeccompFilter::evaluate_fail_closed kills on DIV_X by zero.
    let div_x = SeccompFilter::from_slice(&[
        BpfInsn::ld_imm(42),
        BpfInsn::ldx_imm(0),
        BpfInsn::alu_x(ferrux_security::seccomp::BPF_DIV),
        BpfInsn::ret_k(SECCOMP_RET_ALLOW),
    ])
    .unwrap();
    let probe = SeccompData::new(SYS_READ_X86_64, AUDIT_ARCH_X86_64);
    assert_eq!(
        div_x.evaluate_fail_closed(&probe),
        SeccompAction::KillProcess
    );
}
