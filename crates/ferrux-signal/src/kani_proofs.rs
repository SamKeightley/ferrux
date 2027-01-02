use super::*;

use super::*;

#[kani::proof]
fn proof_signal_from_num_and_bit_invariants() {
    let num: u32 = kani::any();
    match Signal::from_num(num) {
        Ok(sig) => {
            kani::assert(
                num >= 1 && num <= 31,
                "valid signal number must be in 1..=31",
            );
            kani::assert(
                sig.as_u32() == num,
                "Signal round-trip must preserve number",
            );
            kani::assert(
                sig.as_index() == (num - 1) as usize && sig.as_index() < NUM_SIGNALS,
                "Signal index must be in 0..NUM_SIGNALS",
            );
            let expected_bit = 1u64 << (num - 1);
            kani::assert(
                sig.bit() == expected_bit,
                "Signal bit must equal 1 << (num - 1)",
            );
            kani::assert(
                (sig.bit() & STANDARD_SIGNAL_MASK) == sig.bit(),
                "Signal bit must lie within STANDARD_SIGNAL_MASK",
            );
            kani::assert(
                sig.is_uncatchable() == (num == 9 || num == 19),
                "only SIGKILL (9) and SIGSTOP (19) may be uncatchable",
            );
            kani::assert(
                !SigSet::EMPTY.contains(sig),
                "EMPTY sigset must not contain any signal",
            );
            kani::assert(
                SigSet::ALL_STANDARD.contains(sig),
                "ALL_STANDARD sigset must contain every valid signal",
            );
        }
        Err(err) => {
            kani::assert(
                err == Errno::Einval,
                "invalid signal number must return Einval",
            );
            kani::assert(
                num == 0 || num > 31,
                "from_num must only reject numbers outside 1..=31",
            );
        }
    }
}

#[kani::proof]
fn proof_sigset_bitset_algebra_and_lowest() {
    let raw_a: u64 = kani::any();
    let raw_b: u64 = kani::any();
    let sig_num: u32 = kani::any();
    kani::assume(sig_num >= 1 && sig_num <= 31);
    let Ok(sig) = Signal::from_num(sig_num) else {
        return;
    };

    let mut a = SigSet::from_raw(raw_a);
    let b = SigSet::from_raw(raw_b);
    kani::assert(
        (a.raw() & !STANDARD_SIGNAL_MASK) == 0,
        "SigSet::from_raw must mask reserved bits",
    );
    kani::assert(
        a.is_empty() == (a.len() == 0),
        "is_empty must agree with len == 0",
    );

    let u = a.union(b);
    let inter = a.intersection(b);
    let diff = a.difference(b);
    kani::assert(
        u.raw() == ((a.raw() | b.raw()) & STANDARD_SIGNAL_MASK),
        "union mismatch",
    );
    kani::assert(inter.raw() == (a.raw() & b.raw()), "intersection mismatch");
    kani::assert(diff.raw() == (a.raw() & !b.raw()), "difference mismatch");

    if let Some(lo) = a.lowest() {
        kani::assert(a.contains(lo), "lowest signal must be present in set");
        kani::assert(
            (a.raw() & (lo.bit() - 1)) == 0,
            "no signal smaller than lowest may be set",
        );
    } else {
        kani::assert(a.is_empty(), "lowest() == None iff set is empty");
    }

    let was_present = a.contains(sig);
    let len_before = a.len();
    a.insert(sig);
    kani::assert(a.contains(sig), "insert must set signal bit");
    kani::assert(
        a.len()
            == if was_present {
                len_before
            } else {
                len_before + 1
            },
        "insert len transition mismatch",
    );

    a.remove(sig);
    kani::assert(!a.contains(sig), "remove must clear signal bit");
    kani::assert(
        a.len()
            == if was_present {
                len_before - 1
            } else {
                len_before
            },
        "remove len transition mismatch",
    );

    a.strip_uncatchable();
    kani::assert(
        !a.contains(Signal::Sigkill) && !a.contains(Signal::Sigstop),
        "strip_uncatchable must clear SIGKILL and SIGSTOP",
    );
}

#[kani::proof]
#[kani::unwind(33)]
fn proof_sigprocmask_and_uncatchable_invariant() {
    let how_raw: i32 = kani::any();
    match SigHow::from_raw(how_raw) {
        Ok(how) => {
            let mut proc_sig = ProcessSignals::new(Pid(1));
            let init_set = SigSet::from_raw(kani::any());
            let delta_set = SigSet::from_raw(kani::any());

            let prev0 = proc_sig.sigprocmask(SigHow::SetMask, Some(init_set));
            kani::assert(prev0 == Ok(SigSet::EMPTY), "initial mask must be empty");

            let after_init = proc_sig.blocked;
            kani::assert(
                !after_init.contains(Signal::Sigkill) && !after_init.contains(Signal::Sigstop),
                "initial blocked mask must strip uncatchables",
            );

            let prev1 = proc_sig.sigprocmask(how, Some(delta_set));
            kani::assert(
                prev1 == Ok(after_init),
                "sigprocmask must return previous mask",
            );
            kani::assert(
                !proc_sig.blocked.contains(Signal::Sigkill)
                    && !proc_sig.blocked.contains(Signal::Sigstop),
                "updated blocked mask must strip uncatchables",
            );
            kani::assert(
                proc_sig.verify_invariants().is_ok(),
                "process signal invariants must hold after sigprocmask",
            );
        }
        Err(err) => {
            kani::assert(err == Errno::Einval, "invalid SigHow must return Einval");
            kani::assert(
                how_raw < 0 || how_raw > 2,
                "SigHow::from_raw must only reject values outside 0..=2",
            );
        }
    }
}

#[kani::proof]
#[kani::unwind(33)]
fn proof_sigaction_validation_and_uncatchable_rejection() {
    let sig_num: u32 = kani::any();
    kani::assume(sig_num >= 1 && sig_num <= 31);
    let Ok(sig) = Signal::from_num(sig_num) else {
        return;
    };

    let mask = SigSet::from_raw(kani::any());
    let flags: u64 = kani::any();
    let addr: u64 = kani::any();
    let disp = match kani::any::<u8>() % 3 {
        0 => SigDisposition::Default,
        1 => SigDisposition::Ignore,
        _ => SigDisposition::Handler(VirtAddr(addr)),
    };

    let mut table = SigActionTable::new();
    match SigAction::new(disp, mask, flags) {
        Ok(act) => {
            kani::assert(
                !matches!(disp, SigDisposition::Handler(VirtAddr(0))),
                "null handler address must be rejected",
            );
            kani::assert(
                !act.mask.contains(Signal::Sigkill) && !act.mask.contains(Signal::Sigstop),
                "SigAction mask must strip uncatchables",
            );
            let set_res = table.set(sig, act);
            if sig.is_uncatchable() {
                kani::assert(
                    set_res == Err(Errno::Einval),
                    "SIGKILL/SIGSTOP disposition must not be changeable",
                );
            } else {
                kani::assert(set_res.is_ok(), "valid catchable sigaction must succeed");
            }
        }
        Err(err) => {
            kani::assert(err == Errno::Einval, "invalid SigAction must return Einval");
            kani::assert(
                matches!(disp, SigDisposition::Handler(VirtAddr(0))),
                "only null handler should fail SigAction::new",
            );
        }
    }

    kani::assert(
        table.verify_invariants().is_ok(),
        "SigActionTable invariants must hold",
    );
}

#[kani::proof]
#[kani::unwind(34)]
fn proof_pending_queue_coalesce_order_and_invariants() {
    let s1_num: u32 = kani::any();
    let s2_num: u32 = kani::any();
    kani::assume(s1_num >= 1 && s1_num <= 31);
    kani::assume(s2_num >= 1 && s2_num <= 31);
    let (Ok(s1), Ok(s2)) = (Signal::from_num(s1_num), Signal::from_num(s2_num)) else {
        return;
    };

    let blocked = SigSet::from_raw(kani::any());
    let mut q = PendingQueue::new();

    kani::assert(
        q.enqueue(s1, Pid(1), 1) == Ok(true),
        "first enqueue must succeed",
    );
    kani::assert(q.len() == 1 && q.contains(s1), "queue must contain s1");

    // Standard POSIX signals coalesce.
    kani::assert(
        q.enqueue(s1, Pid(2), 2) == Ok(false),
        "duplicate signal must coalesce",
    );
    kani::assert(q.len() == 1, "coalescing must not increase queue length");

    let enq2 = q.enqueue(s2, Pid(3), 3);
    if s1 == s2 {
        kani::assert(
            enq2 == Ok(false) && q.len() == 1,
            "same signal must coalesce",
        );
    } else {
        kani::assert(
            enq2 == Ok(true) && q.len() == 2,
            "distinct signal must enqueue",
        );
    }
    kani::assert(
        q.verify_invariants().is_ok(),
        "queue invariants must hold before dequeue",
    );

    let mut eff_blocked = blocked;
    eff_blocked.strip_uncatchable();
    let expected_sig = q.mask().difference(eff_blocked).lowest();

    let delivered = q.dequeue_lowest(blocked);
    kani::assert(
        delivered.map(|p| p.signal) == expected_sig,
        "dequeue_lowest must return lowest unblocked pending signal",
    );
    if let Some(item) = delivered {
        kani::assert(
            !eff_blocked.contains(item.signal),
            "delivered signal must not be effectively blocked",
        );
        kani::assert(
            !q.contains(item.signal),
            "delivered signal must be removed from pending mask",
        );
    }
    kani::assert(
        q.verify_invariants().is_ok(),
        "queue invariants must hold after dequeue",
    );
}

#[kani::proof]
#[kani::unwind(34)]
fn proof_process_signals_deliver_handler_mask_and_resethand() {
    let sig_num: u32 = kani::any();
    kani::assume(sig_num >= 1 && sig_num <= 31);
    let Ok(sig) = Signal::from_num(sig_num) else {
        return;
    };
    kani::assume(!sig.is_uncatchable());

    let handler_addr: u64 = kani::any();
    kani::assume(handler_addr != 0);
    let handler = VirtAddr(handler_addr);

    let act_mask = SigSet::from_raw(kani::any());
    let flags: u64 = kani::any();
    let mut init_blocked = SigSet::from_raw(kani::any());
    init_blocked.remove(sig);
    init_blocked.strip_uncatchable();
    let sender = Pid(kani::any());

    let mut proc_sig = ProcessSignals::new(Pid(10));
    let Ok(act) = SigAction::new(SigDisposition::Handler(handler), act_mask, flags) else {
        return;
    };
    kani::assert(
        proc_sig.sigaction(sig, Some(act)).is_ok(),
        "set handler must succeed",
    );
    kani::assert(
        proc_sig
            .sigprocmask(SigHow::SetMask, Some(init_blocked))
            .is_ok(),
        "set initial mask must succeed",
    );
    kani::assert(
        proc_sig.enqueue(sig, sender, 1) == Ok(true),
        "enqueue catchable signal with handler must succeed",
    );

    let outcome = proc_sig.deliver_next();
    kani::assert(
        outcome
            == DeliveryOutcome::InvokeHandler {
                signal: sig,
                handler,
                sender,
                saved_mask: init_blocked,
            },
        "deliver_next must invoke handler with saved mask",
    );

    kani::assert(
        !proc_sig.blocked.contains(Signal::Sigkill) && !proc_sig.blocked.contains(Signal::Sigstop),
        "handler mask must never block SIGKILL or SIGSTOP",
    );

    let expect_self_blocked = (flags & SA_NODEFER) == 0 || act.mask.contains(sig);
    kani::assert(
        proc_sig.blocked.contains(sig) == expect_self_blocked,
        "SA_NODEFER must govern self-blocking during handler execution",
    );

    if (flags & SA_RESETHAND) != 0 {
        kani::assert(
            proc_sig.actions.get(sig).disposition == SigDisposition::Default,
            "SA_RESETHAND must reset disposition to Default",
        );
    } else {
        kani::assert(
            proc_sig.actions.get(sig).disposition == SigDisposition::Handler(handler),
            "without SA_RESETHAND disposition must remain Handler",
        );
    }

    kani::assert(
        proc_sig.verify_invariants().is_ok(),
        "process signal invariants must hold after delivery",
    );
}
