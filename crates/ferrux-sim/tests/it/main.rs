#![forbid(unsafe_code)]

use ferrux_abi::{EffectBatch, HardwareEffect, SyscallReq, SyscallResp};
use ferrux_hal_tcb::HardwareSubstrate;
use ferrux_kernel::{CloneFlags, DeterministicKernel, KernelEvent};
use ferrux_sim::{
    DST_SEEDS, DST_THREAD_STACK_BYTES, FAULT_INJECTION_DENOM, SimulatedSubstrate,
    build_minimal_static_elf64, execute_dst_trial,
};
use ferrux_types::{Errno, Fd, Gid, Uid};

fn run_on_large_stack<F, T>(name: &str, f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    let handle = std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(DST_THREAD_STACK_BYTES)
        .spawn(f)
        .map_err(|e| format!("failed to spawn test thread {name}: {e}"))?;
    match handle.join() {
        Ok(res) => res,
        Err(_) => Err(format!("test thread {name} panicked")),
    }
}

#[test]
fn dst_multi_seed_determinism_and_fault_injection() -> Result<(), String> {
    run_on_large_stack("dst-multi-seed", || {
        const FAST_SEEDS: usize = 4;
        const FAST_STEPS: u32 = 2_000;

        for (idx, &seed) in DST_SEEDS.iter().take(FAST_SEEDS).enumerate() {
            let run_1 = execute_dst_trial(seed, FAST_STEPS, Some(FAULT_INJECTION_DENOM))
                .map_err(|e| format!("seed #{idx} ({seed:#018x}) replay 1 failed: {e:?}"))?;
            let run_2 = execute_dst_trial(seed, FAST_STEPS, Some(FAULT_INJECTION_DENOM))
                .map_err(|e| format!("seed #{idx} ({seed:#018x}) replay 2 failed: {e:?}"))?;

            assert_eq!(
                run_1.digest, run_2.digest,
                "digest mismatch on seed {seed:#018x}"
            );
            assert_eq!(
                run_1.outcomes, run_2.outcomes,
                "outcome counts mismatch on seed {seed:#018x}"
            );
            assert_eq!(
                run_1.substrate, run_2.substrate,
                "substrate stats mismatch on seed {seed:#018x}"
            );
            assert!(
                run_1.substrate.total_injected_faults() > 0,
                "expected injected faults on seed {seed:#018x}"
            );
            assert!(
                run_1.outcomes.lifecycle_ops > 0,
                "expected lifecycle ops exercised on seed {seed:#018x}"
            );
            assert!(
                run_1.outcomes.clones_ok > 0 && run_1.outcomes.execve_ok > 0,
                "expected clone and execve successes on seed {seed:#018x}"
            );
        }
        Ok(())
    })
}

#[test]
fn lifecycle_invariants_fuel_preemption_execve_wx_and_clone_churn() -> Result<(), String> {
    run_on_large_stack("dst-lifecycle-invariants", || {
        let mut kernel = DeterministicKernel::new();
        let mut substrate = SimulatedSubstrate::new(0x1234_5678, None);

        let p1 = kernel
            .spawn_process(Uid(1000), Gid(1000))
            .map_err(|e| format!("spawn p1 failed: {e:?}"))?;
        let p2 = kernel
            .spawn_process(Uid(1001), Gid(1001))
            .map_err(|e| format!("spawn p2 failed: {e:?}"))?;
        assert_ne!(p1, p2);

        // 1. Invalid-syscall burst must charge scheduler fuel and advance vruntime / preempt.
        let (initial_pid, initial_vruntime) = kernel
            .sched
            .current_task()
            .map(|t| (t.pid, t.vruntime_ns))
            .ok_or_else(|| "missing active task".to_owned())?;
        let mut preempted_or_advanced = false;
        for _ in 0..8u8 {
            let outcome = kernel
                .step(KernelEvent::Syscall(SyscallReq::Close { fd: Fd(999) }))
                .map_err(|e| format!("invalid close step failed: {e:?}"))?;
            assert_eq!(outcome.syscall_result, Some(Err(Errno::Ebadf)));
            for eff in outcome.effects.iter() {
                substrate
                    .apply_effect(eff)
                    .map_err(|e| format!("apply_effect failed: {e:?}"))?;
            }
            if let Some(task) = kernel.sched.current_task()
                && (task.pid != initial_pid || task.vruntime_ns > initial_vruntime)
            {
                preempted_or_advanced = true;
            }
            kernel
                .verify_all_invariants()
                .map_err(|e| format!("invariants failed during fuel burst: {e:?}"))?;
        }
        assert!(
            preempted_or_advanced,
            "invalid-syscall burst failed to advance vruntime or preempt"
        );

        // 2. execve must enforce W^X non-executable stack and emit FlushTlbRange.
        let active_pid = kernel
            .sched
            .current_task()
            .map(|t| t.pid)
            .ok_or_else(|| "missing active task before execve".to_owned())?;
        let elf = build_minimal_static_elf64();
        let mut exec_effects = EffectBatch::new();
        let exec_state = kernel
            .sys_execve_with_effects(
                b"/bin/test",
                &elf,
                &[b"test"],
                &[b"ENV=1"],
                &mut exec_effects,
            )
            .map_err(|e| format!("sys_execve_with_effects failed: {e:?}"))?;
        assert!(
            !exec_state.executable_stack,
            "execve must enforce W^X stack"
        );
        let stack_vma_non_exec = kernel.process_state(active_pid).is_some_and(|st| {
            st.vmas
                .iter()
                .flatten()
                .any(|vma| vma.start == exec_state.stack_bottom && !vma.prot.exec)
        });
        assert!(stack_vma_non_exec, "stack VMA must be non-executable");
        assert!(
            exec_effects.iter().any(|eff| matches!(
                eff,
                HardwareEffect::FlushTlbRange { pid, .. } if *pid == active_pid
            )),
            "execve must emit FlushTlbRange for the exec'd PID"
        );
        for eff in exec_effects.iter() {
            substrate
                .apply_effect(eff)
                .map_err(|e| format!("apply execve effect failed: {e:?}"))?;
        }
        assert!(
            substrate.tlb_flushes >= 1,
            "substrate must observe TLB flush from execve"
        );
        kernel
            .verify_all_invariants()
            .map_err(|e| format!("invariants failed after execve: {e:?}"))?;

        // 3. Repeated clone -> exit -> reap_all_zombies churn must recycle slots cleanly
        // beyond MAX_TASKS (16).
        for round in 0..24u32 {
            let child_pid = kernel
                .sys_clone(CloneFlags::FORK, None, None)
                .map_err(|e| format!("clone round {round} failed: {e:?}"))?;
            assert!(child_pid.0 > 0);
            let exit_out = kernel
                .step(KernelEvent::Syscall(SyscallReq::Exit { status: 0 }))
                .map_err(|e| format!("exit round {round} failed: {e:?}"))?;
            assert!(matches!(
                exit_out.syscall_result,
                Some(Ok(SyscallResp::Exited { status: 0, .. }))
            ));
            for eff in exit_out.effects.iter() {
                substrate
                    .apply_effect(eff)
                    .map_err(|e| format!("apply exit effect failed: {e:?}"))?;
            }
            let reaped = kernel
                .reap_all_zombies()
                .map_err(|e| format!("reap round {round} failed: {e:?}"))?;
            assert_eq!(
                reaped, 1,
                "expected exactly 1 zombie reaped in round {round}"
            );
            kernel
                .verify_all_invariants()
                .map_err(|e| format!("invariants failed in churn round {round}: {e:?}"))?;
        }

        Ok(())
    })
}
