#![forbid(unsafe_code)]

use ferrux_abi::{ClockId, HardwareEffect, OpenFlags, ProtFlags, SyscallReq, SyscallResp, Whence};
use ferrux_hal_tcb::HardwareSubstrate;
use ferrux_kernel::{DeterministicKernel, KernelEvent};
use ferrux_types::{Errno, Fd, Gid, Uid, VirtAddr};

const STEPS_PER_SEED: u32 = 10_000;
const FAULT_INJECTION_DENOM: u64 = 16;

const DST_SEEDS: [u64; 16] = [
    0x2026_1229_5AFE_CAFE,
    0x0000_0000_0000_0001,
    0xDEAD_BEEF_CAFE_BABE,
    0x0123_4567_89AB_CDEF,
    0xFEDC_BA98_7654_3210,
    0x9E37_79B9_7F4A_7C15,
    0xBF58_476D_1CE4_E5B9,
    0x94D0_49BB_1331_11EB,
    0x1337_C0DE_D00D_F00D,
    0xAAAA_5555_AAAA_5555,
    0x5555_AAAA_5555_AAAA,
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_DEAD_C0DE,
    0x3141_5926_5358_9793,
    0x2718_2818_2845_9045,
    0xCAFE_F00D_1234_5678,
];

/// Deterministic xorshift64 PRNG for reproducible simulation fault/schedule generation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x.wrapping_shl(13);
        x ^= x.wrapping_shr(7);
        x ^= x.wrapping_shl(17);
        self.state = x;
        x
    }
}

/// Deterministic Ring-B fault injector emitting seeded `Errno::Eio` / `Errno::Enospc` errors.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FaultInjector {
    rng: DeterministicRng,
    fault_rate_denom: u64,
}

impl FaultInjector {
    const fn new(seed: u64, fault_rate_denom: u64) -> Self {
        Self {
            rng: DeterministicRng::new(seed ^ 0xFA17_11EC_7040_0001),
            fault_rate_denom: if fault_rate_denom == 0 {
                1
            } else {
                fault_rate_denom
            },
        }
    }

    fn maybe_inject(&mut self) -> Option<Errno> {
        let roll = self.rng.next_u64().checked_rem(self.fault_rate_denom)?;
        if roll == 0 {
            if (self.rng.next_u64() & 1) == 0 {
                Some(Errno::Eio)
            } else {
                Some(Errno::Enospc)
            }
        } else {
            None
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct StepOutcomeCounts {
    timer_ticks: u64,
    syscalls_ok: u64,
    syscall_errors: u64,
    effects_emitted: u64,
    halted_steps: u64,
}

impl StepOutcomeCounts {
    fn accumulate(&mut self, other: &Self) {
        self.timer_ticks = self.timer_ticks.saturating_add(other.timer_ticks);
        self.syscalls_ok = self.syscalls_ok.saturating_add(other.syscalls_ok);
        self.syscall_errors = self.syscall_errors.saturating_add(other.syscall_errors);
        self.effects_emitted = self.effects_emitted.saturating_add(other.effects_emitted);
        self.halted_steps = self.halted_steps.saturating_add(other.halted_steps);
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct SimulatedSubstrate {
    context_switches: u64,
    tlb_flushes: u64,
    console_bytes: u64,
    syscalls_ok: u64,
    syscall_errors: u64,
    injected_faults_eio: u64,
    injected_faults_enospc: u64,
    fault_injector: Option<FaultInjector>,
}

impl SimulatedSubstrate {
    const fn new(fault_seed: u64, fault_rate_denom: Option<u64>) -> Self {
        let fault_injector = match fault_rate_denom {
            Some(denom) => Some(FaultInjector::new(fault_seed, denom)),
            None => None,
        };
        Self {
            context_switches: 0,
            tlb_flushes: 0,
            console_bytes: 0,
            syscalls_ok: 0,
            syscall_errors: 0,
            injected_faults_eio: 0,
            injected_faults_enospc: 0,
            fault_injector,
        }
    }

    const fn total_injected_faults(&self) -> u64 {
        self.injected_faults_eio
            .saturating_add(self.injected_faults_enospc)
    }

    fn accumulate(&mut self, other: &Self) {
        self.context_switches = self.context_switches.saturating_add(other.context_switches);
        self.tlb_flushes = self.tlb_flushes.saturating_add(other.tlb_flushes);
        self.console_bytes = self.console_bytes.saturating_add(other.console_bytes);
        self.syscalls_ok = self.syscalls_ok.saturating_add(other.syscalls_ok);
        self.syscall_errors = self.syscall_errors.saturating_add(other.syscall_errors);
        self.injected_faults_eio = self
            .injected_faults_eio
            .saturating_add(other.injected_faults_eio);
        self.injected_faults_enospc = self
            .injected_faults_enospc
            .saturating_add(other.injected_faults_enospc);
    }
}

impl HardwareSubstrate for SimulatedSubstrate {
    fn apply_effect(&mut self, effect: &HardwareEffect) -> Result<(), Errno> {
        if let Some(injector) = self.fault_injector.as_mut()
            && let Some(err) = injector.maybe_inject()
        {
            match err {
                Errno::Eio => {
                    self.injected_faults_eio = self.injected_faults_eio.saturating_add(1);
                }
                Errno::Enospc => {
                    self.injected_faults_enospc = self.injected_faults_enospc.saturating_add(1);
                }
                _ => {}
            }
            return Err(err);
        }

        match effect {
            HardwareEffect::SwitchAddressSpace { .. } => {
                self.context_switches = self.context_switches.saturating_add(1);
            }
            HardwareEffect::FlushTlbRange { .. } => {
                self.tlb_flushes = self.tlb_flushes.saturating_add(1);
            }
            HardwareEffect::ConsoleWrite { len, .. } => {
                self.console_bytes = self
                    .console_bytes
                    .saturating_add(u64::try_from(*len).unwrap_or(0));
            }
            HardwareEffect::HaltIfNoRunnableTasks
            | HardwareEffect::SetFsBase { .. }
            | HardwareEffect::SetGsBase { .. } => {}
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct TrialResult {
    digest: u64,
    outcomes: StepOutcomeCounts,
    substrate: SimulatedSubstrate,
}

fn execute_dst_trial(
    seed: u64,
    steps: u32,
    fault_rate_denom: Option<u64>,
) -> Result<TrialResult, Errno> {
    let mut kernel = DeterministicKernel::new();
    let mut substrate = SimulatedSubstrate::new(seed, fault_rate_denom);
    let mut outcomes = StepOutcomeCounts::default();
    let mut rng = DeterministicRng::new(seed);

    for i in 0..4u32 {
        let uid = Uid(1000u32.saturating_add(i));
        let gid = Gid(1000u32.saturating_add(i));
        let _ = kernel.spawn_process(uid, gid)?;
    }

    let rw_flags = OpenFlags::decode(OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
    let wronly_flags = OpenFlags::decode(OpenFlags::O_WRONLY)?;
    let rw_prot = ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)?;
    let mut last_mmap: Option<VirtAddr> = None;
    let mut last_fd: Option<Fd> = None;
    let exit_step = steps.checked_div(2).unwrap_or(0);

    for step in 0..steps {
        let outcome = if step == exit_step && kernel.sched.runnable_count() > 1 {
            kernel.step(KernelEvent::Syscall(SyscallReq::Exit { status: 0 }))?
        } else {
            let selector = rng.next_u64().wrapping_rem(20);
            match selector {
                0 => kernel.step(KernelEvent::TimerTick { delta_ns: 250_000 })?,
                1 => kernel.step(KernelEvent::Syscall(SyscallReq::GetPid))?,
                2 => kernel.step(KernelEvent::Syscall(SyscallReq::Uname))?,
                3 => kernel.step(KernelEvent::Syscall(SyscallReq::ClockGetTime {
                    clock: ClockId::Monotonic,
                }))?,
                4 => kernel.step(KernelEvent::Syscall(SyscallReq::Write {
                    fd: Fd(1),
                    data: b"[ferrux-sim] heartbeat\n",
                }))?,
                5 => kernel.step(KernelEvent::Syscall(SyscallReq::OpenAt {
                    path: b"/sim_log",
                    flags: rw_flags,
                }))?,
                6 => kernel.step(KernelEvent::Syscall(SyscallReq::Lseek {
                    fd: Fd(3),
                    offset: 0,
                    whence: Whence::SeekSet,
                }))?,
                7 => kernel.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                    hint: VirtAddr(0),
                    len: 4096,
                    prot: rw_prot,
                }))?,
                8 => {
                    if let Some(addr) = last_mmap.take() {
                        kernel.step(KernelEvent::Syscall(SyscallReq::Munmap {
                            addr,
                            len: 4096,
                        }))?
                    } else {
                        kernel.step(KernelEvent::Syscall(SyscallReq::Brk { new_brk: None }))?
                    }
                }
                9 => {
                    if let Some(fd) = last_fd.take() {
                        kernel.step(KernelEvent::Syscall(SyscallReq::Close { fd }))?
                    } else {
                        kernel.step(KernelEvent::Syscall(SyscallReq::Read {
                            fd: Fd(3),
                            len: 64,
                        }))?
                    }
                }
                10 => kernel.step(KernelEvent::Syscall(SyscallReq::Read {
                    fd: Fd(3),
                    len: 64,
                }))?,
                11 => kernel.step(KernelEvent::Syscall(SyscallReq::Brk {
                    new_brk: Some(VirtAddr(0x0000_4000_1000)),
                }))?,
                12 => kernel.step(KernelEvent::Syscall(SyscallReq::SchedYield))?,
                // Boundary & malformed input cases
                13 => kernel.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                    hint: VirtAddr(0),
                    len: 0,
                    prot: rw_prot,
                }))?,
                14 => kernel.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                    hint: VirtAddr(0x0000_7000_0001),
                    len: 4097,
                    prot: rw_prot,
                }))?,
                15 => kernel.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                    hint: VirtAddr(0xffff_ffff_ffff_f000),
                    len: 8192,
                    prot: rw_prot,
                }))?,
                16 => kernel.step(KernelEvent::Syscall(SyscallReq::Lseek {
                    fd: Fd(3),
                    offset: i64::MIN,
                    whence: Whence::SeekSet,
                }))?,
                17 => kernel.step(KernelEvent::Syscall(SyscallReq::Lseek {
                    fd: Fd(3),
                    offset: i64::MAX,
                    whence: Whence::SeekCur,
                }))?,
                18 => kernel.step(KernelEvent::Syscall(SyscallReq::Lseek {
                    fd: Fd(1),
                    offset: 0,
                    whence: Whence::SeekEnd,
                }))?,
                _ => kernel.step(KernelEvent::Syscall(SyscallReq::OpenAt {
                    path: b"/",
                    flags: wronly_flags,
                }))?,
            }
        };

        if outcome.active_pid.is_none() {
            outcomes.halted_steps = outcomes.halted_steps.saturating_add(1);
        }
        outcomes.effects_emitted = outcomes
            .effects_emitted
            .saturating_add(u64::try_from(outcome.effects.len()).unwrap_or(0));

        match outcome.syscall_result {
            Some(Ok(SyscallResp::Addr(addr))) => {
                if addr.0 >= 0x0000_7000_0000 {
                    last_mmap = Some(addr);
                }
                substrate.syscalls_ok = substrate.syscalls_ok.saturating_add(1);
                outcomes.syscalls_ok = outcomes.syscalls_ok.saturating_add(1);
            }
            Some(Ok(SyscallResp::Fd(fd))) => {
                if fd.0 >= 3 {
                    last_fd = Some(fd);
                }
                substrate.syscalls_ok = substrate.syscalls_ok.saturating_add(1);
                outcomes.syscalls_ok = outcomes.syscalls_ok.saturating_add(1);
            }
            Some(Ok(_)) => {
                substrate.syscalls_ok = substrate.syscalls_ok.saturating_add(1);
                outcomes.syscalls_ok = outcomes.syscalls_ok.saturating_add(1);
            }
            Some(Err(_)) => {
                substrate.syscall_errors = substrate.syscall_errors.saturating_add(1);
                outcomes.syscall_errors = outcomes.syscall_errors.saturating_add(1);
            }
            None => {
                outcomes.timer_ticks = outcomes.timer_ticks.saturating_add(1);
            }
        }

        for eff in outcome.effects.iter() {
            match substrate.apply_effect(eff) {
                Ok(()) => {}
                Err(Errno::Eio | Errno::Enospc) if fault_rate_denom.is_some() => {}
                Err(err) => return Err(err),
            }
        }
        kernel.verify_all_invariants()?;
    }

    Ok(TrialResult {
        digest: kernel.state_digest(),
        outcomes,
        substrate,
    })
}

fn run_dst() -> Result<(), String> {
    let mut aggregate_outcomes = StepOutcomeCounts::default();
    let mut aggregate_substrate = SimulatedSubstrate::default();
    let mut parity_passed: usize = 0;

    for (idx, &seed) in DST_SEEDS.iter().enumerate() {
        let run_1 = execute_dst_trial(seed, STEPS_PER_SEED, Some(FAULT_INJECTION_DENOM))
            .map_err(|e| format!("DST seed #{idx} ({seed:#018x}) replay 1 failed: {e:?}"))?;
        let run_2 = execute_dst_trial(seed, STEPS_PER_SEED, Some(FAULT_INJECTION_DENOM))
            .map_err(|e| format!("DST seed #{idx} ({seed:#018x}) replay 2 failed: {e:?}"))?;

        if run_1.digest != run_2.digest {
            return Err(format!(
                "Determinism violation on seed {seed:#018x}: digest {:#018x} != {:#018x}",
                run_1.digest, run_2.digest
            ));
        }
        if run_1.outcomes != run_2.outcomes {
            return Err(format!(
                "Determinism violation on seed {seed:#018x}: StepOutcome counts mismatch: {:?} != {:?}",
                run_1.outcomes, run_2.outcomes
            ));
        }
        if run_1.substrate != run_2.substrate {
            return Err(format!(
                "Determinism violation on seed {seed:#018x}: substrate stats mismatch: {:?} != {:?}",
                run_1.substrate, run_2.substrate
            ));
        }
        if run_1.substrate.total_injected_faults() == 0 {
            return Err(format!(
                "Fault injection did not trigger on seed {seed:#018x}"
            ));
        }

        aggregate_outcomes.accumulate(&run_1.outcomes);
        aggregate_substrate.accumulate(&run_1.substrate);
        parity_passed = parity_passed.saturating_add(1);
    }

    let total_seeds = DST_SEEDS.len();
    let total_steps = u64::try_from(total_seeds)
        .unwrap_or(0)
        .saturating_mul(u64::from(STEPS_PER_SEED));

    println!("ferrux Deterministic Simulation Testing (DST) PASSED");
    println!("  Seeds              : {total_seeds} ({parity_passed}/{total_seeds} digest parity)");
    println!("  Steps              : {total_steps} ({STEPS_PER_SEED} per seed, 2 independent replays each)");
    println!(
        "  Syscalls           : {} ok, {} err",
        aggregate_outcomes.syscalls_ok, aggregate_outcomes.syscall_errors
    );
    println!(
        "  Timer / Effects    : {} timer ticks, {} effects emitted, {} halted steps",
        aggregate_outcomes.timer_ticks,
        aggregate_outcomes.effects_emitted,
        aggregate_outcomes.halted_steps
    );
    println!(
        "  Injected Faults    : {} total ({} Eio, {} Enospc)",
        aggregate_substrate.total_injected_faults(),
        aggregate_substrate.injected_faults_eio,
        aggregate_substrate.injected_faults_enospc
    );
    println!(
        "  Substrate Effects  : {} context switches, {} TLB flushes, {} console bytes",
        aggregate_substrate.context_switches,
        aggregate_substrate.tlb_flushes,
        aggregate_substrate.console_bytes
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let handle = std::thread::Builder::new()
        .name("ferrux-dst".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(run_dst)?;
    match handle.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(msg)) => Err(msg.into()),
        Err(_) => Err("DST worker thread panicked".into()),
    }
}
