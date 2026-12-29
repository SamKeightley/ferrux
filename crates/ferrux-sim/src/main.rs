#![forbid(unsafe_code)]

use ferrux_abi::{ClockId, HardwareEffect, OpenFlags, ProtFlags, SyscallReq, SyscallResp, Whence};
use ferrux_hal_tcb::HardwareSubstrate;
use ferrux_kernel::{DeterministicKernel, KernelEvent};
use ferrux_types::{Errno, Fd, Gid, Uid, VirtAddr};

#[derive(Debug, Default, PartialEq, Eq)]
struct SimulatedSubstrate {
    context_switches: u64,
    tlb_flushes: u64,
    console_bytes: u64,
    syscalls_ok: u64,
    syscall_errors: u64,
}

impl HardwareSubstrate for SimulatedSubstrate {
    fn apply_effect(&mut self, effect: &HardwareEffect) -> Result<(), Errno> {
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
            HardwareEffect::HaltIfNoRunnableTasks => {}
        }
        Ok(())
    }
}

/// Deterministic xorshift64 PRNG for reproducible simulation fault/schedule generation.
#[derive(Debug)]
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

fn execute_dst_trial(seed: u64, steps: u32) -> Result<(u64, SimulatedSubstrate), Errno> {
    let mut kernel = DeterministicKernel::new();
    let mut substrate = SimulatedSubstrate::default();
    let mut rng = DeterministicRng::new(seed);

    for i in 0..4u32 {
        let uid = Uid(1000u32.saturating_add(i));
        let gid = Gid(1000u32.saturating_add(i));
        let _ = kernel.spawn_process(uid, gid)?;
    }

    let rw_flags = OpenFlags::decode(OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
    let rw_prot = ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)?;
    let mut last_mmap: Option<VirtAddr> = None;
    let mut last_fd: Option<Fd> = None;
    let exit_step = steps.checked_div(2).unwrap_or(0);

    for step in 0..steps {
        let outcome = if step == exit_step && kernel.sched.runnable_count() > 1 {
            kernel.step(KernelEvent::Syscall(SyscallReq::Exit { status: 0 }))?
        } else {
            let selector = rng.next_u64().wrapping_rem(13);
            match selector {
                0 => kernel.step(KernelEvent::TimerTick { delta_ns: 250_000 })?,
                1 => kernel.step(KernelEvent::Syscall(SyscallReq::GetPid))?,
                2 => kernel.step(KernelEvent::Syscall(SyscallReq::Uname))?,
                3 => kernel.step(KernelEvent::Syscall(SyscallReq::ClockGetTime {
                    clock: ClockId::Monotonic,
                }))?,
                4 => kernel.step(KernelEvent::Syscall(SyscallReq::Write {
                    fd: Fd(1),
                    data: b"[ferrux-sim] heartbeat
",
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
                _ => kernel.step(KernelEvent::Syscall(SyscallReq::SchedYield))?,
            }
        };

        match outcome.syscall_result {
            Some(Ok(SyscallResp::Addr(addr))) => {
                if addr.0 >= 0x0000_7000_0000 {
                    last_mmap = Some(addr);
                }
                substrate.syscalls_ok = substrate.syscalls_ok.saturating_add(1);
            }
            Some(Ok(SyscallResp::Fd(fd))) => {
                if fd.0 >= 3 {
                    last_fd = Some(fd);
                }
                substrate.syscalls_ok = substrate.syscalls_ok.saturating_add(1);
            }
            Some(Ok(_)) => {
                substrate.syscalls_ok = substrate.syscalls_ok.saturating_add(1);
            }
            Some(Err(_)) => {
                substrate.syscall_errors = substrate.syscall_errors.saturating_add(1);
            }
            None => {}
        }

        for eff in outcome.effects.iter() {
            substrate.apply_effect(eff)?;
        }
        kernel.verify_all_invariants()?;
    }

    Ok((kernel.state_digest(), substrate))
}

fn run_dst() -> Result<(), String> {
    let seed: u64 = 0x2026_1229_5AFE_CAFE;
    let steps: u32 = 10_000;

    let (digest_run_1, stats_1) =
        execute_dst_trial(seed, steps).map_err(|e| format!("DST trial 1 failed: {e:?}"))?;
    let (digest_run_2, stats_2) =
        execute_dst_trial(seed, steps).map_err(|e| format!("DST trial 2 failed: {e:?}"))?;

    if digest_run_1 != digest_run_2 {
        return Err(format!(
            "Determinism violation: digest {digest_run_1:#018x} != {digest_run_2:#018x}"
        ));
    }
    if stats_1 != stats_2 {
        return Err(format!(
            "Determinism violation: substrate stats mismatch: {stats_1:?} != {stats_2:?}"
        ));
    }

    println!("ferrux Deterministic Simulation Testing (DST) PASSED");
    println!("  Seed               : {seed:#018x}");
    println!("  Transitions        : {steps}");
    println!("  Final State Digest : {digest_run_1:#018x} (bit-identical across independent runs)");
    println!(
        "  Syscalls           : {} ok, {} err",
        stats_1.syscalls_ok, stats_1.syscall_errors
    );
    println!(
        "  Substrate Effects  : {} context switches, {} TLB flushes, {} console bytes",
        stats_1.context_switches, stats_1.tlb_flushes, stats_1.console_bytes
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
