#![forbid(unsafe_code)]

use ferrux_abi::{
    ClockId, EffectBatch, GetRandomFlags, HardwareEffect, OpenFlags, ProtFlags, SyscallReq,
    SyscallResp, Whence,
};
use ferrux_hal_tcb::HardwareSubstrate;
use ferrux_kernel::{
    CLONE_SIGHAND, CLONE_THREAD, CloneFlags, DeterministicKernel, EpollEvent, EpollFlags,
    FD_CLOEXEC, FcntlCmd, FutexKey, KernelEvent, MprotectPolicy, O_CLOEXEC, Signal, SocketType,
    StepOutcome,
};
use ferrux_types::{Errno, Fd, Gid, PAGE_SIZE, Pid, Uid, VirtAddr};

/// Default number of deterministic steps executed per DST seed.
pub const STEPS_PER_SEED: u32 = 10_000;
/// Default Ring-B fault injection denominator (`1 / 16` hardware effects fail deterministically).
pub const FAULT_INJECTION_DENOM: u64 = 16;
/// Stack size (8 MiB) recommended for executing `DeterministicKernel` DST trials.
pub const DST_THREAD_STACK_BYTES: usize = 8_388_608;

/// Canonical 16-seed DST suite covering diverse bit patterns and schedule interleavings.
pub const DST_SEEDS: [u64; 16] = [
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

const ELF_IMAGE_LEN: usize = 192;
const ELF_ENTRY_VADDR: u64 = 0x0000_0000_0040_0000;
const FUTEX_ADDR_A: u64 = 0x0000_0000_0060_0000;
const FUTEX_ADDR_B: u64 = 0x0000_0000_0060_0004;
const FUTEX_UNALIGNED_ADDR: u64 = 0x0000_0000_0060_0002;
const INVALID_PID: Pid = Pid(0x000F_FFFF);
const REAP_PERIOD_STEPS: u32 = 64;
const MAX_ACTIVE_CLONES: usize = 6;
const NUM_SELECTORS: u64 = 30;

/// Deterministic xorshift64 PRNG for reproducible simulation fault and schedule generation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    const fn new(seed: u64) -> Self {
        let state = if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        };
        Self { state }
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
    const fn new(seed: u64, denom: u64) -> Self {
        Self {
            rng: DeterministicRng::new(seed ^ 0xFA17_11EC_7040_0001),
            fault_rate_denom: if denom == 0 { 1 } else { denom },
        }
    }
    fn maybe_inject(&mut self) -> Option<Errno> {
        let roll = self.rng.next_u64().checked_rem(self.fault_rate_denom)?;
        if roll != 0 {
            return None;
        }
        Some(if (self.rng.next_u64() & 1) == 0 {
            Errno::Eio
        } else {
            Errno::Enospc
        })
    }
}

/// Deterministic per-trial and aggregate step outcome counters.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StepOutcomeCounts {
    pub timer_ticks: u64,
    pub syscalls_ok: u64,
    pub syscall_errors: u64,
    pub effects_emitted: u64,
    pub halted_steps: u64,
    pub clones_ok: u64,
    pub zombies_reaped: u64,
    pub execve_ok: u64,
    pub lifecycle_ops: u64,
}

fn add_u64(dst: &mut u64, delta: u64) {
    *dst = dst.saturating_add(delta);
}

fn bump(dst: &mut u64) {
    *dst = dst.saturating_add(1);
}

impl StepOutcomeCounts {
    pub fn accumulate(&mut self, o: &Self) {
        add_u64(&mut self.timer_ticks, o.timer_ticks);
        add_u64(&mut self.syscalls_ok, o.syscalls_ok);
        add_u64(&mut self.syscall_errors, o.syscall_errors);
        add_u64(&mut self.effects_emitted, o.effects_emitted);
        add_u64(&mut self.halted_steps, o.halted_steps);
        add_u64(&mut self.clones_ok, o.clones_ok);
        add_u64(&mut self.zombies_reaped, o.zombies_reaped);
        add_u64(&mut self.execve_ok, o.execve_ok);
        add_u64(&mut self.lifecycle_ops, o.lifecycle_ops);
    }
}

/// Simulated Ring-B hardware substrate with optional deterministic fault injection.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SimulatedSubstrate {
    pub context_switches: u64,
    pub tlb_flushes: u64,
    pub console_bytes: u64,
    pub syscalls_ok: u64,
    pub syscall_errors: u64,
    pub injected_faults_eio: u64,
    pub injected_faults_enospc: u64,
    fault_injector: Option<FaultInjector>,
}

impl SimulatedSubstrate {
    #[must_use]
    pub const fn new(fault_seed: u64, fault_rate_denom: Option<u64>) -> Self {
        Self {
            context_switches: 0,
            tlb_flushes: 0,
            console_bytes: 0,
            syscalls_ok: 0,
            syscall_errors: 0,
            injected_faults_eio: 0,
            injected_faults_enospc: 0,
            fault_injector: match fault_rate_denom {
                Some(denom) => Some(FaultInjector::new(fault_seed, denom)),
                None => None,
            },
        }
    }

    #[must_use]
    pub const fn total_injected_faults(&self) -> u64 {
        self.injected_faults_eio
            .saturating_add(self.injected_faults_enospc)
    }

    pub fn accumulate(&mut self, o: &Self) {
        add_u64(&mut self.context_switches, o.context_switches);
        add_u64(&mut self.tlb_flushes, o.tlb_flushes);
        add_u64(&mut self.console_bytes, o.console_bytes);
        add_u64(&mut self.syscalls_ok, o.syscalls_ok);
        add_u64(&mut self.syscall_errors, o.syscall_errors);
        add_u64(&mut self.injected_faults_eio, o.injected_faults_eio);
        add_u64(&mut self.injected_faults_enospc, o.injected_faults_enospc);
    }
}

impl HardwareSubstrate for SimulatedSubstrate {
    fn apply_effect(&mut self, effect: &HardwareEffect) -> Result<(), Errno> {
        if let Some(injector) = self.fault_injector.as_mut()
            && let Some(err) = injector.maybe_inject()
        {
            match err {
                Errno::Eio => bump(&mut self.injected_faults_eio),
                Errno::Enospc => bump(&mut self.injected_faults_enospc),
                _ => {}
            }
            return Err(err);
        }
        match effect {
            HardwareEffect::SwitchAddressSpace { .. } => bump(&mut self.context_switches),
            HardwareEffect::FlushTlbRange { .. } => bump(&mut self.tlb_flushes),
            HardwareEffect::ConsoleWrite { len, .. } => {
                add_u64(&mut self.console_bytes, u64::try_from(*len).unwrap_or(0));
            }
            HardwareEffect::HaltIfNoRunnableTasks
            | HardwareEffect::SetFsBase { .. }
            | HardwareEffect::SetGsBase { .. } => {}
        }
        Ok(())
    }
}

/// Complete deterministic output of a single DST trial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrialResult {
    pub digest: u64,
    pub outcomes: StepOutcomeCounts,
    pub substrate: SimulatedSubstrate,
}

/// Constructs a minimal valid static `ET_EXEC` x86_64 ELF64 binary on the stack.
///
/// Includes an executable `PT_LOAD` (`PF_R | PF_X`) at `0x40_0000` and a `PT_GNU_STACK`
/// requesting `PF_R | PF_W | PF_X` so `sys_execve_with_effects` exercises W^X enforcement.
#[must_use]
pub fn build_minimal_static_elf64() -> [u8; ELF_IMAGE_LEN] {
    let mut img = [0u8; ELF_IMAGE_LEN];
    let patches: [(usize, &[u8]); 19] = [
        (0, &[0x7f, b'E', b'L', b'F', 2, 1, 1]),
        (16, &2u16.to_le_bytes()),                   // ET_EXEC
        (18, &62u16.to_le_bytes()),                  // EM_X86_64
        (20, &1u32.to_le_bytes()),                   // EV_CURRENT
        (24, &ELF_ENTRY_VADDR.to_le_bytes()),        // e_entry
        (32, &64u64.to_le_bytes()),                  // e_phoff
        (52, &64u16.to_le_bytes()),                  // e_ehsize
        (54, &56u16.to_le_bytes()),                  // e_phentsize
        (56, &2u16.to_le_bytes()),                   // e_phnum
        (64, &1u32.to_le_bytes()),                   // Phdr 0: PT_LOAD
        (68, &5u32.to_le_bytes()),                   // PF_R | PF_X
        (72, &0u64.to_le_bytes()),                   // p_offset
        (80, &ELF_ENTRY_VADDR.to_le_bytes()),        // p_vaddr
        (88, &ELF_ENTRY_VADDR.to_le_bytes()),        // p_paddr
        (96, &(ELF_IMAGE_LEN as u64).to_le_bytes()), // p_filesz
        (104, &PAGE_SIZE.to_le_bytes()),             // p_memsz
        (112, &PAGE_SIZE.to_le_bytes()),             // p_align
        (120, &0x6474_e551u32.to_le_bytes()),        // Phdr 1: PT_GNU_STACK
        (124, &7u32.to_le_bytes()),                  // PF_R | PF_W | PF_X
    ];
    for (off, src) in patches {
        if let Some(end) = off.checked_add(src.len())
            && let Some(dst) = img.get_mut(off..end)
        {
            dst.copy_from_slice(src);
        }
    }
    img
}

struct TrialContext {
    kernel: DeterministicKernel,
    substrate: SimulatedSubstrate,
    outcomes: StepOutcomeCounts,
    fault_rate_denom: Option<u64>,
    last_mmap: Option<(Pid, VirtAddr)>,
    last_fd: Option<(Pid, Fd)>,
    rw_flags: OpenFlags,
    wronly_flags: OpenFlags,
    rw_prot: ProtFlags,
    elf_image: [u8; ELF_IMAGE_LEN],
}

impl TrialContext {
    fn new(seed: u64, fault_rate_denom: Option<u64>) -> Result<Self, Errno> {
        let mut kernel = DeterministicKernel::new();
        for i in 0..4u32 {
            let id = 1000u32.saturating_add(i);
            let _ = kernel.spawn_process(Uid(id), Gid(id))?;
        }
        Ok(Self {
            kernel,
            substrate: SimulatedSubstrate::new(seed, fault_rate_denom),
            outcomes: StepOutcomeCounts::default(),
            fault_rate_denom,
            last_mmap: None,
            last_fd: None,
            rw_flags: OpenFlags::decode(OpenFlags::O_CREAT | OpenFlags::O_RDWR)?,
            wronly_flags: OpenFlags::decode(OpenFlags::O_WRONLY)?,
            rw_prot: ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)?,
            elf_image: build_minimal_static_elf64(),
        })
    }

    fn current_pid(&self) -> Option<Pid> {
        self.kernel.sched.current_task().map(|t| t.pid)
    }

    fn record_ok(&mut self) {
        bump(&mut self.substrate.syscalls_ok);
        bump(&mut self.outcomes.syscalls_ok);
    }

    fn record_err(&mut self) {
        bump(&mut self.substrate.syscall_errors);
        bump(&mut self.outcomes.syscall_errors);
    }

    fn apply_effects_batch(&mut self, effects: &EffectBatch) -> Result<(), Errno> {
        self.outcomes.effects_emitted = self
            .outcomes
            .effects_emitted
            .saturating_add(u64::try_from(effects.len()).unwrap_or(0));
        for eff in effects.iter() {
            match self.substrate.apply_effect(eff) {
                Ok(()) => {}
                Err(Errno::Eio | Errno::Enospc) if self.fault_rate_denom.is_some() => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn step_event(&mut self, event: KernelEvent<'_>) -> Result<StepOutcome, Errno> {
        let outcome = self.kernel.step(event)?;
        if outcome.active_pid.is_none() {
            self.outcomes.halted_steps = self.outcomes.halted_steps.saturating_add(1);
        }
        match outcome.syscall_result {
            Some(Ok(SyscallResp::Addr(addr))) => {
                if addr.0 >= 0x0000_7000_0000
                    && let Some(pid) = outcome.active_pid
                {
                    self.last_mmap = Some((pid, addr));
                }
                self.record_ok();
            }
            Some(Ok(SyscallResp::Fd(fd))) => {
                if fd.0 >= 3
                    && let Some(pid) = outcome.active_pid
                {
                    self.last_fd = Some((pid, fd));
                }
                self.record_ok();
            }
            Some(Ok(_)) => self.record_ok(),
            Some(Err(_)) => self.record_err(),
            None => self.outcomes.timer_ticks = self.outcomes.timer_ticks.saturating_add(1),
        }
        self.apply_effects_batch(&outcome.effects)?;
        Ok(outcome)
    }

    fn step_sc(&mut self, req: SyscallReq<'_>) -> Result<StepOutcome, Errno> {
        self.step_event(KernelEvent::Syscall(req))
    }

    fn step_core_selector(&mut self, selector: u64) -> Result<(), Errno> {
        use KernelEvent::Syscall as S;
        use SyscallReq as R;
        let curr_pid = self.current_pid();
        let (rw_f, wo_f, rw_p) = (self.rw_flags, self.wronly_flags, self.rw_prot);
        let mmap = |h, len| {
            S(R::MmapAnon {
                hint: VirtAddr(h),
                len,
                prot: rw_p,
            })
        };
        let seek = |fd, offset, whence| {
            S(R::Lseek {
                fd: Fd(fd),
                offset,
                whence,
            })
        };
        let event = match selector {
            0 => KernelEvent::TimerTick { delta_ns: 250_000 },
            1 => S(R::GetPid),
            2 => S(R::Uname),
            3 => S(R::ClockGetTime {
                clock: ClockId::Monotonic,
            }),
            4 => S(R::Write {
                fd: Fd(1),
                data: b"[ferrux-sim] heartbeat\n",
            }),
            5 => S(R::OpenAt {
                path: b"/sim_log",
                flags: rw_f,
            }),
            6 => seek(3, 0, Whence::SeekSet),
            7 => mmap(0, PAGE_SIZE),
            8 if self.last_mmap.is_some_and(|(o, _)| Some(o) == curr_pid) => {
                let (_, addr) = self.last_mmap.take().ok_or(Errno::Einval)?;
                S(R::Munmap {
                    addr,
                    len: PAGE_SIZE,
                })
            }
            8 => S(R::Brk { new_brk: None }),
            9 if self.last_fd.is_some_and(|(o, _)| Some(o) == curr_pid) => {
                let (_, fd) = self.last_fd.take().ok_or(Errno::Einval)?;
                S(R::Close { fd })
            }
            9 | 10 => S(R::Read { fd: Fd(3), len: 64 }),
            11 => S(R::Brk {
                new_brk: Some(VirtAddr(0x0000_4000_1000)),
            }),
            12 => S(R::SchedYield),
            13 => mmap(0, 0),
            14 => mmap(0x0000_7000_0001, 4097),
            15 => mmap(0xffff_ffff_ffff_f000, 8192),
            16 => seek(3, i64::MIN, Whence::SeekSet),
            17 => seek(3, i64::MAX, Whence::SeekCur),
            18 => seek(1, 0, Whence::SeekEnd),
            _ => S(R::OpenAt {
                path: b"/",
                flags: wo_f,
            }),
        };
        let _ = self.step_event(event)?;
        Ok(())
    }

    fn reap_zombies_recorded(&mut self) -> Result<(), Errno> {
        let reaped = self.kernel.reap_all_zombies()?;
        add_u64(
            &mut self.outcomes.zombies_reaped,
            u64::try_from(reaped).unwrap_or(0),
        );
        Ok(())
    }

    fn step_clone_and_validate(&mut self) -> Result<(), Errno> {
        if CloneFlags::decode(CLONE_THREAD) != Err(Errno::Einval)
            || CloneFlags::decode(CLONE_SIGHAND) != Err(Errno::Einval)
        {
            return Err(Errno::Einval);
        }
        self.record_err();
        self.reap_zombies_recorded()?;

        if self.kernel.sched.runnable_count() < MAX_ACTIVE_CLONES {
            match self.kernel.sys_clone(CloneFlags::FORK, None, None) {
                Ok(_) => {
                    bump(&mut self.outcomes.clones_ok);
                    self.record_ok();
                }
                Err(Errno::Enomem | Errno::Eagain | Errno::Esrch) => self.record_err(),
                Err(e) => return Err(e),
            }
        } else if self.kernel.sched.runnable_count() > 2 {
            let _ = self.step_sc(SyscallReq::Exit { status: 0 })?;
            if let Ok(Some(_)) = self.kernel.sys_wait4(None) {
                bump(&mut self.outcomes.zombies_reaped);
            }
        }
        Ok(())
    }

    fn step_exit_and_reap(&mut self) -> Result<(), Errno> {
        if self.kernel.sched.runnable_count() > 2 {
            let out = self.step_sc(SyscallReq::Exit { status: 0 })?;
            if let Some(Ok(SyscallResp::Exited { pid, .. })) = out.syscall_result
                && self.kernel.sys_wait4(Some(pid))?.is_some()
            {
                bump(&mut self.outcomes.zombies_reaped);
            }
        } else {
            self.reap_zombies_recorded()?;
            let _ = self.step_sc(SyscallReq::SchedYield)?;
        }
        Ok(())
    }

    fn step_execve(&mut self) -> Result<(), Errno> {
        let mut bad_eff = EffectBatch::new();
        let bad = self.kernel.sys_execve_with_effects(
            b"/bin/bad",
            b"NOT_AN_ELF",
            &[b"bad"],
            &[],
            &mut bad_eff,
        );
        if bad != Err(Errno::Enoexec) || !bad_eff.is_empty() {
            return Err(Errno::Einval);
        }
        self.record_err();

        let Some(pid) = self.kernel.sched.current_task().map(|t| t.pid) else {
            return Ok(());
        };
        let mut local_eff = EffectBatch::new();
        let elf = self.elf_image;
        match self.kernel.sys_execve_with_effects(
            b"/bin/dst_init",
            &elf,
            &[b"dst_init"],
            &[b"PATH=/bin"],
            &mut local_eff,
        ) {
            Ok(img) => {
                let wx_ok = !img.executable_stack
                    && self.kernel.process_state(pid).is_some_and(|st| {
                        st.vmas
                            .iter()
                            .flatten()
                            .any(|v| v.start == img.stack_bottom && !v.prot.exec)
                    });
                let flushed = local_eff.iter().any(
                    |e| matches!(e, HardwareEffect::FlushTlbRange { pid: p, .. } if *p == pid),
                );
                if !wx_ok || !flushed {
                    return Err(Errno::Eacces);
                }
                self.apply_effects_batch(&local_eff)?;
                if self.last_mmap.is_some_and(|(p, _)| p == pid) {
                    self.last_mmap = None;
                }
                bump(&mut self.outcomes.execve_ok);
                self.record_ok();
            }
            Err(Errno::Enomem | Errno::Eagain | Errno::Esrch) => {
                self.apply_effects_batch(&local_eff)?;
                self.record_err();
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }

    fn step_pipe_dup3_fcntl_close(&mut self) -> Result<(), Errno> {
        match self.kernel.sys_pipe() {
            Ok((rfd, wfd)) => {
                self.record_ok();
                let target = if rfd == Fd(15) { Fd(14) } else { Fd(15) };
                if let Ok(dup_fd) = self.kernel.sys_dup3(rfd, target, O_CLOEXEC) {
                    self.record_ok();
                    if self.kernel.sys_fcntl(dup_fd, FcntlCmd::GetFd)? != FD_CLOEXEC {
                        return Err(Errno::Einval);
                    }
                    let _ = self.kernel.sys_fcntl(dup_fd, FcntlCmd::SetFd(0))?;
                    if self.kernel.sys_fcntl(dup_fd, FcntlCmd::GetFd)? != 0 {
                        return Err(Errno::Einval);
                    }
                    let _ = self.kernel.sys_fcntl(dup_fd, FcntlCmd::SetFd(FD_CLOEXEC))?;
                    let _ = self.step_sc(SyscallReq::Close { fd: dup_fd })?;
                } else {
                    self.record_err();
                }
                let _ = self.step_sc(SyscallReq::Write {
                    fd: wfd,
                    data: b"dst-pipe",
                })?;
                let _ = self.step_sc(SyscallReq::Read { fd: rfd, len: 16 })?;
                let _ = self.step_sc(SyscallReq::Close { fd: wfd })?;
                let _ = self.step_sc(SyscallReq::Close { fd: rfd })?;
            }
            Err(Errno::Emfile | Errno::Enfile | Errno::Enomem | Errno::Eagain | Errno::Esrch) => {
                self.record_err();
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }

    fn step_mprotect_and_partial_munmap(&mut self) -> Result<(), Errno> {
        let len = PAGE_SIZE.saturating_mul(3);
        let out = self.step_sc(SyscallReq::MmapAnon {
            hint: VirtAddr(0),
            len,
            prot: self.rw_prot,
        })?;
        let Some(Ok(SyscallResp::Addr(base))) = out.syscall_result else {
            return Ok(());
        };
        let rwx =
            ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE | ProtFlags::PROT_EXEC)?;
        let ro = ProtFlags::decode(ProtFlags::PROT_READ)?;
        let policy = MprotectPolicy::EnforceWx;
        if self.kernel.sys_mprotect(base, PAGE_SIZE, rwx, policy) != Err(Errno::Eacces) {
            return Err(Errno::Eacces);
        }
        self.record_err();

        if let Some(mid) = base.checked_add(PAGE_SIZE) {
            match self.kernel.sys_mprotect(mid, PAGE_SIZE, ro, policy) {
                Ok(()) => self.record_ok(),
                Err(Errno::Enomem | Errno::Einval) => self.record_err(),
                Err(e) => return Err(e),
            }
            self.kernel.verify_all_invariants()?;
            let _ = self.step_sc(SyscallReq::Munmap {
                addr: mid,
                len: PAGE_SIZE,
            })?;
            self.kernel.verify_all_invariants()?;
        }
        let _ = self.step_sc(SyscallReq::Munmap {
            addr: base,
            len: PAGE_SIZE,
        })?;
        if let Some(right) = base.checked_add(PAGE_SIZE.saturating_mul(2)) {
            let _ = self.step_sc(SyscallReq::Munmap {
                addr: right,
                len: PAGE_SIZE,
            })?;
        }
        Ok(())
    }

    fn step_futex(&mut self) -> Result<(), Errno> {
        let Some(pid) = self.current_pid() else {
            return Ok(());
        };
        let bad_null = FutexKey::private(pid, VirtAddr(0));
        let bad_kern = FutexKey::private(pid, VirtAddr(VirtAddr::KERNEL_CANONICAL_MIN));
        let bad_align = FutexKey::private(pid, VirtAddr(FUTEX_UNALIGNED_ADDR));
        if self.kernel.futex_wait(bad_null, 0, 0) != Err(Errno::Efault)
            || self.kernel.futex_wait(bad_kern, 0, 0) != Err(Errno::Efault)
            || self.kernel.futex_wait(bad_align, 0, 0) != Err(Errno::Einval)
        {
            return Err(Errno::Efault);
        }
        self.record_err();

        let key_a = FutexKey::private(pid, VirtAddr(FUTEX_ADDR_A));
        let key_b = FutexKey::private(pid, VirtAddr(FUTEX_ADDR_B));
        if self.kernel.futex_wait(key_a, 9, 7) != Err(Errno::Eagain) {
            return Err(Errno::Einval);
        }
        match self.kernel.futex_wait(key_a, 7, 7) {
            Ok(()) => {
                self.record_ok();
                self.kernel.verify_all_invariants()?;
                let mut woken = [Pid(0); 4];
                let _ = self.kernel.futex_requeue(key_a, key_b, 0, 2, &mut woken)?;
                self.kernel.verify_all_invariants()?;
                let _ = self.kernel.futex_wake(key_b, 4, &mut woken)?;
            }
            Err(Errno::Eagain | Errno::Enomem) => self.record_err(),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    fn step_kill(&mut self) -> Result<(), Errno> {
        if self.kernel.sys_kill(INVALID_PID, Signal::Sigusr1) != Err(Errno::Esrch) {
            return Err(Errno::Esrch);
        }
        self.record_err();
        if let Some(pid) = self.current_pid() {
            match self.kernel.sys_kill(pid, Signal::Sigusr1) {
                Ok(_) => {
                    self.record_ok();
                    let _ = self.kernel.signals.deliver_next(pid);
                }
                Err(Errno::Eagain | Errno::Esrch) => self.record_err(),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn step_socketpair(&mut self, use_dgram: bool) -> Result<(), Errno> {
        let ty = if use_dgram {
            SocketType::Datagram
        } else {
            SocketType::Stream
        };
        match self.kernel.socketpair(ty) {
            Ok((sa, sb)) => {
                self.record_ok();
                let payload = b"dst-sock";
                let sent = self.kernel.socket_send(sa, payload)?;
                let mut buf = [0u8; 16];
                let recvd = self.kernel.socket_recv(sb, &mut buf)?;
                if sent != payload.len() || buf.get(..recvd) != Some(payload.as_slice()) {
                    return Err(Errno::Eio);
                }
                self.kernel.socket_close(sa)?;
                self.kernel.socket_close(sb)?;
            }
            Err(Errno::Enomem | Errno::Eagain | Errno::Emfile) => self.record_err(),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    fn step_epoll(&mut self) -> Result<(), Errno> {
        match self.kernel.epoll_create() {
            Ok(eid) => {
                self.record_ok();
                let watch = EpollEvent::new(EpollFlags::EPOLLIN, 0xCAFE_0003);
                self.kernel.epoll_ctl_add(eid, Fd(3), watch)?;
                let mut ready = [EpollEvent::empty(); 2];
                let n = self
                    .kernel
                    .epoll_poll_ready(eid, |_| EpollFlags::EPOLLIN, &mut ready)?;
                if n != 1 || ready.first().map(|e| e.data) != Some(0xCAFE_0003) {
                    return Err(Errno::Eio);
                }
                self.kernel.epoll_ctl_del(eid, Fd(3))?;
                let _ = self.kernel.epoll_remove(eid);
            }
            Err(Errno::Enomem | Errno::Eagain | Errno::Emfile) => self.record_err(),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    fn step_getrandom_and_fuel_preemption(&mut self) -> Result<(), Errno> {
        if GetRandomFlags::decode(GetRandomFlags::GRND_INSECURE | GetRandomFlags::GRND_RANDOM)
            != Err(Errno::Einval)
        {
            return Err(Errno::Einval);
        }
        self.record_err();

        let snap = |k: &DeterministicKernel| k.sched.current_task().map(|t| (t.pid, t.vruntime_ns));
        let Some((p0, v0)) = snap(&self.kernel) else {
            return Ok(());
        };
        for _ in 0..4u8 {
            let _ = self.step_sc(SyscallReq::Close { fd: Fd(999) })?;
            self.kernel.verify_all_invariants()?;
        }
        let (p1, v1) = snap(&self.kernel).ok_or(Errno::Esrch)?;
        if p1 == p0 && v1 <= v0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Runs a single seeded deterministic simulation trial for `steps` transitions.
pub fn execute_dst_trial(
    seed: u64,
    steps: u32,
    fault_rate_denom: Option<u64>,
) -> Result<TrialResult, Errno> {
    let mut ctx = TrialContext::new(seed, fault_rate_denom)?;
    let mut rng = DeterministicRng::new(seed);
    let exit_step = steps.checked_div(2).unwrap_or(0);

    for step in 0..steps {
        if step == exit_step && ctx.kernel.sched.runnable_count() > 1 {
            let _ = ctx.step_sc(SyscallReq::Exit { status: 0 })?;
        } else {
            let sel = rng.next_u64().wrapping_rem(NUM_SELECTORS);
            if sel >= 20 {
                bump(&mut ctx.outcomes.lifecycle_ops);
            }
            match sel {
                0..=19 => ctx.step_core_selector(sel)?,
                20 => ctx.step_clone_and_validate()?,
                21 => ctx.step_exit_and_reap()?,
                22 => ctx.step_execve()?,
                23 => ctx.step_pipe_dup3_fcntl_close()?,
                24 => ctx.step_mprotect_and_partial_munmap()?,
                25 => ctx.step_futex()?,
                26 => ctx.step_kill()?,
                27 => ctx.step_socketpair((rng.next_u64() & 1) == 1)?,
                28 => ctx.step_epoll()?,
                _ => ctx.step_getrandom_and_fuel_preemption()?,
            }
        }
        if step.checked_rem(REAP_PERIOD_STEPS) == Some(0) {
            ctx.reap_zombies_recorded()?;
        }
        let pending = ctx.kernel.take_pending_effects();
        ctx.apply_effects_batch(&pending)?;
        ctx.kernel.verify_all_invariants()?;
    }

    Ok(TrialResult {
        digest: ctx.kernel.state_digest(),
        outcomes: ctx.outcomes,
        substrate: ctx.substrate,
    })
}

/// Runs the full 16-seed × 10,000-step DST suite with 2 independent replays per seed
/// and deterministic Ring-B fault injection.
pub fn run_default_dst() -> Result<(), String> {
    let mut out = StepOutcomeCounts::default();
    let mut sub = SimulatedSubstrate::default();
    let mut parity: usize = 0;

    for (idx, &seed) in DST_SEEDS.iter().enumerate() {
        let r1 = execute_dst_trial(seed, STEPS_PER_SEED, Some(FAULT_INJECTION_DENOM))
            .map_err(|e| format!("DST seed #{idx} ({seed:#018x}) replay 1 failed: {e:?}"))?;
        let r2 = execute_dst_trial(seed, STEPS_PER_SEED, Some(FAULT_INJECTION_DENOM))
            .map_err(|e| format!("DST seed #{idx} ({seed:#018x}) replay 2 failed: {e:?}"))?;
        if r1.digest != r2.digest {
            return Err(format!(
                "Determinism violation on seed {seed:#018x}: digest {:#018x} != {:#018x}",
                r1.digest, r2.digest
            ));
        }
        if r1.outcomes != r2.outcomes || r1.substrate != r2.substrate {
            return Err(format!("Determinism violation on seed {seed:#018x}"));
        }
        if r1.substrate.total_injected_faults() == 0 {
            return Err(format!("Fault injection did not trigger on {seed:#018x}"));
        }
        out.accumulate(&r1.outcomes);
        sub.accumulate(&r1.substrate);
        parity = parity.saturating_add(1);
    }

    let n = DST_SEEDS.len();
    let steps = u64::try_from(n)
        .unwrap_or(0)
        .saturating_mul(u64::from(STEPS_PER_SEED));
    println!("ferrux Deterministic Simulation Testing (DST) PASSED");
    println!("  Seeds              : {n} ({parity}/{n} digest parity)");
    println!(
        "  Steps              : {steps} ({STEPS_PER_SEED} per seed, 2 independent replays each)"
    );
    println!(
        "  Syscalls           : {} ok, {} err",
        out.syscalls_ok, out.syscall_errors
    );
    println!(
        "  Lifecycle Ops      : {} total ({} clones, {} execve, {} zombies reaped)",
        out.lifecycle_ops, out.clones_ok, out.execve_ok, out.zombies_reaped
    );
    println!(
        "  Timer / Effects    : {} timer ticks, {} effects emitted, {} halted steps",
        out.timer_ticks, out.effects_emitted, out.halted_steps
    );
    println!(
        "  Injected Faults    : {} total ({} Eio, {} Enospc)",
        sub.total_injected_faults(),
        sub.injected_faults_eio,
        sub.injected_faults_enospc
    );
    println!(
        "  Substrate Effects  : {} context switches, {} TLB flushes, {} console bytes",
        sub.context_switches, sub.tlb_flushes, sub.console_bytes
    );
    Ok(())
}
