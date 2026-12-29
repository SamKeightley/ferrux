#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_abi::{EffectBatch, HardwareEffect, ProtFlags, SyscallReq, SyscallResp, UtsName};
use ferrux_ipc::{Pipe, PipeArena};
use ferrux_mm::{MemoryManager, MprotectPolicy};
use ferrux_sched::{SYSCALL_FUEL_COST_NS, Scheduler};
use ferrux_signal::{Signal, SignalTable};
use ferrux_types::{
    DeterministicHasher, Errno, Fd, GenId, Gid, LogicalTick, Pid, Timespec, Uid, VirtAddr,
};
use ferrux_vfs::{FcntlCmd, FileStat, VfsState};

/// External event driving the Sans-IO deterministic kernel state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelEvent<'a> {
    /// Hardware or simulated monotonic timer interrupt tick.
    TimerTick { delta_ns: u64 },
    /// System call trapped from the currently running user task.
    Syscall(SyscallReq<'a>),
}

/// Complete deterministic outcome of a single `DeterministicKernel::step` transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepOutcome {
    pub active_pid: Option<Pid>,
    pub syscall_result: Option<Result<SyscallResp, Errno>>,
    pub effects: EffectBatch,
    pub clock: LogicalTick,
}

/// Top-level `#![forbid(unsafe_code)]`, `#![no_std]` Sans-IO Linux Kernel Core.
#[derive(Debug, Default)]
pub struct DeterministicKernel {
    pub clock: LogicalTick,
    pub sched: Scheduler,
    pub mm: MemoryManager,
    pub vfs: VfsState,
    pub signals: SignalTable,
    pub pipes: PipeArena,
}

impl DeterministicKernel {
    #[must_use]
    pub fn new() -> Self {
        Self {
            clock: LogicalTick(0),
            sched: Scheduler::new(),
            mm: MemoryManager::new(),
            vfs: VfsState::new(),
            signals: SignalTable::new(),
            pipes: PipeArena::new(),
        }
    }

    /// Spawns a new isolated user process with its own virtual address space, POSIX FD table,
    /// and signal table entry.
    pub fn spawn_process(&mut self, uid: Uid, gid: Gid) -> Result<Pid, Errno> {
        let placeholder_pid = Pid(0);
        let space_id = self.mm.create_space(placeholder_pid)?;
        let fd_table = match self.vfs.create_fd_table() {
            Ok(t) => t,
            Err(e) => {
                let _ = self.mm.destroy_space(space_id);
                return Err(e);
            }
        };
        match self.sched.spawn_task(uid, gid, space_id, fd_table) {
            Ok((pid, _task_id)) => {
                if let Err(e) = self.mm.set_space_owner(space_id, pid) {
                    let _ = self.vfs.destroy_fd_table(fd_table);
                    let _ = self.mm.destroy_space(space_id);
                    return Err(e);
                }
                if let Err(e) = self.signals.register_process(pid) {
                    let _ = self.vfs.destroy_fd_table(fd_table);
                    let _ = self.mm.destroy_space(space_id);
                    return Err(e);
                }
                Ok(pid)
            }
            Err(e) => {
                let _ = self.vfs.destroy_fd_table(fd_table);
                let _ = self.mm.destroy_space(space_id);
                Err(e)
            }
        }
    }

    /// Pure, deterministic kernel state transition function.
    pub fn step(&mut self, event: KernelEvent<'_>) -> Result<StepOutcome, Errno> {
        let mut effects = EffectBatch::new();
        let prev_pid = self.sched.current_task().map(|t| t.pid);

        let syscall_result = match event {
            KernelEvent::TimerTick { delta_ns } => {
                self.clock.0 = self.clock.0.saturating_add(delta_ns);
                let _ = self.sched.account_and_reschedule(delta_ns);
                let _ = self.sched.wake_due_tasks(self.clock.0);
                None
            }
            KernelEvent::Syscall(req) => {
                self.clock.0 = self.clock.0.saturating_add(SYSCALL_FUEL_COST_NS);
                Some(self.dispatch_syscall(req, &mut effects))
            }
        };

        let next_pid = self.sched.current_task().map(|t| t.pid);
        if next_pid != prev_pid {
            if let Some(pid) = next_pid {
                let _ = effects.push(HardwareEffect::SwitchAddressSpace { next_pid: pid });
            } else {
                let _ = effects.push(HardwareEffect::HaltIfNoRunnableTasks);
            }
        }

        Ok(StepOutcome {
            active_pid: next_pid,
            syscall_result,
            effects,
            clock: self.clock,
        })
    }

    /// Forwards `mprotect(2)` for the currently running process's address space.
    pub fn sys_mprotect(
        &mut self,
        addr: VirtAddr,
        len: u64,
        prot: ProtFlags,
        policy: MprotectPolicy,
    ) -> Result<(), Errno> {
        let space_id = self.sched.current_task().ok_or(Errno::Esrch)?.address_space;
        self.mm.sys_mprotect(space_id, addr, len, prot, policy)
    }

    /// Forwards `fstat(2)` for the currently running process's FD table.
    pub fn sys_fstat(&self, fd: Fd) -> Result<FileStat, Errno> {
        let fd_table = self.sched.current_task().ok_or(Errno::Esrch)?.fd_table;
        self.vfs.sys_fstat(fd_table, fd)
    }

    /// Forwards `dup3(2)` for the currently running process's FD table.
    pub fn sys_dup3(&mut self, oldfd: Fd, newfd: Fd, flags: u32) -> Result<Fd, Errno> {
        let fd_table = self.sched.current_task().ok_or(Errno::Esrch)?.fd_table;
        self.vfs.sys_dup3(fd_table, oldfd, newfd, flags)
    }

    /// Forwards `fcntl(2)` for the currently running process's FD table.
    pub fn sys_fcntl(&mut self, fd: Fd, cmd: FcntlCmd) -> Result<u32, Errno> {
        let fd_table = self.sched.current_task().ok_or(Errno::Esrch)?.fd_table;
        self.vfs.sys_fcntl(fd_table, fd, cmd)
    }

    /// Reaps an exited child process (`wait4(2)` semantics) and removes its signal table entry.
    pub fn sys_wait4(&mut self, target: Option<Pid>) -> Result<Option<(Pid, i32)>, Errno> {
        let reaped = self.sched.reap_exited(target)?;
        if let Some((pid, _status)) = reaped {
            let _ = self.signals.unregister_process(pid);
        }
        Ok(reaped)
    }

    /// Sends `sig` from the currently running process to `target` (`kill(2)` semantics).
    pub fn sys_kill(&mut self, target: Pid, sig: Signal) -> Result<bool, Errno> {
        let sender = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        self.signals.kill(target, sig, sender)
    }

    /// Puts the currently running process to sleep for `duration_ns` (`nanosleep(2)` semantics).
    pub fn sys_nanosleep(&mut self, duration_ns: u64) -> Result<Option<Pid>, Errno> {
        let pid = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        let wake_at_ns = self.clock.0.saturating_add(duration_ns);
        self.sched.sleep_until(pid, wake_at_ns)
    }

    /// Allocates a new anonymous pipe in the kernel's [`PipeArena`].
    pub fn pipe_create(&mut self) -> Result<GenId<Pipe>, Errno> {
        self.pipes.create_pipe()
    }

    fn dispatch_syscall(
        &mut self,
        req: SyscallReq<'_>,
        effects: &mut EffectBatch,
    ) -> Result<SyscallResp, Errno> {
        let (curr_pid, space_id, fd_table) = {
            let task = self.sched.current_task().ok_or(Errno::Esrch)?;
            (task.pid, task.address_space, task.fd_table)
        };

        let is_yield = matches!(req, SyscallReq::SchedYield);
        let resp = match req {
            SyscallReq::GetPid => Ok(SyscallResp::Pid(curr_pid)),
            SyscallReq::Uname => Ok(SyscallResp::Uts(UtsName::deterministic_default())),
            SyscallReq::ClockGetTime { .. } => {
                Ok(SyscallResp::Time(Timespec::from_nanos(self.clock.0)))
            }
            SyscallReq::SchedYield => {
                let _ = self.sched.sys_sched_yield();
                Ok(SyscallResp::Unit)
            }
            SyscallReq::Brk { new_brk } => {
                let addr = self.mm.sys_brk(space_id, new_brk)?;
                Ok(SyscallResp::Addr(addr))
            }
            SyscallReq::MmapAnon { hint, len, prot } => {
                let addr = self.mm.sys_mmap_anon(space_id, hint, len, prot)?;
                Ok(SyscallResp::Addr(addr))
            }
            SyscallReq::Munmap { addr, len } => {
                self.mm.sys_munmap(space_id, addr, len)?;
                effects.push(HardwareEffect::FlushTlbRange {
                    pid: curr_pid,
                    start: addr,
                    len,
                })?;
                Ok(SyscallResp::Unit)
            }
            SyscallReq::OpenAt { path, flags } => {
                let fd = self.vfs.sys_openat(fd_table, path, flags)?;
                Ok(SyscallResp::Fd(fd))
            }
            SyscallReq::Close { fd } => {
                self.vfs.sys_close(fd_table, fd)?;
                Ok(SyscallResp::Unit)
            }
            SyscallReq::Read { fd, len } => {
                let (bytes, count) = self.vfs.sys_read(fd_table, fd, len)?;
                Ok(SyscallResp::ReadData { bytes, len: count })
            }
            SyscallReq::Write { fd, data } => {
                let count = self.vfs.sys_write(fd_table, fd, data, effects)?;
                Ok(SyscallResp::Count(count))
            }
            SyscallReq::Lseek { fd, offset, whence } => {
                let pos = self.vfs.sys_lseek(fd_table, fd, offset, whence)?;
                Ok(SyscallResp::Offset(pos))
            }
            SyscallReq::Exit { status } => {
                let (exited_pid, mm_id, fd_id, _next) = self.sched.sys_exit(status)?;
                // TODO(phase-1): defer zombie reaping until wait4 is wired.
                self.vfs.destroy_fd_table(fd_id)?;
                self.mm.destroy_space(mm_id)?;
                return Ok(SyscallResp::Exited {
                    pid: exited_pid,
                    status,
                });
            }
        };

        if !is_yield {
            let _ = self.sched.account_and_reschedule(SYSCALL_FUEL_COST_NS);
        }
        resp
    }

    /// Global machine-checked invariant audit across Scheduler, MemoryManager, VFS,
    /// SignalTable, and PipeArena.
    pub fn verify_all_invariants(&self) -> Result<(), Errno> {
        self.sched.verify_invariants()?;
        self.mm.verify_invariants()?;
        self.vfs.verify_invariants()?;
        self.signals.verify_invariants()?;
        self.pipes.verify_invariants()?;
        Ok(())
    }

    /// Computes a platform-independent FNV-1a 64-bit digest over all deterministic kernel subsystems.
    #[must_use]
    pub fn state_digest(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.clock.0);
        self.sched.hash_state(&mut hasher);
        self.mm.hash_state(&mut hasher);
        self.vfs.hash_state(&mut hasher);
        self.signals.hash_state(&mut hasher);
        self.pipes.hash_state(&mut hasher);
        hasher.finish()
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use ferrux_abi::ProtFlags;
    use ferrux_types::VirtAddr;

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_mmap_preserves_vma_non_overlap() {
        let mut kernel = DeterministicKernel::new();
        if kernel.spawn_process(Uid(1000), Gid(1000)).is_ok() {
            let len1: u64 = kani::any();
            let len2: u64 = kani::any();
            kani::assume(len1 <= 16384);
            kani::assume(len2 <= 16384);
            let prot = ProtFlags {
                read: true,
                write: true,
                exec: false,
            };
            let _ = kernel.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                hint: VirtAddr(0),
                len: len1,
                prot,
            }));
            let _ = kernel.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                hint: VirtAddr(0),
                len: len2,
                prot,
            }));
            assert!(kernel.verify_all_invariants().is_ok());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrux_abi::{OpenFlags, Whence};
    use ferrux_signal::{DefaultAction, DeliveryOutcome};

    fn with_large_stack<F, R>(f: F) -> Option<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(f)
            .ok()
            .and_then(|handle| handle.join().ok())
    }

    #[test]
    fn vfs_mm_and_sched_preserve_invariants_and_determinism() {
        let run_scenario = || -> Result<u64, Errno> {
            let mut k = DeterministicKernel::new();
            let p1 = k.spawn_process(Uid(0), Gid(0))?;
            let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
            assert_eq!(p1, Pid(1));
            assert_eq!(p2, Pid(2));

            let flags = OpenFlags::decode(OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
            let out_open = k.step(KernelEvent::Syscall(SyscallReq::OpenAt {
                path: b"/tmp_note",
                flags,
            }))?;
            assert_eq!(out_open.syscall_result, Some(Ok(SyscallResp::Fd(Fd(3)))));

            let _ = k.step(KernelEvent::Syscall(SyscallReq::Write {
                fd: Fd(3),
                data: b"safe-rust-linux",
            }))?;
            let _ = k.step(KernelEvent::Syscall(SyscallReq::Lseek {
                fd: Fd(3),
                offset: 0,
                whence: Whence::SeekSet,
            }))?;

            let prot = ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)?;
            let _ = k.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                hint: VirtAddr(0),
                len: 8192,
                prot,
            }))?;
            let _ = k.step(KernelEvent::TimerTick {
                delta_ns: 1_000_000,
            })?;
            k.verify_all_invariants()?;
            Ok(k.state_digest())
        };

        let digest_a = with_large_stack(run_scenario);
        let digest_b = with_large_stack(run_scenario);
        assert!(matches!(digest_a, Some(Ok(_))));
        assert_eq!(digest_a, digest_b);
    }

    #[test]
    fn wait4_reaps_exited_process_and_unregisters_signals() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let p1 = k.spawn_process(Uid(1000), Gid(1000))?;
            let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
            assert_eq!(p1, Pid(1));
            assert_eq!(p2, Pid(2));

            assert_eq!(k.sys_wait4(Some(p1))?, None);
            let exit_out = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 42 }))?;
            assert_eq!(
                exit_out.syscall_result,
                Some(Ok(SyscallResp::Exited {
                    pid: p1,
                    status: 42,
                }))
            );
            assert_eq!(k.sys_wait4(Some(p1))?, Some((p1, 42)));
            assert_eq!(k.sys_wait4(Some(p1)), Err(Errno::Echild));
            assert!(k.signals.get(p1).is_none());
            assert!(k.signals.get(p2).is_some());
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn kill_delivers_signal_with_sender_metadata() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let p1 = k.spawn_process(Uid(0), Gid(0))?;
            let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
            let digest_before = k.state_digest();

            assert!(k.sys_kill(p2, Signal::Sigusr1)?);
            let digest_after = k.state_digest();
            assert_ne!(digest_before, digest_after);

            assert_eq!(
                k.signals.deliver_next(p2)?,
                DeliveryOutcome::Default {
                    signal: Signal::Sigusr1,
                    action: DefaultAction::Terminate,
                    sender: p1,
                }
            );
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn nanosleep_wakes_on_timer_tick() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let p1 = k.spawn_process(Uid(1000), Gid(1000))?;
            let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
            assert_eq!(k.sched.current_task().map(|t| t.pid), Some(p1));

            assert_eq!(k.sys_nanosleep(500_000)?, Some(p2));
            assert_eq!(k.sched.sleeping_count(), 1);
            assert_eq!(k.sched.current_task().map(|t| t.pid), Some(p2));

            let _ = k.step(KernelEvent::TimerTick { delta_ns: 200_000 })?;
            assert_eq!(k.sched.sleeping_count(), 1);
            k.verify_all_invariants()?;

            let _ = k.step(KernelEvent::TimerTick { delta_ns: 400_000 })?;
            assert_eq!(k.sched.sleeping_count(), 0);
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn pipe_create_round_trip_updates_digest_and_invariants() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let digest_empty = k.state_digest();
            let pipe_id = k.pipe_create()?;
            assert_eq!(k.pipes.write(pipe_id, b"ferrux-kernel-pipe")?, 18);
            let digest_written = k.state_digest();
            assert_ne!(digest_empty, digest_written);

            let mut buf = [0u8; 32];
            let n = k.pipes.read(pipe_id, &mut buf)?;
            assert_eq!(n, 18);
            assert_eq!(buf.get(..18), Some(b"ferrux-kernel-pipe".as_slice()));

            k.pipes.close_write(pipe_id)?;
            k.pipes.close_read(pipe_id)?;
            assert!(k.pipes.is_empty());
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }
}
