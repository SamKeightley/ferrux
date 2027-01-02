use ferrux_abi::{OpenFlags, ProtFlags, SyscallReq, SyscallResp};
use ferrux_ipc::MAX_PIPES;
use ferrux_kernel::{DeterministicKernel, KernelEvent};
use ferrux_mm::{DEFAULT_MMAP_BASE, MprotectPolicy};
use ferrux_sched::MAX_TASKS;
use ferrux_signal::{
    DefaultAction, DeliveryOutcome, SigAction, SigDisposition, SigHow, SigSet, Signal,
};
use ferrux_types::{Errno, Fd, Gid, Pid, Uid, VirtAddr};
use ferrux_vfs::{
    F_DUPFD, F_GETFL, F_SETFL, FcntlCmd, MAX_FDS_PER_PROC, O_CLOEXEC, S_IFCHR, S_IFREG,
};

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

fn prot_rw() -> Result<ProtFlags, Errno> {
    ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)
}

fn prot_rx() -> Result<ProtFlags, Errno> {
    ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_EXEC)
}

fn prot_rwx() -> Result<ProtFlags, Errno> {
    ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE | ProtFlags::PROT_EXEC)
}

fn mmap_two_pages(k: &mut DeterministicKernel) -> Result<VirtAddr, Errno> {
    let out = k.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
        hint: VirtAddr(DEFAULT_MMAP_BASE),
        len: 8192,
        prot: prot_rw()?,
    }))?;
    match out.syscall_result {
        Some(Ok(SyscallResp::Addr(addr))) => Ok(addr),
        Some(Err(e)) => Err(e),
        _ => Err(Errno::Eio),
    }
}

fn open_rw_file(k: &mut DeterministicKernel, path: &[u8]) -> Result<Fd, Errno> {
    let flags = OpenFlags::decode(OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
    let out = k.step(KernelEvent::Syscall(SyscallReq::OpenAt { path, flags }))?;
    match out.syscall_result {
        Some(Ok(SyscallResp::Fd(fd))) => Ok(fd),
        Some(Err(e)) => Err(e),
        _ => Err(Errno::Eio),
    }
}

#[test]
fn mprotect_enforces_wx_and_validates_ranges() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        assert_eq!(
            k.sys_mprotect(
                VirtAddr(DEFAULT_MMAP_BASE),
                4096,
                prot_rw()?,
                MprotectPolicy::EnforceWx
            ),
            Err(Errno::Esrch)
        );

        let _pid = k.spawn_process(Uid(1000), Gid(1000))?;
        let addr = mmap_two_pages(&mut k)?;
        let digest_before = k.state_digest();

        // EnforceWx rejects simultaneous write + exec without mutating state.
        assert_eq!(
            k.sys_mprotect(addr, 8192, prot_rwx()?, MprotectPolicy::EnforceWx),
            Err(Errno::Eacces)
        );
        assert_eq!(k.state_digest(), digest_before);

        // EnforceWx accepts RW -> RX transition and updates digest.
        k.sys_mprotect(addr, 8192, prot_rx()?, MprotectPolicy::EnforceWx)?;
        let digest_rx = k.state_digest();
        assert_ne!(digest_before, digest_rx);

        // AllowWx permits RWX transition for Linux compatibility.
        k.sys_mprotect(addr, 8192, prot_rwx()?, MprotectPolicy::AllowWx)?;
        assert_ne!(digest_rx, k.state_digest());

        // Range and alignment validation errors.
        let unaligned = VirtAddr(addr.0.saturating_add(1));
        assert_eq!(
            k.sys_mprotect(unaligned, 4096, prot_rw()?, MprotectPolicy::AllowWx),
            Err(Errno::Einval)
        );
        assert_eq!(
            k.sys_mprotect(addr, 0, prot_rw()?, MprotectPolicy::AllowWx),
            Err(Errno::Einval)
        );
        let unmapped = VirtAddr(addr.0.saturating_add(16384));
        assert_eq!(
            k.sys_mprotect(unmapped, 4096, prot_rw()?, MprotectPolicy::AllowWx),
            Err(Errno::Enomem)
        );
        // Partial mprotect splits the 2-page VMA cleanly per POSIX/Linux semantics.
        assert_eq!(
            k.sys_mprotect(addr, 4096, prot_rw()?, MprotectPolicy::AllowWx),
            Ok(())
        );

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn fstat_reports_regular_and_device_metadata() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        assert_eq!(k.sys_fstat(Fd(1)), Err(Errno::Esrch));

        let _pid = k.spawn_process(Uid(1000), Gid(1000))?;
        let fd = open_rw_file(&mut k, b"/stat_target")?;
        let payload = b"ferrux-fstat-check";
        let _ = k.step(KernelEvent::Syscall(SyscallReq::Write {
            fd,
            data: payload,
        }))?;

        let st = k.sys_fstat(fd)?;
        assert_eq!(st.mode, S_IFREG | 0o644);
        assert_eq!(st.nlink, 1);
        assert_eq!(st.size, u64::try_from(payload.len()).unwrap_or(0));
        assert_eq!(st.rdev, 0);
        assert_eq!(st.blocks, 1);

        // Standard console FD reports character device metadata.
        let console_st = k.sys_fstat(Fd(1))?;
        assert_eq!(console_st.mode & S_IFCHR, S_IFCHR);
        assert_ne!(console_st.rdev, 0);

        // Closed / invalid FDs return EBADF.
        assert_eq!(k.sys_fstat(Fd(12)), Err(Errno::Ebadf));
        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn dup3_duplicates_replaces_and_validates_flags() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        assert_eq!(k.sys_dup3(Fd(1), Fd(4), 0), Err(Errno::Esrch));

        let _pid = k.spawn_process(Uid(1000), Gid(1000))?;
        let fd_a = open_rw_file(&mut k, b"/dup_a")?;
        let fd_b = open_rw_file(&mut k, b"/dup_b")?;
        let _ = k.step(KernelEvent::Syscall(SyscallReq::Write {
            fd: fd_a,
            data: b"alpha",
        }))?;

        // Invalid flags and identical FDs must fail with EINVAL.
        assert_eq!(k.sys_dup3(fd_a, Fd(7), 0x1), Err(Errno::Einval));
        assert_eq!(k.sys_dup3(fd_a, fd_a, 0), Err(Errno::Einval));
        assert_eq!(
            k.sys_dup3(fd_a, Fd(u32::try_from(MAX_FDS_PER_PROC).unwrap_or(16)), 0),
            Err(Errno::Ebadf)
        );
        assert_eq!(k.sys_dup3(Fd(12), Fd(7), 0), Err(Errno::Ebadf));

        // Duplicate fd_a -> fd 7 with O_CLOEXEC.
        let dup_fd = k.sys_dup3(fd_a, Fd(7), O_CLOEXEC)?;
        assert_eq!(dup_fd, Fd(7));
        assert_eq!(k.sys_fstat(dup_fd)?.ino, k.sys_fstat(fd_a)?.ino);

        // Replace already-open fd_b with fd_a.
        assert_eq!(k.sys_dup3(fd_a, fd_b, 0)?, fd_b);
        assert_eq!(k.sys_fstat(fd_b)?.ino, k.sys_fstat(fd_a)?.ino);

        // Closing original fd_a leaves duplicates valid.
        let _ = k.step(KernelEvent::Syscall(SyscallReq::Close { fd: fd_a }))?;
        assert_eq!(k.sys_fstat(fd_a), Err(Errno::Ebadf));
        assert_eq!(k.sys_fstat(dup_fd)?.size, 5);
        assert_eq!(k.sys_fstat(fd_b)?.size, 5);

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn fcntl_handles_getfl_setfl_and_dupfd() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        assert_eq!(k.sys_fcntl(Fd(1), FcntlCmd::GetFl), Err(Errno::Esrch));

        let _pid = k.spawn_process(Uid(1000), Gid(1000))?;
        let fd = open_rw_file(&mut k, b"/fcntl_file")?;

        let fl_initial = k.sys_fcntl(fd, FcntlCmd::decode(F_GETFL, 0)?)?;
        assert_eq!(fl_initial & OpenFlags::O_APPEND, 0);

        // Enable O_APPEND via F_SETFL.
        assert_eq!(
            k.sys_fcntl(fd, FcntlCmd::decode(F_SETFL, OpenFlags::O_APPEND)?)?,
            0
        );
        let fl_append = k.sys_fcntl(fd, FcntlCmd::GetFl)?;
        assert_eq!(fl_append & OpenFlags::O_APPEND, OpenFlags::O_APPEND);

        // Clear O_APPEND via F_SETFL.
        assert_eq!(k.sys_fcntl(fd, FcntlCmd::SetFl(0))?, 0);
        let fl_cleared = k.sys_fcntl(fd, FcntlCmd::GetFl)?;
        assert_eq!(fl_cleared & OpenFlags::O_APPEND, 0);

        // F_DUPFD selects the lowest available FD >= arg.
        let dup_raw = k.sys_fcntl(fd, FcntlCmd::decode(F_DUPFD, 6)?)?;
        assert_eq!(dup_raw, 6);
        assert_eq!(k.sys_fstat(Fd(dup_raw))?.ino, k.sys_fstat(fd)?.ino);

        let dup_next = k.sys_fcntl(fd, FcntlCmd::DupFd(Fd(6)))?;
        assert_eq!(dup_next, 7);

        // Out-of-range F_DUPFD fails with EINVAL; bad FD fails with EBADF.
        assert_eq!(
            k.sys_fcntl(
                fd,
                FcntlCmd::DupFd(Fd(u32::try_from(MAX_FDS_PER_PROC).unwrap_or(16)))
            ),
            Err(Errno::Einval)
        );
        assert_eq!(k.sys_fcntl(Fd(14), FcntlCmd::GetFl), Err(Errno::Ebadf));

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn wait4_reaps_across_multi_process_churn() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let rounds = MAX_TASKS.saturating_add(4);

        for round in 0..rounds {
            let status = i32::try_from(round).unwrap_or(0);
            let pid = k.spawn_process(Uid(1000), Gid(1000))?;
            assert_eq!(k.sys_wait4(Some(pid))?, None);

            let out = k.step(KernelEvent::Syscall(SyscallReq::Exit { status }))?;
            assert_eq!(
                out.syscall_result,
                Some(Ok(SyscallResp::Exited { pid, status }))
            );

            // Reap using wildcard on even rounds and explicit PID on odd rounds.
            let target = if round % 2 == 0 { None } else { Some(pid) };
            assert_eq!(k.sys_wait4(target)?, Some((pid, status)));
            assert_eq!(k.sys_wait4(Some(pid)), Err(Errno::Echild));
            assert!(k.signals.get(pid).is_none());
            k.verify_all_invariants()?;
        }

        // Batch spawn and reap out-of-order zombies.
        let p_a = k.spawn_process(Uid(1000), Gid(1000))?;
        let p_b = k.spawn_process(Uid(1000), Gid(1000))?;
        let p_c = k.spawn_process(Uid(1000), Gid(1000))?;

        let _ = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 11 }))?;
        let _ = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 22 }))?;
        assert_eq!(k.sys_wait4(Some(p_b))?, Some((p_b, 22)));
        assert_eq!(k.sys_wait4(Some(p_a))?, Some((p_a, 11)));
        assert_eq!(k.sys_wait4(Some(p_c))?, None);
        assert!(k.signals.get(p_a).is_none());
        assert!(k.signals.get(p_b).is_none());
        assert!(k.signals.get(p_c).is_some());

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn kill_coalesces_duplicates_and_respects_uncatchable_sigkill() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        assert_eq!(k.sys_kill(Pid(1), Signal::Sigusr1), Err(Errno::Esrch));

        let sender = k.spawn_process(Uid(0), Gid(0))?;
        let target = k.spawn_process(Uid(1000), Gid(1000))?;

        // Invalid target PID returns ESRCH.
        assert_eq!(k.sys_kill(Pid(999), Signal::Sigusr1), Err(Errno::Esrch));

        // Duplicate standard signal coalesces into a single pending entry.
        let digest_before = k.state_digest();
        assert!(k.sys_kill(target, Signal::Sigusr1)?);
        assert_ne!(k.state_digest(), digest_before);
        assert!(!k.sys_kill(target, Signal::Sigusr1)?);

        assert_eq!(
            k.signals.deliver_next(target)?,
            DeliveryOutcome::Default {
                signal: Signal::Sigusr1,
                action: DefaultAction::Terminate,
                sender,
            }
        );
        assert_eq!(k.signals.deliver_next(target)?, DeliveryOutcome::None);

        // Attempting to ignore or block SIGKILL still delivers Terminate.
        let ignore = SigAction::new(SigDisposition::Ignore, SigSet::EMPTY, 0)?;
        assert_eq!(
            k.signals.sigaction(target, Signal::Sigkill, Some(ignore)),
            Err(Errno::Einval)
        );
        let mut block = SigSet::EMPTY;
        block.insert(Signal::Sigkill);
        let _ = k.signals.sigprocmask(target, SigHow::Block, Some(block))?;

        assert!(k.sys_kill(target, Signal::Sigkill)?);
        assert!(k.sys_kill(target, Signal::Sigusr2)?);
        assert_eq!(
            k.signals.deliver_next(target)?,
            DeliveryOutcome::Default {
                signal: Signal::Sigkill,
                action: DefaultAction::Terminate,
                sender,
            }
        );
        assert_eq!(
            k.signals.deliver_next(target)?,
            DeliveryOutcome::Default {
                signal: Signal::Sigusr2,
                action: DefaultAction::Terminate,
                sender,
            }
        );

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn nanosleep_staggered_deadlines_wake_on_timer_ticks() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        assert_eq!(k.sys_nanosleep(100_000), Err(Errno::Esrch));

        let p1 = k.spawn_process(Uid(1000), Gid(1000))?;
        let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
        let _p3 = k.spawn_process(Uid(1000), Gid(1000))?;

        // Put p1 to sleep for 300us and p2 for 700us.
        assert_eq!(k.sched.current_task().map(|t| t.pid), Some(p1));
        assert_eq!(k.sys_nanosleep(300_000)?, Some(p2));
        assert_eq!(k.sched.sleeping_count(), 1);

        let next = k.sys_nanosleep(700_000)?;
        assert!(next.is_some());
        assert_eq!(k.sched.sleeping_count(), 2);

        // Before first deadline: both stay asleep.
        let _ = k.step(KernelEvent::TimerTick { delta_ns: 250_000 })?;
        assert_eq!(k.sched.sleeping_count(), 2);

        // Crossing 300us wakes p1 only.
        let _ = k.step(KernelEvent::TimerTick { delta_ns: 100_000 })?;
        assert_eq!(k.sched.sleeping_count(), 1);
        k.verify_all_invariants()?;

        // Crossing 700us wakes p2.
        let _ = k.step(KernelEvent::TimerTick { delta_ns: 400_000 })?;
        assert_eq!(k.sched.sleeping_count(), 0);
        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn pipe_create_supports_multiple_pipes_and_capacity_limit() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let digest_empty = k.state_digest();

        let p_a = k.pipe_create()?;
        let p_b = k.pipe_create()?;
        assert_ne!(p_a, p_b);

        let msg_a = b"pipe-alpha";
        let msg_b = b"pipe-beta-2";
        assert_eq!(k.pipes.write(p_a, msg_a)?, msg_a.len());
        assert_eq!(k.pipes.write(p_b, msg_b)?, msg_b.len());
        assert_ne!(digest_empty, k.state_digest());

        let mut buf = [0u8; 32];
        let n_b = k.pipes.read(p_b, &mut buf)?;
        assert_eq!(buf.get(..n_b), Some(msg_b.as_slice()));
        let n_a = k.pipes.read(p_a, &mut buf)?;
        assert_eq!(buf.get(..n_a), Some(msg_a.as_slice()));

        k.pipes.close_write(p_a)?;
        k.pipes.close_read(p_a)?;
        k.pipes.close_write(p_b)?;
        k.pipes.close_read(p_b)?;
        assert!(k.pipes.is_empty());

        // Fill arena to MAX_PIPES and verify overflow returns an error.
        let mut created = Vec::new();
        for _ in 0..MAX_PIPES {
            created.push(k.pipe_create()?);
        }
        assert!(k.pipe_create().is_err());

        for id in created {
            k.pipes.close_write(id)?;
            k.pipes.close_read(id)?;
        }
        assert!(k.pipes.is_empty());
        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn combined_phase1_syscalls_are_deterministic_with_valid_invariants() {
    let run = || -> Result<u64, Errno> {
        let mut k = DeterministicKernel::new();
        let p1 = k.spawn_process(Uid(0), Gid(0))?;

        let addr = mmap_two_pages(&mut k)?;
        k.sys_mprotect(addr, 8192, prot_rx()?, MprotectPolicy::EnforceWx)?;

        let fd = open_rw_file(&mut k, b"/det_file")?;
        let _ = k.step(KernelEvent::Syscall(SyscallReq::Write {
            fd,
            data: b"deterministic-phase1",
        }))?;
        let st = k.sys_fstat(fd)?;
        assert_eq!(st.size, 20);

        let dup_fd = k.sys_dup3(fd, Fd(5), O_CLOEXEC)?;
        assert_eq!(dup_fd, Fd(5));
        assert_eq!(
            k.sys_fcntl(dup_fd, FcntlCmd::SetFl(OpenFlags::O_APPEND))?,
            0
        );

        let pipe = k.pipe_create()?;
        assert_eq!(k.pipes.write(pipe, b"sync")?, 4);

        let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
        assert!(k.sys_kill(p2, Signal::Sigusr1)?);
        assert!(!k.sys_kill(p2, Signal::Sigusr1)?);

        assert_eq!(k.sys_nanosleep(250_000)?, Some(p2));
        let _ = k.step(KernelEvent::TimerTick { delta_ns: 300_000 })?;
        assert_eq!(k.sched.sleeping_count(), 0);

        let exit_out = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 0 }))?;
        let exited_pid = match exit_out.syscall_result {
            Some(Ok(SyscallResp::Exited { pid, status: 0 })) => pid,
            _ => return Err(Errno::Eio),
        };
        assert_eq!(k.sys_wait4(Some(exited_pid))?, Some((exited_pid, 0)));
        assert!(k.signals.get(exited_pid).is_none());
        let survivor = if exited_pid == p1 { p2 } else { p1 };
        assert!(k.signals.get(survivor).is_some());

        k.verify_all_invariants()?;
        Ok(k.state_digest())
    };

    let digest_a = with_large_stack(run);
    let digest_b = with_large_stack(run);
    assert!(matches!(digest_a, Some(Ok(_))));
    assert_eq!(digest_a, digest_b);
}
