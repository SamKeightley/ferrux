use ferrux_abi::{EffectBatch, HardwareEffect, OpenFlags, ProtFlags, SyscallReq, SyscallResp};
use ferrux_elf::{
    ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_X86_64, ET_EXEC, PF_R, PF_W, PF_X, PT_GNU_STACK, PT_LOAD,
};
use ferrux_futex::FutexKey;
use ferrux_kernel::{
    CLONE_SIGHAND, CLONE_THREAD, CLONE_VM, CloneFlags, DeterministicKernel, KernelEvent,
};
use ferrux_mm::DEFAULT_MMAP_BASE;
use ferrux_signal::{SigAction, SigDisposition, SigSet, Signal};
use ferrux_timer::ClockId as TimerClockId;
use ferrux_types::{Errno, Fd, Gid, PAGE_SIZE, Uid, VirtAddr};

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

fn write_bytes(buf: &mut [u8], off: usize, src: &[u8]) {
    if let Some(end) = off.checked_add(src.len())
        && let Some(dst) = buf.get_mut(off..end)
    {
        dst.copy_from_slice(src);
    }
}

fn build_elf_with_exec_stack() -> Vec<u8> {
    let mut buf = vec![0u8; 0x1100];
    write_bytes(&mut buf, 0, &ELF_MAGIC);
    write_bytes(&mut buf, 4, &[ELFCLASS64, ELFDATA2LSB, 1]);
    write_bytes(&mut buf, 16, &ET_EXEC.to_le_bytes());
    write_bytes(&mut buf, 18, &EM_X86_64.to_le_bytes());
    write_bytes(&mut buf, 20, &1u32.to_le_bytes());
    write_bytes(&mut buf, 24, &0x0040_1000u64.to_le_bytes());
    write_bytes(&mut buf, 32, &64u64.to_le_bytes());
    write_bytes(&mut buf, 52, &64u16.to_le_bytes());
    write_bytes(&mut buf, 54, &56u16.to_le_bytes());
    write_bytes(&mut buf, 56, &2u16.to_le_bytes());

    // PT_LOAD
    write_bytes(&mut buf, 64, &PT_LOAD.to_le_bytes());
    write_bytes(&mut buf, 68, &(PF_R | PF_X).to_le_bytes());
    write_bytes(&mut buf, 72, &0x1000u64.to_le_bytes());
    write_bytes(&mut buf, 80, &0x0040_1000u64.to_le_bytes());
    write_bytes(&mut buf, 88, &0x0040_1000u64.to_le_bytes());
    write_bytes(&mut buf, 96, &16u64.to_le_bytes());
    write_bytes(&mut buf, 104, &0x1000u64.to_le_bytes());
    write_bytes(&mut buf, 112, &0x1000u64.to_le_bytes());

    // PT_GNU_STACK requesting RWX
    write_bytes(&mut buf, 120, &PT_GNU_STACK.to_le_bytes());
    write_bytes(&mut buf, 124, &(PF_R | PF_W | PF_X).to_le_bytes());
    write_bytes(&mut buf, 168, &16u64.to_le_bytes());

    write_bytes(&mut buf, 0x1000, &[0xc3]);
    buf
}

#[test]
fn error_syscalls_charge_fuel_and_preempt_spamming_task() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let p1 = k.spawn_process(Uid(1000), Gid(1000))?;
        let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
        assert_eq!(k.sched.current_task().map(|t| t.pid), Some(p1));

        // Spamming an invalid syscall must charge p1 fuel and preempt to p2!
        let out = k.step(KernelEvent::Syscall(SyscallReq::Close { fd: Fd(99) }))?;
        assert_eq!(out.syscall_result, Some(Err(Errno::Ebadf)));
        assert_eq!(out.active_pid, Some(p2));
        assert!(
            out.effects
                .iter()
                .any(|e| *e == HardwareEffect::SwitchAddressSpace { next_pid: p2 })
        );
        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn clone_uses_real_cow_and_vfs_clone_and_validates_flag_dependencies() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        assert_eq!(CloneFlags::decode(CLONE_SIGHAND), Err(Errno::Einval));
        assert_eq!(
            CloneFlags::decode(CLONE_THREAD | CLONE_VM),
            Err(Errno::Einval)
        );
        assert!(CloneFlags::decode(CLONE_THREAD | CLONE_SIGHAND | CLONE_VM).is_ok());

        let mut k = DeterministicKernel::new();
        let parent = k.spawn_process(Uid(1000), Gid(1000))?;
        let rw = ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)?;
        let out = k.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
            hint: VirtAddr(DEFAULT_MMAP_BASE),
            len: PAGE_SIZE,
            prot: rw,
        }))?;
        let addr = match out.syscall_result {
            Some(Ok(SyscallResp::Addr(a))) => a,
            _ => return Err(Errno::Eio),
        };
        let parent_space = k.sched.current_task().ok_or(Errno::Esrch)?.address_space;
        k.mm.write_page_bytes(parent_space, addr, b"cow!")?;

        let flags = OpenFlags::decode(OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
        let open_out = k.step(KernelEvent::Syscall(SyscallReq::OpenAt {
            path: b"/shared_fd",
            flags,
        }))?;
        let fd = match open_out.syscall_result {
            Some(Ok(SyscallResp::Fd(f))) => f,
            _ => return Err(Errno::Eio),
        };
        let _ = k.step(KernelEvent::Syscall(SyscallReq::Write {
            fd,
            data: b"hello",
        }))?;

        let child = k.sys_fork()?;
        let child_task = k.sched.lookup_by_pid(child).ok_or(Errno::Esrch)?.1;
        let child_space = child_task.address_space;
        let child_fd_table = child_task.fd_table;

        // Real CoW sharing in mm: both parent and child share the frame with refcount 2.
        assert_eq!(k.mm.page_refcount(parent_space, addr)?, 2);
        assert_eq!(k.mm.page_refcount(child_space, addr)?, 2);
        assert!(k.mm.is_page_cow(child_space, addr)?);
        let mut buf = [0u8; 4];
        k.mm.read_page_bytes(child_space, addr, &mut buf)?;
        assert_eq!(&buf, b"cow!");

        // Child write triggers CoW split without mutating parent.
        k.mm.write_page_bytes(child_space, addr, b"CHLD")?;
        k.mm.read_page_bytes(parent_space, addr, &mut buf)?;
        assert_eq!(&buf, b"cow!");

        // Real VFS FD table clone: child can read the file opened by parent!
        let _ = k
            .vfs
            .sys_lseek(child_fd_table, fd, 0, ferrux_abi::Whence::SeekSet)?;
        let (fbuf, n) = k.vfs.sys_read(child_fd_table, fd, 16)?;
        assert_eq!(n, 5);
        assert_eq!(fbuf.get(..5), Some(b"hello".as_slice()));
        let _ = parent;
        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn execve_replaces_mm_enforces_wx_stack_preserves_sig_ign_and_flushes_tlb() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let pid = k.spawn_process(Uid(1000), Gid(1000))?;

        let rw = ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)?;
        let _ = k.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
            hint: VirtAddr(DEFAULT_MMAP_BASE),
            len: PAGE_SIZE.saturating_mul(2),
            prot: rw,
        }))?;
        let old_space = k.sched.current_task().ok_or(Errno::Esrch)?.address_space;
        assert_eq!(k.mm.used_frames(), 2);

        // Configure SIG_IGN on SIGUSR1 and a caught handler on SIGUSR2.
        let ign = SigAction::new(SigDisposition::Ignore, SigSet::EMPTY, 0)?;
        let hdl = SigAction::new(
            SigDisposition::Handler(VirtAddr(0x0040_1234)),
            SigSet::EMPTY,
            0,
        )?;
        let _ = k.signals.sigaction(pid, Signal::Sigusr1, Some(ign))?;
        let _ = k.signals.sigaction(pid, Signal::Sigusr2, Some(hdl))?;

        let elf = build_elf_with_exec_stack();
        let mut effects = EffectBatch::new();
        let img = k.sys_execve_with_effects(b"/bin/wx_stack", &elf, &[b"wx"], &[], &mut effects)?;

        // W^X non-executable stack enforced even though ELF had PT_GNU_STACK PF_X.
        assert!(!img.executable_stack);
        let pstate = k.process_state(pid).ok_or(Errno::Esrch)?;
        assert!(
            pstate
                .vmas
                .iter()
                .flatten()
                .all(|v| !(v.prot.write && v.prot.exec))
        );

        // Address space was truly replaced (old 2 frames freed, new 1 RW stack page mapped).
        let new_space = k.sched.current_task().ok_or(Errno::Esrch)?.address_space;
        assert_ne!(old_space, new_space);
        assert_eq!(k.mm.used_frames(), 1);

        // FlushTlbRange effect emitted.
        assert!(effects.iter().any(|e| matches!(
            e,
            HardwareEffect::FlushTlbRange { pid: p, .. } if *p == pid
        )));

        // SIG_IGN preserved; caught handler reset to SIG_DFL.
        let sig = k.signals.get(pid).ok_or(Errno::Esrch)?;
        assert_eq!(
            sig.actions.get(Signal::Sigusr1).disposition,
            SigDisposition::Ignore
        );
        assert_eq!(
            sig.actions.get(Signal::Sigusr2).disposition,
            SigDisposition::Default
        );

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn exit_and_dup3_propagate_pipe_close_and_exit_cancels_timers_and_futex() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let p1 = k.spawn_process(Uid(1000), Gid(1000))?;

        // 1. dup3 overwriting pipe write-end closes write end so read sees EOF.
        let (rfd, wfd) = k.sys_pipe()?;
        let _ = k.sys_dup3(Fd(0), wfd, 0)?;
        let eof = k.step(KernelEvent::Syscall(SyscallReq::Read { fd: rfd, len: 8 }))?;
        assert!(matches!(
            eof.syscall_result,
            Some(Ok(SyscallResp::ReadData { len: 0, .. }))
        ));
        let _ = k.step(KernelEvent::Syscall(SyscallReq::Close { fd: rfd }))?;
        assert!(k.pipes.is_empty());

        // 2. Arm a timer, enqueue a futex waiter, and open a pipe, then Exit.
        let (r2, w2) = k.sys_pipe()?;
        let _ = (r2, w2);
        let _tid = k.timer_arm_after(TimerClockId::Monotonic, 5_000, 0, 14)?;
        let fkey = FutexKey::private(p1, VirtAddr(0x4000));
        k.futex_wait(fkey, 1, 1)?;
        assert_eq!(k.futex.waiter_count(fkey), 1);

        let _ = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 0 }))?;
        // Pipe closed & reclaimed on exit.
        assert!(k.pipes.is_empty());
        // Timer cancelled on exit.
        assert!(k.timers.peek_next(TimerClockId::Monotonic).is_none());
        // Futex waiter removed on exit.
        assert_eq!(k.futex.waiter_count(fkey), 0);

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn state_digest_includes_segments_pipe_fields_and_tls_base() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let pid = k.spawn_process(Uid(1000), Gid(1000))?;
        let d0 = k.state_digest();

        // Distinguish tls_base = None vs Some(VirtAddr(0)).
        if let Some(st) = k.proc_states.get_mut(pid) {
            st.tls_base = Some(VirtAddr(0));
        }
        let d1 = k.state_digest();
        assert_ne!(d0, d1);

        // Pipe flags in FdDescriptor affect digest.
        let (_rfd, wfd) = k.sys_pipe()?;
        let d2 = k.state_digest();
        if let Some(st) = k.proc_states.get_mut(pid)
            && let Some(desc) = st.get_fd(wfd).copied()
        {
            st.record_fd(ferrux_kernel::FdDescriptor {
                pipe_readable: !desc.pipe_readable,
                ..desc
            });
        }
        let d3 = k.state_digest();
        assert_ne!(d2, d3);

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}
