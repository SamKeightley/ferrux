use ferrux_abi::{OpenFlags, ProtFlags, SyscallReq, SyscallResp};
use ferrux_elf::{
    AT_BASE, AT_ENTRY, AT_NULL, AT_PAGESZ, AT_PHNUM, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_X86_64,
    ET_DYN, ET_EXEC, PF_R, PF_W, PF_X, PT_INTERP, PT_LOAD,
};
use ferrux_kernel::{
    CLONE_PARENT, CLONE_SETTLS, CloneFlags, DEFAULT_PIE_LOAD_BIAS, DEFAULT_USER_STACK_TOP,
    DeterministicKernel, KernelEvent,
};
use ferrux_mm::{DEFAULT_MMAP_BASE, MprotectPolicy};
use ferrux_signal::{SigAction, SigDisposition, SigHow, SigSet, Signal};
use ferrux_types::{Errno, Fd, Gid, Pid, Uid, VirtAddr};
use ferrux_vfs::O_CLOEXEC;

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
    let end = off.saturating_add(src.len());
    if let Some(dst) = buf.get_mut(off..end) {
        dst.copy_from_slice(src);
    }
}

fn build_elf64_image(
    e_type: u16,
    entry: u64,
    seg_vaddr: u64,
    seg_flags: u32,
    with_interp: bool,
) -> Vec<u8> {
    let phnum: u16 = if with_interp { 2 } else { 1 };
    let e_phoff: usize = 64;
    let e_phentsize: usize = 56;
    let code_offset: usize = 0x1000;
    let interp_offset: usize = 0x1040;
    let interp_bytes = b"/lib64/ld-linux-x86-64.so.2\0";
    let mut buf = vec![0u8; 0x1100];

    // ELF64 header
    write_bytes(&mut buf, 0, &ELF_MAGIC);
    write_bytes(&mut buf, 4, &[ELFCLASS64, ELFDATA2LSB, 1]);
    write_bytes(&mut buf, 16, &e_type.to_le_bytes());
    write_bytes(&mut buf, 18, &EM_X86_64.to_le_bytes());
    write_bytes(&mut buf, 20, &1u32.to_le_bytes());
    write_bytes(&mut buf, 24, &entry.to_le_bytes());
    write_bytes(&mut buf, 32, &(e_phoff as u64).to_le_bytes());
    write_bytes(&mut buf, 52, &64u16.to_le_bytes());
    write_bytes(&mut buf, 54, &(e_phentsize as u16).to_le_bytes());
    write_bytes(&mut buf, 56, &phnum.to_le_bytes());

    // PT_LOAD program header
    let off = e_phoff;
    write_bytes(&mut buf, off, &PT_LOAD.to_le_bytes());
    write_bytes(&mut buf, off.saturating_add(4), &seg_flags.to_le_bytes());
    write_bytes(
        &mut buf,
        off.saturating_add(8),
        &(code_offset as u64).to_le_bytes(),
    );
    write_bytes(&mut buf, off.saturating_add(16), &seg_vaddr.to_le_bytes());
    write_bytes(&mut buf, off.saturating_add(24), &seg_vaddr.to_le_bytes());
    write_bytes(&mut buf, off.saturating_add(32), &16u64.to_le_bytes());
    write_bytes(&mut buf, off.saturating_add(40), &0x1000u64.to_le_bytes());
    write_bytes(&mut buf, off.saturating_add(48), &0x1000u64.to_le_bytes());

    // Optional PT_INTERP program header
    if with_interp {
        let off2 = e_phoff.saturating_add(e_phentsize);
        let interp_len = u64::try_from(interp_bytes.len()).unwrap_or(0);
        write_bytes(&mut buf, off2, &PT_INTERP.to_le_bytes());
        write_bytes(&mut buf, off2.saturating_add(4), &PF_R.to_le_bytes());
        write_bytes(
            &mut buf,
            off2.saturating_add(8),
            &(interp_offset as u64).to_le_bytes(),
        );
        write_bytes(&mut buf, off2.saturating_add(32), &interp_len.to_le_bytes());
        write_bytes(&mut buf, off2.saturating_add(40), &interp_len.to_le_bytes());
        write_bytes(&mut buf, off2.saturating_add(48), &1u64.to_le_bytes());
        write_bytes(&mut buf, interp_offset, interp_bytes);
    }

    // Minimal placeholder instruction bytes (ret)
    write_bytes(&mut buf, code_offset, &[0xc3]);
    buf
}

#[test]
fn fork_clones_metadata_fds_signals_and_vmas_without_pending_signals() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        assert_eq!(k.sys_fork(), Err(Errno::Esrch));

        let parent = k.spawn_process(Uid(1000), Gid(1000))?;
        let _ = k.proc_register_root(parent, Uid(1000), Gid(1000))?;

        // Map and protect a VMA in parent.
        let rw = ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)?;
        let rx = ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_EXEC)?;
        let out_mmap = k.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
            hint: VirtAddr(DEFAULT_MMAP_BASE),
            len: 8192,
            prot: rw,
        }))?;
        let vma_addr = match out_mmap.syscall_result {
            Some(Ok(SyscallResp::Addr(a))) => a,
            _ => return Err(Errno::Eio),
        };
        k.sys_mprotect(vma_addr, 8192, rx, MprotectPolicy::EnforceWx)?;

        // Open a regular file, duplicate with O_CLOEXEC, and create a pipe.
        let flags = OpenFlags::decode(OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
        let fd_out = k.step(KernelEvent::Syscall(SyscallReq::OpenAt {
            path: b"/fork_test",
            flags,
        }))?;
        let reg_fd = match fd_out.syscall_result {
            Some(Ok(SyscallResp::Fd(fd))) => fd,
            _ => return Err(Errno::Eio),
        };
        let cloexec_fd = k.sys_dup3(reg_fd, Fd(7), O_CLOEXEC)?;
        let (pipe_r, pipe_w, _pipe_id) = k.pipe_create_fds()?;

        // Configure blocked signal mask, catchable disposition, and enqueue a pending signal.
        let mut mask = SigSet::EMPTY;
        mask.insert(Signal::Sigusr1);
        let _ = k.signals.sigprocmask(parent, SigHow::Block, Some(mask))?;
        let ignore_usr2 = SigAction::new(SigDisposition::Ignore, SigSet::EMPTY, 0)?;
        let _ = k
            .signals
            .sigaction(parent, Signal::Sigusr2, Some(ignore_usr2))?;
        assert!(k.sys_kill(parent, Signal::Sigusr1)?);

        // Fork child.
        let child = k.sys_fork()?;
        assert_ne!(child, parent);
        assert_eq!(k.procs.getppid(child)?, parent);

        let child_state = k.process_state(child).ok_or(Errno::Esrch)?;
        assert_eq!(child_state.ppid, parent);
        assert_eq!(child_state.uid, Uid(1000));
        assert_eq!(child_state.gid, Gid(1000));
        assert_eq!(child_state.signal_mask, mask);

        // Child inherits FD descriptors including O_CLOEXEC and pipe ends.
        assert!(child_state.get_fd(reg_fd).is_some());
        assert!(child_state.get_fd(cloexec_fd).is_some_and(|d| d.cloexec));
        assert!(
            child_state
                .get_fd(pipe_r)
                .is_some_and(|d| d.is_pipe && d.pipe_readable)
        );
        assert!(
            child_state
                .get_fd(pipe_w)
                .is_some_and(|d| d.is_pipe && d.pipe_writable)
        );

        // Child inherits VMA descriptors with updated RX protection.
        let has_rx_vma = child_state
            .vmas
            .iter()
            .flatten()
            .any(|v| v.start == vma_addr && v.len == 8192 && v.prot == rx);
        assert!(has_rx_vma);

        // Signal mask & disposition inherited; pending signals NOT inherited.
        let child_sig = k.signals.get(child).ok_or(Errno::Esrch)?;
        assert_eq!(child_sig.blocked, mask);
        assert_eq!(
            child_sig.actions.get(Signal::Sigusr2).disposition,
            SigDisposition::Ignore
        );
        assert!(child_sig.pending.is_empty());

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn clone_validates_flags_stack_alignment_and_parent_tls() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        assert_eq!(CloneFlags::decode(0xFFFF_FFFF), Err(Errno::Einval));

        let mut k = DeterministicKernel::new();
        let root = k.spawn_process(Uid(0), Gid(0))?;

        // Unaligned or zero child_stack must fail with EINVAL without spawning a task.
        let tasks_before = k.sched.task_count();
        assert_eq!(
            k.sys_clone(CloneFlags::FORK, Some(VirtAddr(0)), None),
            Err(Errno::Einval)
        );
        assert_eq!(
            k.sys_clone(CloneFlags::FORK, Some(VirtAddr(0x1005)), None),
            Err(Errno::Einval)
        );
        assert_eq!(k.sched.task_count(), tasks_before);

        let flags = CloneFlags::decode(CLONE_PARENT | CLONE_SETTLS)?;
        let tls_addr = VirtAddr(0x0000_7000_1230);
        let child = k.sys_clone(flags, Some(VirtAddr(0x0000_7fff_e000)), Some(tls_addr))?;
        let state = k.process_state(child).ok_or(Errno::Esrch)?;
        assert_eq!(state.ppid, Pid(0)); // CLONE_PARENT copies root's ppid
        assert_eq!(state.tls_base, Some(tls_addr));
        assert_ne!(child, root);

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn execve_loads_static_et_exec_and_et_dyn_and_closes_cloexec() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let pid = k.spawn_process(Uid(1000), Gid(1000))?;

        let flags = OpenFlags::decode(OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
        let fd_out = k.step(KernelEvent::Syscall(SyscallReq::OpenAt {
            path: b"/keep_fd",
            flags,
        }))?;
        let keep_fd = match fd_out.syscall_result {
            Some(Ok(SyscallResp::Fd(fd))) => fd,
            _ => return Err(Errno::Eio),
        };
        let cloexec_fd = k.sys_dup3(keep_fd, Fd(9), O_CLOEXEC)?;

        // Block SIGUSR1, ignore SIGUSR2, and catch SIGTERM before execve.
        let mut mask = SigSet::EMPTY;
        mask.insert(Signal::Sigusr1);
        let _ = k.signals.sigprocmask(pid, SigHow::Block, Some(mask))?;
        let ignore = SigAction::new(SigDisposition::Ignore, SigSet::EMPTY, 0)?;
        let _ = k.signals.sigaction(pid, Signal::Sigusr2, Some(ignore))?;
        let caught = SigAction::new(
            SigDisposition::Handler(VirtAddr(0x0040_2000)),
            SigSet::EMPTY,
            0,
        )?;
        let _ = k.signals.sigaction(pid, Signal::Sigterm, Some(caught))?;

        let elf_exec = build_elf64_image(ET_EXEC, 0x0040_1000, 0x0040_1000, PF_R | PF_X, false);
        let state = k.sys_execve(
            b"/bin/init",
            &elf_exec,
            &[b"/bin/init", b"--mode=det"],
            &[b"PATH=/bin"],
        )?;

        assert_eq!(state.elf_type, ET_EXEC);
        assert_eq!(state.load_bias, 0);
        assert_eq!(state.entry, VirtAddr(0x0040_1000));
        assert_eq!(state.argc, 2);
        assert_eq!(state.envc, 1);
        assert_eq!(state.stack_top, VirtAddr(DEFAULT_USER_STACK_TOP));
        assert_eq!(state.stack_ptr.0 & 0xF, 0);
        assert_eq!(state.auxv.get(AT_ENTRY), Some(0x0040_1000));
        assert_eq!(state.auxv.get(AT_PAGESZ), Some(4096));
        assert_eq!(state.auxv.get(AT_PHNUM), Some(1));
        assert_eq!(state.auxv.get(AT_BASE), Some(0));
        assert_eq!(state.auxv.get(AT_NULL), Some(0));

        // O_CLOEXEC FD is closed; regular FD remains open.
        let pstate = k.process_state(pid).ok_or(Errno::Esrch)?;
        assert!(pstate.get_fd(keep_fd).is_some());
        assert!(pstate.get_fd(cloexec_fd).is_none());

        // Signal mask and SIG_IGN preserved per POSIX; caught handler reset to SIG_DFL.
        let sig = k.signals.get(pid).ok_or(Errno::Esrch)?;
        assert_eq!(sig.blocked, mask);
        assert_eq!(
            sig.actions.get(Signal::Sigusr2).disposition,
            SigDisposition::Ignore
        );
        assert_eq!(
            sig.actions.get(Signal::Sigterm).disposition,
            SigDisposition::Default
        );

        // Exec again with a position-independent ET_DYN binary.
        let elf_pie = build_elf64_image(ET_DYN, 0x1000, 0x1000, PF_R | PF_X, false);
        let pie_state = k.sys_execve(b"/bin/pie", &elf_pie, &[b"/bin/pie"], &[])?;
        assert_eq!(pie_state.elf_type, ET_DYN);
        assert_eq!(pie_state.load_bias, DEFAULT_PIE_LOAD_BIAS);
        assert_eq!(
            pie_state.entry,
            VirtAddr(DEFAULT_PIE_LOAD_BIAS.saturating_add(0x1000))
        );
        assert_eq!(
            pie_state.auxv.get(AT_ENTRY),
            Some(DEFAULT_PIE_LOAD_BIAS.saturating_add(0x1000))
        );

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn execve_rejects_malformed_wx_and_pt_interp_without_mutating_caller() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let pid = k.spawn_process(Uid(1000), Gid(1000))?;

        let valid_elf = build_elf64_image(ET_EXEC, 0x0040_1000, 0x0040_1000, PF_R | PF_X, false);
        let _ = k.sys_execve(b"/bin/ok", &valid_elf, &[b"/bin/ok"], &[])?;
        let digest_before = k.state_digest();

        // Malformed magic.
        assert_eq!(
            k.sys_execve(b"/bin/bad", b"not-an-elf", &[], &[]),
            Err(Errno::Enoexec)
        );
        assert_eq!(k.state_digest(), digest_before);

        // W^X segment violation.
        let wx_elf =
            build_elf64_image(ET_EXEC, 0x0040_1000, 0x0040_1000, PF_R | PF_W | PF_X, false);
        assert_eq!(
            k.sys_execve(b"/bin/wx", &wx_elf, &[], &[]),
            Err(Errno::Enoexec)
        );
        assert_eq!(k.state_digest(), digest_before);

        // PT_INTERP dynamic executable rejected explicitly.
        let dyn_elf = build_elf64_image(ET_DYN, 0x1000, 0x1000, PF_R | PF_X, true);
        assert_eq!(
            k.sys_execve(b"/bin/dyn", &dyn_elf, &[], &[]),
            Err(Errno::Enoexec)
        );
        assert_eq!(k.state_digest(), digest_before);

        assert_eq!(
            k.exec_image(pid).map(|img| img.path.as_bytes()),
            Some(b"/bin/ok".as_slice())
        );

        k.verify_all_invariants()
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn fork_and_execve_are_deterministic_and_wait4_cleans_process_state() {
    let run = || -> Result<u64, Errno> {
        let mut k = DeterministicKernel::new();
        let _p1 = k.spawn_process(Uid(0), Gid(0))?;
        let child = k.sys_fork()?;
        let elf = build_elf64_image(ET_EXEC, 0x0040_1000, 0x0040_1000, PF_R | PF_X, false);
        let _ = k.sys_execve(b"/bin/sh", &elf, &[b"sh"], &[b"TERM=vt100"])?;
        assert!(k.process_state(child).is_some());

        let exit_out = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 0 }))?;
        let exited_pid = match exit_out.syscall_result {
            Some(Ok(SyscallResp::Exited { pid, status: 0 })) => pid,
            _ => return Err(Errno::Eio),
        };
        assert_eq!(k.sys_wait4(Some(exited_pid))?, Some((exited_pid, 0)));
        assert!(k.process_state(exited_pid).is_none());
        k.verify_all_invariants()?;
        Ok(k.state_digest())
    };

    let d1 = with_large_stack(run);
    let d2 = with_large_stack(run);
    assert!(matches!(d1, Some(Ok(_))));
    assert_eq!(d1, d2);
}
