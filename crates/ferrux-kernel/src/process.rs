// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic `fork(2)`/`clone(2)` and `execve(2)` state management (`kernel/fork.c`,
//! `fs/binfmt_elf.c`).
//!
//! Stores bounded, `no_std` per-process descriptors for virtual memory areas, open FD
//! metadata (including `O_CLOEXEC` and pipe flags), signal masks, and loaded ELF64 image
//! metadata (entry point, stack layout, `argv`, `envp`, and auxiliary vector).
//!
//! Note on cross-crate boundaries: `ferrux-mm`'s `AddressSpace` arena and `ferrux-vfs`'s
//! `FdTable` arena are private to those crates. Consequently, [`ProcessStateTable`] mirrors
//! descriptor state inside `ferrux-kernel` without modifying other crates; Copy-on-Write
//! physical frame sharing (`mm/memory.c`) and cross-table `OpenFile` refcount sharing
//! remain future follow-up items once those crates expose cloning primitives.

use ferrux_abi::ProtFlags;
use ferrux_elf::{
    AuxvBuilder, AuxvContext, ET_DYN, ET_EXEC, Elf64Image, ElfArch, LoadSegment, MAX_LOAD_SEGMENTS,
};
use ferrux_ipc::Pipe;
use ferrux_sched::MAX_TASKS;
use ferrux_signal::SigSet;
use ferrux_types::{DeterministicHasher, Errno, Fd, GenId, Gid, PAGE_SIZE, Pid, Uid, VirtAddr};

/// Default top of the user stack (`x86_64` canonical high user address, page-aligned).
pub const DEFAULT_USER_STACK_TOP: u64 = 0x0000_7fff_f000;
/// Default size of the initial user stack mapping (64 KiB, 16 pages).
pub const DEFAULT_USER_STACK_SIZE: u64 = 0x0000_0001_0000;
/// Default load bias applied to position-independent (`ET_DYN`) ELF64 images.
pub const DEFAULT_PIE_LOAD_BIAS: u64 = 0x0000_5555_5555_4000;
/// Maximum number of `argv` strings accepted by `sys_execve`.
pub const MAX_EXEC_ARGS: usize = 8;
/// Maximum number of `envp` strings accepted by `sys_execve`.
pub const MAX_EXEC_ENVS: usize = 8;
/// Maximum byte length of a single executable path, `argv`, or `envp` string.
pub const MAX_EXEC_ARG_BYTES: usize = 64;
/// Maximum tracked VMA descriptors per process (aligned with `ferrux_mm::MAX_VMAS_PER_PROC`).
pub const MAX_VMA_DESCRIPTORS: usize = 16;
/// Maximum tracked FD descriptors per process (aligned with `ferrux_vfs::MAX_FDS_PER_PROC`).
pub const MAX_FD_DESCRIPTORS: usize = 16;

/// Linux `clone(2)` flag constants (`include/uapi/linux/sched.h`).
pub const CLONE_VM: u64 = 0x0000_0100;
pub const CLONE_FS: u64 = 0x0000_0200;
pub const CLONE_FILES: u64 = 0x0000_0400;
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
pub const CLONE_PARENT: u64 = 0x0000_8000;
pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_SETTLS: u64 = 0x0008_0000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

const SUPPORTED_CLONE_FLAGS: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_PARENT
    | CLONE_THREAD
    | CLONE_SETTLS
    | CLONE_CHILD_CLEARTID
    | CLONE_CHILD_SETTID;

/// Validated `clone(2)` flags bitmask.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CloneFlags(u64);

impl CloneFlags {
    /// Standard `fork(2)` flags (no shared resources).
    pub const FORK: Self = Self(0);

    /// Decodes raw `clone(2)` flags, rejecting unsupported bits and invalid Linux flag
    /// combinations (`CLONE_SIGHAND` requires `CLONE_VM`; `CLONE_THREAD` requires `CLONE_SIGHAND`)
    /// with [`Errno::Einval`].
    pub const fn decode(raw: u64) -> Result<Self, Errno> {
        if (raw & !SUPPORTED_CLONE_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if (raw & CLONE_SIGHAND) != 0 && (raw & CLONE_VM) == 0 {
            return Err(Errno::Einval);
        }
        if (raw & CLONE_THREAD) != 0 && (raw & CLONE_SIGHAND) == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    /// Validates cross-flag dependency invariants (`kernel/fork.c`).
    pub const fn validate(self) -> Result<(), Errno> {
        if (self.0 & !SUPPORTED_CLONE_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if self.contains(CLONE_SIGHAND) && !self.contains(CLONE_VM) {
            return Err(Errno::Einval);
        }
        if self.contains(CLONE_THREAD) && !self.contains(CLONE_SIGHAND) {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns the raw bitmask.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns `true` if `flag` is set.
    #[must_use]
    pub const fn contains(self, flag: u64) -> bool {
        (self.0 & flag) != 0
    }
}

/// Compact fixed-capacity byte string for `execve` paths, `argv`, and `envp` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgString {
    bytes: [u8; MAX_EXEC_ARG_BYTES],
    len: usize,
}

impl Default for ArgString {
    fn default() -> Self {
        Self::empty()
    }
}

impl ArgString {
    /// Returns an empty string.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            bytes: [0u8; MAX_EXEC_ARG_BYTES],
            len: 0,
        }
    }

    /// Copies `src` into a bounded [`ArgString`], rejecting oversized inputs with
    /// [`Errno::E2big`] and embedded NUL bytes with [`Errno::Einval`].
    pub fn from_bytes(src: &[u8]) -> Result<Self, Errno> {
        if src.len() > MAX_EXEC_ARG_BYTES {
            return Err(Errno::E2big);
        }
        if src.contains(&0) {
            return Err(Errno::Einval);
        }
        let mut out = Self::empty();
        if let Some(dst) = out.bytes.get_mut(..src.len()) {
            dst.copy_from_slice(src);
        }
        out.len = src.len();
        Ok(out)
    }

    /// Returns the populated bytes without trailing NUL padding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    /// Returns the byte length.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_bytes(self.as_bytes());
    }
}

/// Virtual memory area descriptor tracked across `mmap`, `munmap`, `mprotect`, `fork`, and `execve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmaDescriptor {
    pub start: VirtAddr,
    pub len: u64,
    pub prot: ProtFlags,
}

impl VmaDescriptor {
    /// Returns the exclusive virtual end address, or `None` on overflow.
    #[must_use]
    pub const fn end(self) -> Option<VirtAddr> {
        self.start.checked_add(self.len)
    }

    /// Returns `true` if this range overlaps `[other_start, other_start + other_len)`.
    #[must_use]
    pub const fn overlaps(self, other_start: VirtAddr, other_len: u64) -> bool {
        match (self.end(), other_start.checked_add(other_len)) {
            (Some(self_end), Some(other_end)) => {
                self.start.0 < other_end.0 && other_start.0 < self_end.0
            }
            _ => true,
        }
    }
}

/// Per-FD metadata descriptor tracked across `open`, `close`, `dup3`, `fcntl`, `pipe`, `fork`, and `execve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdDescriptor {
    pub fd: Fd,
    pub cloexec: bool,
    pub flags: u32,
    pub is_pipe: bool,
    pub pipe_id: Option<GenId<Pipe>>,
    pub pipe_readable: bool,
    pub pipe_writable: bool,
}

/// Metadata recorded after a successful `sys_execve` transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecImageState {
    pub path: ArgString,
    pub elf_type: u16,
    pub arch: ElfArch,
    pub load_bias: u64,
    pub entry: VirtAddr,
    pub phdr_vaddr: VirtAddr,
    pub stack_top: VirtAddr,
    pub stack_bottom: VirtAddr,
    pub stack_ptr: VirtAddr,
    pub argc: usize,
    pub argv: [Option<ArgString>; MAX_EXEC_ARGS],
    pub envc: usize,
    pub envp: [Option<ArgString>; MAX_EXEC_ENVS],
    pub segment_count: usize,
    pub segments: [Option<LoadSegment>; MAX_LOAD_SEGMENTS],
    pub executable_stack: bool,
    pub auxv: AuxvBuilder,
}

impl ExecImageState {
    /// Verifies bounds, alignment, and non-overflow invariants on the loaded image metadata.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.elf_type != ET_EXEC && self.elf_type != ET_DYN {
            return Err(Errno::Einval);
        }
        if self.argc > MAX_EXEC_ARGS || self.envc > MAX_EXEC_ENVS {
            return Err(Errno::Einval);
        }
        if self.segment_count == 0 || self.segment_count > MAX_LOAD_SEGMENTS {
            return Err(Errno::Einval);
        }
        if self.stack_bottom.0 >= self.stack_top.0
            || self.stack_ptr.0 < self.stack_bottom.0
            || self.stack_ptr.0 > self.stack_top.0
            || (self.stack_ptr.0 & 0xF) != 0
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.path.hash_state(hasher);
        hasher.write_u64(u64::from(self.elf_type));
        hasher.write_u64(u64::from(self.arch.to_e_machine()));
        hasher.write_u64(self.load_bias);
        hasher.write_u64(self.entry.0);
        hasher.write_u64(self.phdr_vaddr.0);
        hasher.write_u64(self.stack_top.0);
        hasher.write_u64(self.stack_bottom.0);
        hasher.write_u64(self.stack_ptr.0);
        hasher.write_u64(u64::try_from(self.argc).unwrap_or(0));
        for arg in self.argv.iter().flatten() {
            arg.hash_state(hasher);
        }
        hasher.write_u64(u64::try_from(self.envc).unwrap_or(0));
        for env in self.envp.iter().flatten() {
            env.hash_state(hasher);
        }
        hasher.write_u64(u64::try_from(self.segment_count).unwrap_or(0));
        for seg in self.segments.iter().flatten() {
            hasher.write_u64(seg.vaddr.0);
            hasher.write_u64(seg.memsz);
            hasher.write_u64(u64::try_from(seg.file_offset).unwrap_or(0));
            hasher.write_u64(u64::try_from(seg.filesz).unwrap_or(0));
            hasher.write_u64(seg.align);
            hasher.write_bytes(&[
                u8::from(seg.prot.read),
                u8::from(seg.prot.write),
                u8::from(seg.prot.exec),
            ]);
        }
        hasher.write_u64(u64::from(self.executable_stack));
        hasher.write_u64(u64::try_from(self.auxv.len()).unwrap_or(0));
        for entry in self.auxv.as_slice() {
            hasher.write_u64(entry.key);
            hasher.write_u64(entry.val);
        }
    }
}

/// Complete kernel-side deterministic process state snapshot for `fork`/`clone`/`execve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessState {
    pub pid: Pid,
    pub ppid: Pid,
    pub pgid: Pid,
    pub uid: Uid,
    pub gid: Gid,
    pub brk_base: VirtAddr,
    pub brk_current: VirtAddr,
    pub vmas: [Option<VmaDescriptor>; MAX_VMA_DESCRIPTORS],
    pub fds: [Option<FdDescriptor>; MAX_FD_DESCRIPTORS],
    pub signal_mask: SigSet,
    pub exec_image: Option<ExecImageState>,
    pub tls_base: Option<VirtAddr>,
}

impl ProcessState {
    /// Creates a baseline process state pre-populated with POSIX `stdin`/`stdout`/`stderr`.
    #[must_use]
    pub fn new(pid: Pid, ppid: Pid, uid: Uid, gid: Gid, brk_base: VirtAddr) -> Self {
        let mut fds = [None; MAX_FD_DESCRIPTORS];
        fds[0] = Some(FdDescriptor {
            fd: Fd(0),
            cloexec: false,
            flags: 0,
            is_pipe: false,
            pipe_id: None,
            pipe_readable: false,
            pipe_writable: false,
        });
        fds[1] = Some(FdDescriptor {
            fd: Fd(1),
            cloexec: false,
            flags: 0,
            is_pipe: false,
            pipe_id: None,
            pipe_readable: false,
            pipe_writable: false,
        });
        fds[2] = Some(FdDescriptor {
            fd: Fd(2),
            cloexec: false,
            flags: 0,
            is_pipe: false,
            pipe_id: None,
            pipe_readable: false,
            pipe_writable: false,
        });
        Self {
            pid,
            ppid,
            pgid: pid,
            uid,
            gid,
            brk_base,
            brk_current: brk_base,
            vmas: [None; MAX_VMA_DESCRIPTORS],
            fds,
            signal_mask: SigSet::EMPTY,
            exec_image: None,
            tls_base: None,
        }
    }

    /// Inserts or updates a VMA descriptor (fails with [`Errno::Enomem`] if full).
    pub fn record_vma(&mut self, desc: VmaDescriptor) -> Result<(), Errno> {
        for slot in self.vmas.iter_mut().flatten() {
            if slot.start == desc.start && slot.len == desc.len {
                *slot = desc;
                return Ok(());
            }
        }
        for slot in &mut self.vmas {
            if slot.is_none() {
                *slot = Some(desc);
                return Ok(());
            }
        }
        Err(Errno::Enomem)
    }

    /// Removes or splits VMA descriptors overlapping `[start, start + len)`.
    pub fn remove_vma(&mut self, start: VirtAddr, len: u64) {
        let Some(end) = start.checked_add(len) else {
            return;
        };
        let mut to_insert: [Option<VmaDescriptor>; MAX_VMA_DESCRIPTORS] =
            [None; MAX_VMA_DESCRIPTORS];
        let mut ins_len = 0usize;
        for slot in &mut self.vmas {
            let Some(vma) = *slot else {
                continue;
            };
            if !vma.overlaps(start, len) {
                continue;
            }
            let Some(v_end) = vma.end() else {
                *slot = None;
                continue;
            };
            let has_left = vma.start.0 < start.0;
            let has_right = v_end.0 > end.0;
            match (has_left, has_right) {
                (false, false) => *slot = None,
                (true, false) => {
                    if let Some(left_len) = start.0.checked_sub(vma.start.0) {
                        *slot = Some(VmaDescriptor {
                            start: vma.start,
                            len: left_len,
                            prot: vma.prot,
                        });
                    }
                }
                (false, true) => {
                    if let Some(right_len) = v_end.0.checked_sub(end.0) {
                        *slot = Some(VmaDescriptor {
                            start: end,
                            len: right_len,
                            prot: vma.prot,
                        });
                    }
                }
                (true, true) => {
                    if let (Some(left_len), Some(right_len)) =
                        (start.0.checked_sub(vma.start.0), v_end.0.checked_sub(end.0))
                    {
                        *slot = Some(VmaDescriptor {
                            start: vma.start,
                            len: left_len,
                            prot: vma.prot,
                        });
                        if let Some(dst) = to_insert.get_mut(ins_len) {
                            *dst = Some(VmaDescriptor {
                                start: end,
                                len: right_len,
                                prot: vma.prot,
                            });
                            ins_len = ins_len.saturating_add(1);
                        }
                    }
                }
            }
        }
        for desc in to_insert.iter().take(ins_len).copied().flatten() {
            let _ = self.record_vma(desc);
        }
    }

    /// Updates protection flags (splitting partially overlapped descriptors) for `[start, start + len)`.
    pub fn update_vma_prot(&mut self, start: VirtAddr, len: u64, prot: ProtFlags) {
        let Some(end) = start.checked_add(len) else {
            return;
        };
        let mut to_insert: [Option<VmaDescriptor>; MAX_VMA_DESCRIPTORS] =
            [None; MAX_VMA_DESCRIPTORS];
        let mut ins_len = 0usize;
        for slot in &mut self.vmas {
            let Some(vma) = *slot else {
                continue;
            };
            if !vma.overlaps(start, len) {
                continue;
            }
            let Some(v_end) = vma.end() else {
                continue;
            };
            let ov_start = VirtAddr(vma.start.0.max(start.0));
            let ov_end = VirtAddr(v_end.0.min(end.0));
            let Some(ov_len) = ov_end.0.checked_sub(ov_start.0) else {
                continue;
            };
            *slot = Some(VmaDescriptor {
                start: ov_start,
                len: ov_len,
                prot,
            });
            if vma.start.0 < ov_start.0
                && let Some(left_len) = ov_start.0.checked_sub(vma.start.0)
                && let Some(dst) = to_insert.get_mut(ins_len)
            {
                *dst = Some(VmaDescriptor {
                    start: vma.start,
                    len: left_len,
                    prot: vma.prot,
                });
                ins_len = ins_len.saturating_add(1);
            }
            if v_end.0 > ov_end.0
                && let Some(right_len) = v_end.0.checked_sub(ov_end.0)
                && let Some(dst) = to_insert.get_mut(ins_len)
            {
                *dst = Some(VmaDescriptor {
                    start: ov_end,
                    len: right_len,
                    prot: vma.prot,
                });
                ins_len = ins_len.saturating_add(1);
            }
        }
        for desc in to_insert.iter().take(ins_len).copied().flatten() {
            let _ = self.record_vma(desc);
        }
    }

    /// Records or replaces an FD descriptor at its slot index.
    pub fn record_fd(&mut self, desc: FdDescriptor) {
        if let Ok(idx) = usize::try_from(desc.fd.0)
            && let Some(slot) = self.fds.get_mut(idx)
        {
            *slot = Some(desc);
        }
    }

    /// Clears the FD descriptor slot for `fd` and returns the previous entry, if any.
    pub fn clear_fd(&mut self, fd: Fd) -> Option<FdDescriptor> {
        let idx = usize::try_from(fd.0).ok()?;
        self.fds.get_mut(idx)?.take()
    }

    /// Returns the FD descriptor for `fd`, if present.
    #[must_use]
    pub fn get_fd(&self, fd: Fd) -> Option<&FdDescriptor> {
        let idx = usize::try_from(fd.0).ok()?;
        self.fds.get(idx)?.as_ref()
    }

    /// Verifies non-overlapping VMAs, valid FD indices, and exec image invariants.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.brk_current.0 < self.brk_base.0 {
            return Err(Errno::Einval);
        }
        for (i, a) in self.vmas.iter().enumerate() {
            let Some(vma_a) = a else {
                continue;
            };
            if vma_a.len == 0 || vma_a.end().is_none() {
                return Err(Errno::Einval);
            }
            for b in self.vmas.iter().skip(i.saturating_add(1)).flatten() {
                if vma_a.overlaps(b.start, b.len) {
                    return Err(Errno::Einval);
                }
            }
        }
        for (idx, slot) in self.fds.iter().enumerate() {
            if let Some(desc) = slot
                && usize::try_from(desc.fd.0).ok() != Some(idx)
            {
                return Err(Errno::Einval);
            }
        }
        if let Some(ref img) = self.exec_image {
            img.verify_invariants()?;
        }
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::from(self.pid.0));
        hasher.write_u64(u64::from(self.ppid.0));
        hasher.write_u64(u64::from(self.pgid.0));
        hasher.write_u64(u64::from(self.uid.0));
        hasher.write_u64(u64::from(self.gid.0));
        hasher.write_u64(self.brk_base.0);
        hasher.write_u64(self.brk_current.0);
        hasher.write_u64(self.signal_mask.raw());
        match self.tls_base {
            Some(addr) => {
                hasher.write_u64(1);
                hasher.write_u64(addr.0);
            }
            None => hasher.write_u64(0),
        }
        for vma in self.vmas.iter().flatten() {
            hasher.write_u64(vma.start.0);
            hasher.write_u64(vma.len);
            hasher.write_u64(u64::from(vma.prot.read));
            hasher.write_u64(u64::from(vma.prot.write));
            hasher.write_u64(u64::from(vma.prot.exec));
        }
        for desc in self.fds.iter().flatten() {
            hasher.write_u64(u64::from(desc.fd.0));
            hasher.write_u64(u64::from(desc.cloexec));
            hasher.write_u64(u64::from(desc.flags));
            hasher.write_u64(u64::from(desc.is_pipe));
            match desc.pipe_id {
                Some(pid) => {
                    hasher.write_u32(1);
                    hasher.write_u32(pid.index());
                    hasher.write_u32(pid.generation());
                }
                None => hasher.write_u32(0),
            }
            hasher.write_bytes(&[u8::from(desc.pipe_readable), u8::from(desc.pipe_writable)]);
        }
        if let Some(ref img) = self.exec_image {
            hasher.write_u64(1);
            img.hash_state(hasher);
        } else {
            hasher.write_u64(0);
        }
    }
}

/// Fixed-capacity table storing [`ProcessState`] entries indexed deterministically by slot.
#[derive(Debug)]
pub struct ProcessStateTable {
    slots: [Option<ProcessState>; MAX_TASKS],
}

impl Default for ProcessStateTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessStateTable {
    /// Creates an empty [`ProcessStateTable`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| None),
        }
    }

    /// Inserts a new [`ProcessState`], rejecting duplicate PIDs with [`Errno::Eexist`].
    pub fn insert(&mut self, state: ProcessState) -> Result<(), Errno> {
        if self.get(state.pid).is_some() {
            return Err(Errno::Eexist);
        }
        for slot in &mut self.slots {
            if slot.is_none() {
                *slot = Some(state);
                return Ok(());
            }
        }
        Err(Errno::Eagain)
    }

    /// Removes and returns the [`ProcessState`] for `pid`, if present.
    pub fn remove(&mut self, pid: Pid) -> Option<ProcessState> {
        for slot in &mut self.slots {
            if slot.as_ref().is_some_and(|s| s.pid == pid) {
                return slot.take();
            }
        }
        None
    }

    /// Looks up the [`ProcessState`] for `pid`.
    #[must_use]
    pub fn get(&self, pid: Pid) -> Option<&ProcessState> {
        self.slots.iter().flatten().find(|state| state.pid == pid)
    }

    /// Mutably looks up the [`ProcessState`] for `pid`.
    pub fn get_mut(&mut self, pid: Pid) -> Option<&mut ProcessState> {
        self.slots
            .iter_mut()
            .flatten()
            .find(|state| state.pid == pid)
    }

    /// Verifies uniqueness of PIDs and per-process state invariants.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for (i, a) in self.slots.iter().enumerate() {
            let Some(state_a) = a else {
                continue;
            };
            state_a.verify_invariants()?;
            for b in self.slots.iter().skip(i.saturating_add(1)).flatten() {
                if state_a.pid == b.pid {
                    return Err(Errno::Einval);
                }
            }
        }
        Ok(())
    }

    /// Hashes all live process states in canonical slot order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(state) = slot {
                hasher.write_u64(u64::try_from(idx).unwrap_or(0));
                state.hash_state(hasher);
            }
        }
    }
}

/// Validates and builds an [`ExecImageState`] from a parsed [`Elf64Image`] and stack arguments.
///
/// Rejects dynamic images containing `PT_INTERP` with [`Errno::Enoexec`] until a dynamic
/// linker loader is implemented.
pub fn build_exec_image_state(
    image: &Elf64Image,
    path: &[u8],
    argv: &[&[u8]],
    envp: &[&[u8]],
    uid: Uid,
    gid: Gid,
) -> Result<
    (
        ExecImageState,
        [Option<VmaDescriptor>; MAX_VMA_DESCRIPTORS],
        VirtAddr,
    ),
    Errno,
> {
    if path.is_empty() {
        return Err(Errno::Einval);
    }
    if image.interp.is_some() {
        return Err(Errno::Enoexec);
    }
    if argv.len() > MAX_EXEC_ARGS || envp.len() > MAX_EXEC_ENVS {
        return Err(Errno::E2big);
    }

    let exec_path = ArgString::from_bytes(path)?;
    let mut argv_buf: [Option<ArgString>; MAX_EXEC_ARGS] = [None; MAX_EXEC_ARGS];
    for (idx, raw) in argv.iter().enumerate() {
        if let Some(slot) = argv_buf.get_mut(idx) {
            *slot = Some(ArgString::from_bytes(raw)?);
        }
    }
    let mut envp_buf: [Option<ArgString>; MAX_EXEC_ENVS] = [None; MAX_EXEC_ENVS];
    for (idx, raw) in envp.iter().enumerate() {
        if let Some(slot) = envp_buf.get_mut(idx) {
            *slot = Some(ArgString::from_bytes(raw)?);
        }
    }

    let load_bias = match image.elf_type {
        ET_EXEC => 0,
        ET_DYN => DEFAULT_PIE_LOAD_BIAS,
        _ => return Err(Errno::Enoexec),
    };

    let entry = image.entry.checked_add(load_bias).ok_or(Errno::Eoverflow)?;
    let phdr_vaddr = image.phdr_vaddr(load_bias).unwrap_or(VirtAddr(0));

    let stack_top = VirtAddr(DEFAULT_USER_STACK_TOP);
    let stack_bottom = VirtAddr(
        DEFAULT_USER_STACK_TOP
            .checked_sub(DEFAULT_USER_STACK_SIZE)
            .ok_or(Errno::Enomem)?,
    );

    let mut vmas: [Option<VmaDescriptor>; MAX_VMA_DESCRIPTORS] = [None; MAX_VMA_DESCRIPTORS];
    let mut vma_count = 0usize;
    let mut highest_end: u64 = 0;

    for seg in image.iter_segments() {
        let seg_start = seg.vaddr.checked_add(load_bias).ok_or(Errno::Eoverflow)?;
        let seg_end = seg_start.checked_add(seg.memsz).ok_or(Errno::Eoverflow)?;
        let aligned_start = VirtAddr(seg_start.0 & !PAGE_SIZE.saturating_sub(1));
        let aligned_end = seg_end.align_up_page().ok_or(Errno::Eoverflow)?;
        let aligned_len = aligned_end
            .0
            .checked_sub(aligned_start.0)
            .ok_or(Errno::Eoverflow)?;
        if aligned_len == 0 {
            return Err(Errno::Enoexec);
        }

        let desc = VmaDescriptor {
            start: aligned_start,
            len: aligned_len,
            prot: ProtFlags {
                read: seg.prot.read,
                write: seg.prot.write,
                exec: seg.prot.exec,
            },
        };
        if desc.overlaps(stack_bottom, DEFAULT_USER_STACK_SIZE) {
            return Err(Errno::Enomem);
        }
        if vma_count >= MAX_VMA_DESCRIPTORS {
            return Err(Errno::Enomem);
        }
        if let Some(slot) = vmas.get_mut(vma_count) {
            *slot = Some(desc);
            vma_count = vma_count.saturating_add(1);
        }
        if aligned_end.0 > highest_end {
            highest_end = aligned_end.0;
        }
    }

    // Enforce strict W^X non-executable stack regardless of PT_GNU_STACK flags.
    let stack_prot = ProtFlags {
        read: true,
        write: true,
        exec: false,
    };
    let stack_desc = VmaDescriptor {
        start: stack_bottom,
        len: DEFAULT_USER_STACK_SIZE,
        prot: stack_prot,
    };
    if vma_count >= MAX_VMA_DESCRIPTORS {
        return Err(Errno::Enomem);
    }
    if let Some(slot) = vmas.get_mut(vma_count) {
        *slot = Some(stack_desc);
    }

    // Compute deterministic initial stack pointer (SysV ABI: 16-byte aligned).
    let mut string_bytes = exec_path.len().saturating_add(1);
    for arg in argv_buf.iter().flatten() {
        string_bytes = string_bytes.saturating_add(arg.len().saturating_add(1));
    }
    for env in envp_buf.iter().flatten() {
        string_bytes = string_bytes.saturating_add(env.len().saturating_add(1));
    }

    let str_area_size = u64::try_from(string_bytes).map_err(|_| Errno::E2big)?;
    let execfn_addr = VirtAddr(stack_top.0.checked_sub(str_area_size).ok_or(Errno::E2big)?);
    let random_addr = VirtAddr(execfn_addr.0.checked_sub(16).ok_or(Errno::E2big)?);

    let auxv = image.build_auxv(&AuxvContext {
        load_bias,
        interp_base: None,
        page_size: PAGE_SIZE,
        random_addr: Some(random_addr),
        execfn_addr: Some(execfn_addr),
        uid: u64::from(uid.0),
        euid: u64::from(uid.0),
        gid: u64::from(gid.0),
        egid: u64::from(gid.0),
        secure: false,
    })?;

    let auxv_bytes = u64::try_from(auxv.len())
        .map_err(|_| Errno::E2big)?
        .checked_mul(16)
        .ok_or(Errno::E2big)?;
    let ptr_words = 1u64
        .checked_add(u64::try_from(argv.len()).map_err(|_| Errno::E2big)?)
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(u64::try_from(envp.len()).ok()?))
        .and_then(|v| v.checked_add(1))
        .ok_or(Errno::E2big)?;
    let ptr_bytes = ptr_words.checked_mul(8).ok_or(Errno::E2big)?;

    let raw_sp = random_addr
        .0
        .checked_sub(auxv_bytes)
        .and_then(|v| v.checked_sub(ptr_bytes))
        .ok_or(Errno::E2big)?;
    let aligned_sp = raw_sp & !0xF;
    if aligned_sp < stack_bottom.0 {
        return Err(Errno::E2big);
    }

    let brk_base = VirtAddr(highest_end);
    let exec_state = ExecImageState {
        path: exec_path,
        elf_type: image.elf_type,
        arch: image.arch,
        load_bias,
        entry,
        phdr_vaddr,
        stack_top,
        stack_bottom,
        stack_ptr: VirtAddr(aligned_sp),
        argc: argv.len(),
        argv: argv_buf,
        envc: envp.len(),
        envp: envp_buf,
        segment_count: image.segment_count,
        segments: image.segments,
        executable_stack: false,
        auxv,
    };
    exec_state.verify_invariants()?;

    Ok((exec_state, vmas, brk_base))
}

impl crate::DeterministicKernel {
    /// Clones the currently running process with validated `clone(2)` flags, real CoW
    /// address-space cloning (`mm.clone_space_cow`), and real VFS FD-table cloning
    /// (`vfs.clone_fd_table`).
    ///
    /// On any failure after task insertion, rolls back `sched.remove_task(task_id)` alongside
    /// signal, proc, VFS, and MM resources cleanly.
    pub fn sys_clone(
        &mut self,
        flags: CloneFlags,
        child_stack: Option<VirtAddr>,
        tls: Option<VirtAddr>,
    ) -> Result<Pid, Errno> {
        flags.validate()?;
        if let Some(sp) = child_stack
            && (sp.0 == 0 || (sp.0 & 0xF) != 0 || sp.0 > VirtAddr::USER_CANONICAL_MAX)
        {
            return Err(Errno::Einval);
        }
        if flags.contains(CLONE_SETTLS)
            && let Some(addr) = tls
            && addr.0 > VirtAddr::USER_CANONICAL_MAX
        {
            return Err(Errno::Einval);
        }

        let (parent_pid, parent_uid, parent_gid, parent_space, parent_fd_table) = {
            let task = self.sched.current_task().ok_or(Errno::Esrch)?;
            (
                task.pid,
                task.uid,
                task.gid,
                task.address_space,
                task.fd_table,
            )
        };

        let space_id = self.mm.clone_space_cow(parent_space, Pid(0))?;
        let fd_table = match self.vfs.clone_fd_table(parent_fd_table) {
            Ok(t) => t,
            Err(e) => {
                let _ = self.mm.destroy_space(space_id);
                return Err(e);
            }
        };

        let (child_pid, task_id) = match self
            .sched
            .spawn_task(parent_uid, parent_gid, space_id, fd_table)
        {
            Ok(pair) => pair,
            Err(e) => {
                let _ = self.vfs.destroy_fd_table(fd_table);
                let _ = self.mm.destroy_space(space_id);
                return Err(e);
            }
        };

        if let Err(e) = self.mm.set_space_owner(space_id, child_pid) {
            let _ = self.sched.remove_task(task_id);
            let _ = self.vfs.destroy_fd_table(fd_table);
            let _ = self.mm.destroy_space(space_id);
            return Err(e);
        }
        if let Err(e) = self.signals.register_process(child_pid) {
            let _ = self.sched.remove_task(task_id);
            let _ = self.vfs.destroy_fd_table(fd_table);
            let _ = self.mm.destroy_space(space_id);
            return Err(e);
        }

        // Copy signal mask and catchable dispositions; pending signals are never inherited.
        let parent_mask = if let Some(parent_sig) = self.signals.get(parent_pid) {
            let mask = parent_sig.blocked;
            let actions = parent_sig.actions.clone();
            let _ = self
                .signals
                .sigprocmask(child_pid, ferrux_signal::SigHow::SetMask, Some(mask));
            for sig_num in 1u32..=31u32 {
                if let Ok(sig) = ferrux_signal::Signal::from_num(sig_num)
                    && !sig.is_uncatchable()
                {
                    let act = actions.get(sig);
                    let _ = self.signals.sigaction(child_pid, sig, Some(act));
                }
            }
            mask
        } else {
            SigSet::EMPTY
        };

        let mut child_state = self
            .proc_states
            .get(parent_pid)
            .cloned()
            .unwrap_or_else(|| {
                ProcessState::new(
                    child_pid,
                    parent_pid,
                    parent_uid,
                    parent_gid,
                    VirtAddr(ferrux_mm::DEFAULT_BRK_BASE),
                )
            });
        child_state.pid = child_pid;
        child_state.ppid = if flags.contains(CLONE_PARENT) {
            self.proc_states
                .get(parent_pid)
                .map_or(parent_pid, |p| p.ppid)
        } else {
            parent_pid
        };
        child_state.signal_mask = parent_mask;
        if let Some(sp) = child_stack
            && let Some(ref mut img) = child_state.exec_image
        {
            img.stack_ptr = sp;
        }
        if flags.contains(CLONE_SETTLS) && tls.is_some() {
            child_state.tls_base = tls;
        }

        if let Err(e) = self.proc_states.insert(child_state) {
            let _ = self.signals.unregister_process(child_pid);
            let _ = self.sched.remove_task(task_id);
            let _ = self.vfs.destroy_fd_table(fd_table);
            let _ = self.mm.destroy_space(space_id);
            return Err(e);
        }

        if self.procs.get(parent_pid).is_some() {
            let _ = self.procs.spawn_child(parent_pid, child_pid);
        }

        Ok(child_pid)
    }

    /// Replaces the current process image (`execve(2)`), recording the resulting
    /// `HardwareEffect::FlushTlbRange` in `effects`.
    ///
    /// Performs real `MemoryManager` address-space replacement with a W^X non-executable stack,
    /// closes `O_CLOEXEC` FDs (propagating closed pipe ends), preserves `SIG_IGN` per POSIX
    /// while resetting caught handlers to `SIG_DFL`, and rolls back cleanly on any failure.
    pub fn sys_execve_with_effects(
        &mut self,
        path: &[u8],
        elf_bytes: &[u8],
        argv: &[&[u8]],
        envp: &[&[u8]],
        effects: &mut ferrux_abi::EffectBatch,
    ) -> Result<ExecImageState, Errno> {
        let (curr_pid, uid, gid, fd_table) = {
            let task = self.sched.current_task().ok_or(Errno::Esrch)?;
            (task.pid, task.uid, task.gid, task.fd_table)
        };

        // Phase 1: Validate ELF64 image and allocate replacement address space before committing.
        let image = ferrux_elf::parse_elf64(elf_bytes)?;
        let (exec_state, new_vmas, new_brk) =
            build_exec_image_state(&image, path, argv, envp, uid, gid)?;

        if effects.len() >= ferrux_abi::EFFECT_BATCH_CAPACITY {
            return Err(Errno::Enospc);
        }

        let new_space = self.mm.create_space(curr_pid)?;
        if let Err(e) = self.mm.set_brk_base(new_space, new_brk) {
            let _ = self.mm.destroy_space(new_space);
            return Err(e);
        }
        let stack_page = VirtAddr(DEFAULT_USER_STACK_TOP.saturating_sub(PAGE_SIZE));
        let stack_prot = ProtFlags {
            read: true,
            write: true,
            exec: false,
        };
        if let Err(e) = self
            .mm
            .sys_mmap_anon(new_space, stack_page, PAGE_SIZE, stack_prot)
        {
            let _ = self.mm.destroy_space(new_space);
            return Err(e);
        }

        // Phase 2: Commit transition atomically on the active process.
        let old_space = match self.sched.replace_current_address_space(new_space) {
            Ok(old) => old,
            Err(e) => {
                let _ = self.mm.destroy_space(new_space);
                return Err(e);
            }
        };
        let _ = self.mm.destroy_space(old_space);

        effects.push(ferrux_abi::HardwareEffect::FlushTlbRange {
            pid: curr_pid,
            start: VirtAddr(0),
            len: VirtAddr::USER_CANONICAL_MAX,
        })?;

        // Close per-FD O_CLOEXEC descriptors in VFS and propagate closed pipe ends.
        let closed_pipes = self.vfs.close_cloexec_fds(fd_table)?;
        for &(pipe_id, readable, writable) in closed_pipes.iter() {
            self.close_pipe_end(pipe_id, readable, writable);
        }

        if let Some(state) = self.proc_states.get_mut(curr_pid) {
            for slot in &mut state.fds {
                if let Some(desc) = slot
                    && desc.cloexec
                {
                    *slot = None;
                }
            }
            state.vmas = new_vmas;
            state.brk_base = new_brk;
            state.brk_current = new_brk;
            state.tls_base = None;
            state.exec_image = Some(exec_state.clone());
        } else {
            let mut fresh = ProcessState::new(curr_pid, Pid(0), uid, gid, new_brk);
            fresh.vmas = new_vmas;
            fresh.exec_image = Some(exec_state.clone());
            self.proc_states.insert(fresh)?;
        }

        // POSIX execve(2): preserve SIG_IGN and blocked mask; reset caught handlers to SIG_DFL.
        if let Some(proc_sig) = self.signals.get(curr_pid) {
            let mut to_reset = [None; 32];
            let mut count = 0usize;
            for sig_num in 1u32..=31u32 {
                if let Ok(sig) = ferrux_signal::Signal::from_num(sig_num)
                    && !sig.is_uncatchable()
                    && matches!(
                        proc_sig.actions.get(sig).disposition,
                        ferrux_signal::SigDisposition::Handler(_)
                    )
                    && let Some(slot) = to_reset.get_mut(count)
                {
                    *slot = Some(sig);
                    count = count.saturating_add(1);
                }
            }
            for sig in to_reset.into_iter().flatten() {
                let _ = self.signals.sigaction(
                    curr_pid,
                    sig,
                    Some(ferrux_signal::SigAction::new_default()),
                );
            }
        }

        Ok(exec_state)
    }

    /// Replaces the current process image (`execve(2)`), queuing `FlushTlbRange` into
    /// pending kernel hardware effects (drained by [`Self::step`] or [`Self::take_pending_effects`]).
    pub fn sys_execve(
        &mut self,
        path: &[u8],
        elf_bytes: &[u8],
        argv: &[&[u8]],
        envp: &[&[u8]],
    ) -> Result<ExecImageState, Errno> {
        let mut local_effects = ferrux_abi::EffectBatch::new();
        let exec_state =
            self.sys_execve_with_effects(path, elf_bytes, argv, envp, &mut local_effects)?;
        for eff in local_effects.iter().cloned() {
            let _ = self.pending_effects.push(eff);
        }
        Ok(exec_state)
    }
}
