# Tracker Fragment: `kernel/fork.c` & `fs/binfmt_elf.c`

Branch: `feat/kernel-fork-execve` (base `b59dab54e5619d8628715b46249c84e14568cd1e`)
Owned paths: `crates/ferrux-kernel/`, `crates/ferrux-elf/` (read-only/unchanged), `docs/tracker-fragments/kernel-fork-execve.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `kernel/fork.c` (`fork`/`clone`) | `crates/ferrux-kernel/src/process.rs`, `crates/ferrux-kernel/src/lib.rs` | Not Started | **Partial** | Implemented deterministic `sys_fork()` and `sys_clone(flags, child_stack, tls)` with validated `CloneFlags`, 16-byte `child_stack` alignment checks, rollback on error, and `ProcessStateTable` cloning (metadata, `FdDescriptor` entries including `O_CLOEXEC` and pipe flags, `VmaDescriptor` entries, signal mask + catchable dispositions without inheriting pending signals, `tls_base` for `CLONE_SETTLS`, and `CLONE_PARENT` `ppid` propagation). Cleans up `proc_states` on `sys_wait4` reap and integrates into `verify_all_invariants()` and `state_digest()`. |
| `fs/binfmt_elf.c` (`execve`) | `crates/ferrux-kernel/src/process.rs`, `crates/ferrux-kernel/src/lib.rs`, `crates/ferrux-elf/src/lib.rs` | Partial | **Partial** | Wired `sys_execve(path, elf_bytes, argv, envp)` end-to-end via `ferrux_elf::parse_elf64` for static `ET_EXEC` and PIE `ET_DYN` binaries (`DEFAULT_PIE_LOAD_BIAS`). Two-phase validate-before-commit ensures failed calls leave the caller untouched. Computes 16-byte-aligned SysV initial stack layout, `argc`/`argv`/`envp`, and `AuxvBuilder` (`AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_BASE`, `AT_ENTRY`, `AT_UID`/`EUID`/`GID`/`EGID`, `AT_SECURE`, `AT_RANDOM`, `AT_EXECFN`, `AT_NULL`). Replaces VMA descriptors, updates `brk_base`/`brk_current`, closes `O_CLOEXEC` FDs in both `proc_states` and `ferrux-vfs`/`ferrux-ipc`, and resets catchable signal handlers while preserving blocked masks. |

## Explicit Remaining Gaps

- **`kernel/fork.c`:**
  - `ferrux-mm` `AddressSpace` arena and `ferrux-vfs` `FdTable` arena are private to those crates; physical Copy-on-Write frame sharing (`mm/memory.c`) and cross-table `OpenFile` refcount sharing require cloning primitives in `ferrux-mm` and `ferrux-vfs`.
  - No `CLONE_THREAD` shared-TGID scheduling or `CLONE_CHILD_CLEARTID` futex wake on exit yet.
  - No userspace hardware register frame (`UserContext`) copy for bare-metal return-to-child.
- **`fs/binfmt_elf.c`:**
  - `PT_INTERP` dynamic executables are explicitly rejected with `Errno::Enoexec` (no dynamic linker loader or relocations).
  - No shebang (`#!`) script interpreter handling.
  - Initial `argv`/`envp`/`auxv` stack bytes are tracked as validated layout metadata in `ExecImageState` rather than written into physical `SafeFrame` pages in `ferrux-mm`.

## Verification

- `cargo test -p ferrux-kernel -p ferrux-elf`: **48 passed; 0 failed; 0 ignored**
  - `ferrux-elf` unit tests: 24 passed; 0 failed
  - `ferrux-kernel` unit tests: 10 passed; 0 failed
  - `ferrux-kernel` `tests/fork_execve.rs`: 5 passed; 0 failed
  - `ferrux-kernel` `tests/phase1_syscalls.rs`: 9 passed; 0 failed
- `cargo clippy -p ferrux-kernel -p ferrux-elf --all-targets -- -D warnings`: **0 warnings / exit 0**
