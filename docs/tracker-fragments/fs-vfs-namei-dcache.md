# Tracker Fragment: VFS Path Resolution & Dcache (`fs-vfs-namei-dcache`)

**Branch:** `feat/fs-vfs-namei-dcache` (base `main` at `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
**Scope:** `crates/ferrux-vfs/`, `docs/tracker-fragments/fs-vfs-namei-dcache.md` (zero `ferrux-procnet*`, `ferrux-ext2`, `ferrux-tmpfs`, `ferrux-devtmpfs`, `ferrux-procfs`, `ferrux-kernel`, root `Cargo.toml`, or `.github/workflows/` edits).

## Verified Status

Added `#![no_std]`, `#![forbid(unsafe_code)]`, heap-free Linux `fs/namei.c` and `fs/dcache.c` fidelity inside `crates/ferrux-vfs/`:

- **`crates/ferrux-vfs/src/namei.rs`**:
  - `normalize_path(raw, cwd)` — POSIX `.` / `..` resolution, consecutive-slash collapsing, root clamping (`/`), relative `cwd` resolution, NUL rejection (`EINVAL`), and `MAX_PATH_LEN` bound (`ENAMETOOLONG = 36`).
  - `NameiError` — crate-local UAPI error enum preserving `ENAMETOOLONG` (`-36`) and `ELOOP` (`-40`) with `to_kernel_ret()` and `into_errno()`.
  - `Credentials` and `InodePermissions` — owner/group/other triad checks (`MAY_READ`, `MAY_WRITE`, `MAY_EXEC`) with root bypass for read/write/directory traversal and `+x` requirement for regular file execution.
  - `LOOKUP_FOLLOW`, `LOOKUP_DIRECTORY`, `LOOKUP_NOFOLLOW`, `S_IFLNK`, `MAX_SYMLINK_DEPTH = 40`, `NormalizedPath`, and `LookupResult`.
- **`crates/ferrux-vfs/src/dcache.rs`**:
  - Fixed-capacity deterministic `Dcache` (`MAX_DENTRIES = 64`) storing `DentryState::Positive(GenId<Inode>)` and `DentryState::Negative` entries.
  - Deterministic LRU eviction tie-broken by slot index, cumulative `DcacheStats`, exact/prefix/inode/full invalidation, `verify_invariants`, and `hash_state`.
- **`crates/ferrux-vfs/src/lib.rs`**:
  - Added `InodeKind::Symlink`, per-inode `perms: InodePermissions`, `VfsState::dcache`, and `/dev`, `/etc`, `/proc` directory inodes in `VfsState::new()`.
  - Added `create_symlink`, `lookup_path`, `lookup_path_at`, `lookup_path_with_creds`, `set_inode_mode`, `set_inode_owner`, `dcache`, `dcache_stats`, `invalidate_dentry`, and `flush_dcache`.
  - Wired automatic negative-dentry invalidation on `create_inode`, dcache integrity verification in `verify_invariants`, and `perms`/`Symlink`/`dcache` folding in `hash_state`.
  - Preserved all existing `VfsState` API signatures and POSIX syscall semantics.
- **`crates/ferrux-vfs/README.md`**: documented modules, error mapping note, and verification commands.

## Test & Lint Results (Observed)

- `cargo test -p ferrux-vfs`: **40 passed, 0 failed** (10 unit, 10 `tests/namei_dcache.rs`, 20 `tests/vfs_posix.rs`)
- `cargo clippy -p ferrux-vfs --all-targets -- -D warnings`: **0 warnings, 0 errors**

## Follow-Up Wiring Notes

1. Add `Errno::Enametoolong = 36` and `Errno::Eloop = 40` to `ferrux-types` so `NameiError::into_errno()` preserves exact UAPI values without mapping to `Errno::Einval`.
2. Route `ferrux-kernel` path-based syscalls (`openat`, `stat`, `lstat`, `readlink`, `symlink`) through `VfsState::lookup_path_with_creds` using task credentials and `cwd`.
3. Update `docs/LINUX_REWRITE_TRACKER.md` rows for `fs/namei.c` and `fs/dcache.c`.
