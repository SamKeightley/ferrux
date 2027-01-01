# Tracker Fragment: Virtual Filesystems (`fs-virtual-mounts`)

**Branch:** `feat/fs-virtual-mounts` (base `main` at `b59dab54e5619d8628715b46249c84e14568cd1e`)
**Scope:** `crates/ferrux-tmpfs/`, `crates/ferrux-devtmpfs/`, `crates/ferrux-procfs/` (zero synthetic `procnet*` code; `ferrux-vfs`, `ferrux-kernel`, root `Cargo.toml`, and `docs/LINUX_REWRITE_TRACKER.md` untouched).

## Verified Status

All three crates depend on `ferrux-vfs` and expose deterministic `#![no_std]`, `#![forbid(unsafe_code)]` virtual-mount adapters aligned with `ferrux_vfs::{FileStat, InodeKind, S_IFCHR, S_IFDIR, S_IFREG, MAX_FILE_BYTES, MAX_PATH_LEN, VfsState}` and `VfsState::sys_read`'s `([u8; 256], usize)` return shape:

- **`ferrux-tmpfs`** (`tmpfs`, default `/tmp`): `VFS_FSTYPE`, `DEFAULT_MOUNT_TARGET`, `S_IFLNK`, `TmpfsError::into_errno()`, `Stat::to_vfs_stat(block_size)`, `Tmpfs::{vfs_stat, vfs_lstat, vfs_read, vfs_write, export_inode_to_vfs}`.
- **`ferrux-devtmpfs`** (`devtmpfs`, default `/dev`): `VFS_FSTYPE`, `DEFAULT_MOUNT_TARGET`, `S_IFBLK`, `DevStat::to_vfs_stat()`, `DevNode::to_vfs_inode_kind()`, `DevTmpFs::{vfs_stat, vfs_read, mount_builtin_into_vfs}`.
- **`ferrux-procfs`** (`proc`, default `/proc`): `VFS_FSTYPE`, `DEFAULT_MOUNT_TARGET`, `CORE_VIEWS` (`stat`, `meminfo`, `maps`, `cmdline`, `mounts`), `ProcFile::vfs_ino()`, `Procfs::{vfs_stat, vfs_stat_path, vfs_read, vfs_read_path, export_to_vfs, export_core_views}`.

## Test & Lint Results (Observed)

- `cargo test -p ferrux-tmpfs`: **11 passed, 0 failed** (4 unit, 7 integration)
- `cargo test -p ferrux-devtmpfs`: **7 passed, 0 failed** (3 unit, 4 integration)
- `cargo test -p ferrux-procfs`: **12 passed, 0 failed** (5 unit, 7 integration)
- `cargo clippy -p ferrux-tmpfs -p ferrux-devtmpfs -p ferrux-procfs --all-targets -- -D warnings`: **0 warnings, 0 errors**

## Exact `ferrux-kernel` Wiring Steps (Follow-Up PR)

1. Add workspace path dependencies in `crates/ferrux-kernel/Cargo.toml`:
   - `ferrux-tmpfs = { path = "../ferrux-tmpfs" }`
   - `ferrux-devtmpfs = { path = "../ferrux-devtmpfs" }`
   - `ferrux-procfs = { path = "../ferrux-procfs" }`
2. Add fields to `DeterministicKernel` (`crates/ferrux-kernel/src/lib.rs`):
   - `tmpfs: Tmpfs`
   - `devtmpfs: DevTmpFs`
   - `procfs: Procfs`
3. During `DeterministicKernel::new()` bootstrap:
   - Call `devtmpfs.mount_builtin_into_vfs(&mut vfs)` to register `/dev` idempotently alongside existing `/dev/{null,zero,console}` inodes.
   - Populate `procfs` mount entries (`tmpfs`, `devtmpfs`, `proc`) and call `procfs.export_core_views(&mut vfs)` to materialize `/proc/{stat,meminfo,maps,cmdline,mounts}` (note: views exceeding `ferrux_vfs::MAX_FILE_BYTES` (512B) return `Errno::Enospc` until dynamic dispatch is wired).
4. Route path-prefixed syscalls (`openat`/`stat`/`read`/`write`) for `/tmp/...`, `/dev/...`, and `/proc/...` to `tmpfs`, `devtmpfs`, and `procfs` adapters when dynamic read/write or full-node coverage (`full`, `random`, `urandom`, `tty`, `ptmx`, `kmsg`) is needed.
5. Fold `tmpfs.hash_state()`, `devtmpfs.hash_state()`, and `procfs.hash_state()` into `DeterministicKernel::hash_state()`, and call `devtmpfs.verify_invariants()` in `verify_all_invariants()`.
6. Update `docs/LINUX_REWRITE_TRACKER.md` rows for `fs/ramfs/inode.c`, `mm/shmem.c` (`tmpfs`), and `fs/proc/`.
