# ferrux-tmpfs

Deterministic, fixed-capacity, `#![no_std]` (`#![forbid(unsafe_code)]`) in-memory `tmpfs` filesystem for Ferrux, backed by `ferrux_types::Arena`.

## Capabilities

- Hierarchical directories, regular files, hard links, and symlinks (`ELOOP`-bounded at `MAX_SYMLINK_DEPTH = 8`).
- Sparse multi-block file reads/writes with atomic upfront block allocation and rollback on `ENOSPC` / `ENFILE`.
- POSIX-style `mkdir`, `create`, `read`, `write`, `truncate`, `hardlink`, `symlink`, `readlink`, `unlink`, `rmdir`, `rename`, `stat`, and `lstat`.
- Explicit `-o nr_inodes` / `-o size` capacity limits via `TmpfsLimits`.
- Deterministic 64-bit FNV-1a state hashing (`Tmpfs::hash_state`).

## VFS Adapter (`ferrux-vfs`)

- Constants: `VFS_FSTYPE` (`"tmpfs"`), `DEFAULT_MOUNT_TARGET` (`"/tmp"`), `S_IFLNK` (`0o120_000`).
- `Stat::to_vfs_stat(block_size)` converts `tmpfs::Stat` into `ferrux_vfs::FileStat`.
- `TmpfsError::into_errno()` maps all `TmpfsError` variants to `ferrux_types::Errno` (falling back to `Errno::Einval` for `Enametoolong`, `Enotempty`, and `Eloop` which lack direct `ferrux_types::Errno` variants).
- `Tmpfs::vfs_stat`, `Tmpfs::vfs_lstat`, `Tmpfs::vfs_read` (returns `([u8; 256], usize)` matching `VfsState::sys_read`), and `Tmpfs::vfs_write`.
- `Tmpfs::export_inode_to_vfs` copies a directory or regular file (up to `ferrux_vfs::MAX_FILE_BYTES`) into a `ferrux_vfs::VfsState`.

## Verification

```sh
cargo test -p ferrux-tmpfs
cargo clippy -p ferrux-tmpfs --all-targets -- -D warnings
```
