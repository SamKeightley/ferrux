# `ferrux-vfs`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, heap-free Virtual Filesystem (`fs/`) crate for Ferrux.

## Modules

- **`lib.rs`** — Core `VfsState` managing bounded `Arena`s for inodes (`MAX_INODES = 32`), open file descriptions (`MAX_OPEN_FILES = 64`), and per-process FD tables (`MAX_FD_TABLES = 16`, `MAX_FDS_PER_PROC = 16`), plus POSIX syscalls (`sys_openat`, `sys_close`, `sys_read`, `sys_write`, `sys_lseek`, `sys_fstat`, `sys_dup3`, `sys_fcntl`), anonymous pipe binding, invariant verification, and state hashing.
- **`namei.rs`** (`fs/namei.c` fidelity):
  - `normalize_path(raw, cwd)` — POSIX `.` / `..` resolution, consecutive slash collapsing, root clamping (`/`), relative `cwd` resolution, NUL rejection (`EINVAL`), and `MAX_PATH_LEN` enforcement (`ENAMETOOLONG = 36`).
  - Trailing-slash enforcement (`ENOTDIR` on non-directories; forces symlink follow even with `LOOKUP_NOFOLLOW`).
  - Symlink expansion (`InodeKind::Symlink`, `create_symlink`) for absolute and parent-relative targets with Linux's `MAX_SYMLINK_DEPTH = 40` loop cap (`NameiError::Eloop = 40`).
  - `InodePermissions` and `Credentials` enforcing POSIX DAC owner/group/other triads and root traversal rules (`MAY_READ`, `MAY_WRITE`, `MAY_EXEC`) on intermediate directory prefixes.
- **`dcache.rs`** (`fs/dcache.c` fidelity):
  - Fixed-capacity deterministic cache (`MAX_DENTRIES = 64`) storing positive (`DentryState::Positive(GenId<Inode>)`) and negative (`DentryState::Negative`) dentries.
  - Deterministic LRU eviction tie-broken by slot index.
  - Exact-path, prefix-subtree, inode-targeted, and full-cache invalidation, plus automatic negative-dentry invalidation when `VfsState::create_inode` creates a new inode.
  - Cumulative `DcacheStats` (`hits`, `negative_hits`, `misses`, `evictions`, `invalidations`), invariant checks (`verify_invariants`), and `DeterministicHasher` state folding.

## Error Mapping Note

`NameiError` preserves Linux UAPI values for `ENAMETOOLONG` (`-36`) and `ELOOP` (`-40`) until `ferrux-types::Errno` adds dedicated variants; `NameiError::into_errno()` temporarily maps those two to `Errno::Einval`.

## Testing

```sh
cargo test -p ferrux-vfs
cargo clippy -p ferrux-vfs --all-targets -- -D warnings
```
