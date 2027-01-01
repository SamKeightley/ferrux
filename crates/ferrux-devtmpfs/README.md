# ferrux-devtmpfs

Deterministic, fixed-capacity, `#![no_std]` (`#![forbid(unsafe_code)]`) `/dev` device node table (`devtmpfs`) for Ferrux.

## Capabilities

- Pre-populated built-in character devices with canonical Linux major/minor numbers: `null` (1:3), `zero` (1:5), `full` (1:7), `random` (1:8), `urandom` (1:9), `kmsg` (1:11), `tty` (5:0), `console` (5:1), and `ptmx` (5:2).
- `mknod`, `unlink` (protects built-in nodes with `EPERM`), `lookup`, `list`, and `stat`.
- Built-in I/O semantics for `/dev/null` (EOF / discard), `/dev/zero` (zero-fill / discard), and `/dev/full` (zero-fill / `ENOSPC`).
- Deterministic 64-bit FNV-1a hashing (`hash_state`) and invariant verification (`verify_invariants`).

## VFS Adapter (`ferrux-vfs`)

- Constants: `VFS_FSTYPE` (`"devtmpfs"`), `DEFAULT_MOUNT_TARGET` (`"/dev"`), `S_IFBLK` (`0o060_000`).
- `DevStat::to_vfs_stat()` converts `DevStat` into `ferrux_vfs::FileStat` with Linux-encoded `rdev`.
- `DevNode::to_vfs_inode_kind()` maps `DEV_NULL`, `DEV_ZERO`, and `DEV_CONSOLE` to `ferrux_vfs::InodeKind`.
- `DevTmpFs::vfs_stat(name)` and `DevTmpFs::vfs_read(name, max_len)` (`([u8; 256], usize)` matching `VfsState::sys_read`).
- `DevTmpFs::mount_builtin_into_vfs(&mut VfsState)` idempotently registers `/dev` and supported built-in nodes without clobbering pre-existing inodes.

## Verification

```sh
cargo test -p ferrux-devtmpfs
cargo clippy -p ferrux-devtmpfs --all-targets -- -D warnings
```
