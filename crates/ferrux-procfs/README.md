# ferrux-procfs

Deterministic Ring-A `/proc` virtual filesystem generator for Ferrux (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation).

## Supported Virtual Files

Only real core Linux `/proc` views are implemented (no synthetic `procnet*` templates):

- `version` (`7.4.0-ferrux`)
- `cmdline` *(core view)*
- `meminfo` *(core view)*
- `cpuinfo`
- `uptime`
- `stat` *(core view)*
- `maps` / `self/maps` *(core view)*
- `mounts` / `self/mounts` *(core view)*
- `self/status` / `status`

## VFS Adapter (`ferrux-vfs`)

- Constants: `VFS_FSTYPE` (`"proc"`), `DEFAULT_MOUNT_TARGET` (`"/proc"`), `CORE_VIEWS` (`[Stat, Meminfo, Maps, Cmdline, Mounts]`).
- `ProcFile::vfs_ino()` assigns deterministic non-zero inode numbers (`1..=9`).
- `Procfs::vfs_stat(file)` and `Procfs::vfs_stat_path(path)` return read-only (`S_IFREG | 0o444`) `ferrux_vfs::FileStat`.
- `Procfs::vfs_read(file, offset, max_len)` and `Procfs::vfs_read_path(path, offset, max_len)` return `([u8; 256], usize)` matching `VfsState::sys_read`.
- `Procfs::export_to_vfs(&mut VfsState, file)` and `Procfs::export_core_views(&mut VfsState)` materialize `/proc/<path>` snapshots into `VfsState` (bounded by `ferrux_vfs::MAX_FILE_BYTES` and `ferrux_vfs::MAX_PATH_LEN`).

## Verification

```sh
cargo test -p ferrux-procfs
cargo clippy -p ferrux-procfs --all-targets -- -D warnings
```
