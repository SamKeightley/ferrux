# Tracker Fragment: `fs/ext2/`, `fs/namei.c`, `fs/namespace.c` (`ferrux-ext2`, `ferrux-mount`, `ferrux-initramfs`)

- **Branch:** `feat/fs-ext2-mount-initramfs` (base `b59dab54e5619d8628715b46249c84e14568cd1e`)
- **Status:** Partial (adapters ready; `ferrux-kernel` wiring pending)
- **Owned Paths:** `crates/ferrux-ext2/`, `crates/ferrux-mount/`, `crates/ferrux-initramfs/`, `docs/tracker-fragments/fs-ext2-mount-initramfs.md`

## Completed in This Branch

- `ferrux-ext2`: Added `ferrux-vfs` dependency and `vfs_adapter` (`file_type_to_vfs_mode`, `Inode::to_file_stat`, `Ext2Fs::resolve_path` with `..` clamping, `lookup_stat`, `read_path`, bounded `load_into_vfs`); added `Ext2Error::{NotFound, InvalidPath}` mapping to `Errno::{Enoent, Einval}`; added `tests/vfs_adapter_it.rs` and `README.md`.
- `ferrux-initramfs`: Added `ferrux-vfs` dependency and `vfs_adapter` (`CpioEntry::to_file_stat`, `resolve_entry`, `lookup_stat`, `read_path`, `populate_vfs` returning `PopulateReport`); added `tests/vfs_adapter_it.rs` and `README.md`.
- `ferrux-mount`: Added `ferrux-vfs`, `ferrux-ext2`, and `ferrux-initramfs` dependencies and `root_mount::RootMount` unifying `MountTable` with `RAMFS_FS_ID`, `INITRAMFS_FS_ID`, and `EXT2_FS_ID` (`resolve_path`, `check_writable` returning `EROFS`, `stat_path`, `read_file`, `populate_vfs_from_initramfs`, `hash_state`); added `tests/root_mount_it.rs` and `README.md`.

## Remaining Wiring Steps (`ferrux-kernel` / `ferrux-vfs`)

1. Add `ferrux-mount` (and optional `ferrux-ext2`/`ferrux-initramfs`) to `crates/ferrux-kernel/Cargo.toml` and store a `RootMount` instance inside kernel state.
2. Route `sys_openat`, `sys_fstat`/`stat`, and read-only enforcement (`check_writable` -> `EROFS`) through `RootMount::resolve_path` before falling back to `VfsState`.
3. Add symlink and special-device `InodeKind` variants in `ferrux-vfs` if `ferrux-initramfs::populate_vfs` needs to materialize nodes currently counted in `PopulateReport::skipped_special`.
4. Fold `RootMount::hash_state` into the deterministic kernel state hash.
5. Update `docs/LINUX_REWRITE_TRACKER.md` row for `fs/ext2/`, `fs/namei.c`, `fs/namespace.c` when merging into `ferrux-kernel`.
