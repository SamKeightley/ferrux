# `ferrux-mount`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]` fixed-capacity VFS mount table and unified
root-mount adapter (`fs/namespace.c`, `fs/namei.c`).

## Modules

- `lib`: `MountTable<MAX_MOUNTS, MAX_PATH>` with `mount`, `bind_mount`, `remount`, `umount`
  (`EBUSY` and `MNT_DETACH`), monotonic effective flags, longest-prefix `resolve`, and FNV-1a
  `hash_state`.
- `root_mount`: `RootMount` binding `MountTable` to `ferrux-vfs` (`RAMFS_FS_ID`),
  `ferrux-initramfs` (`INITRAMFS_FS_ID`), and `ferrux-ext2` (`EXT2_FS_ID`) with unified
  `resolve_path`, `check_writable` (`EROFS`), `stat_path`, `read_file`,
  `populate_vfs_from_initramfs`, and `hash_state`.

## Dependencies

- Runtime: `ferrux-types`, `ferrux-vfs`, `ferrux-ext2`, `ferrux-initramfs` (zero external
  crates.io dependencies).
