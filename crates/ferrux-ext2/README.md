# `ferrux-ext2`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]` read-only Ext2 filesystem parser and
`ferrux-vfs` adapter for Ferrux (`fs/ext2/`).

## Modules

- `lib`: Superblock, block group descriptor, inode, direct/indirect/doubly-/triply-indirect block
  resolution, directory entry iteration, `Ext2Fs::mount`, and deterministic state hashing.
- `vfs_adapter`: `file_type_to_vfs_mode`, `Inode::to_file_stat`, `Ext2Fs::resolve_path`
  (`fs/namei.c`-style walk with `..` clamping at root), `Ext2Fs::lookup_stat`, `Ext2Fs::read_path`,
  and bounded `Ext2Fs::load_into_vfs` (rejects files exceeding `ferrux_vfs::MAX_FILE_BYTES` with
  `Errno::Enospc`).

## Dependencies

- Runtime: `ferrux-types`, `ferrux-vfs` (zero external crates.io dependencies).
- Dev/test: `ferrux-abi`.
