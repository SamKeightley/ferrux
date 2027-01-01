# `ferrux-initramfs`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]` CPIO `newc` (`070701`) initramfs archive
parser and `ferrux-vfs` adapter (`init/initramfs.c`).

## Modules

- `lib`: Bounds-checked 110-byte ASCII hex header parsing, `TRAILER!!!` validation, path
  traversal rejection, zero-allocation entry iteration, and FNV-1a digesting.
- `vfs_adapter`: `CpioEntry::to_file_stat`, `CpioArchive::resolve_entry`,
  `CpioArchive::lookup_stat`, `CpioArchive::read_path`, and `CpioArchive::populate_vfs` returning
  `PopulateReport` (`dirs_created`, `files_loaded`, `skipped_existing`, `skipped_special`).

## Dependencies

- Runtime: `ferrux-types`, `ferrux-vfs` (zero external crates.io dependencies).
- Dev/test: `ferrux-abi`.
