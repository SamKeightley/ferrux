# `ferrux-sysfs`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, heap-free Linux `/sys` (`fs/sysfs/`) and `kernfs` (`fs/kernfs/`) implementation for Ferrux.

## Modules

- **`lib.rs`** — `Sysfs` virtual hierarchy serving `/sys/kernel/{ostype,osrelease,hostname}`, `/sys/devices/system/cpu/{online,possible}`, `/sys/class/net`, `/sys/block`, and `/sys/fs/cgroup` with exact offset/EOF streaming and deterministic FNV-1a state hashing.
- **`kernfs.rs`** (`fs/kernfs/` fidelity):
  - `KernfsTree` (`MAX_KERNFS_NODES = 64`) supporting directories, read-only and read-write attributes, and symbolic links.
  - Stable inode numbers, `KernfsStat` (`ino`, `mode`, `nlink` counting child dirs, `size`), `.` / `..` path resolution, and `active_refs` guarding `remove_node` (`EBUSY` on open nodes or non-empty directories).
  - Permission enforcement (`write_attr` clears write bits on read-only attrs and returns `EACCES`).
  - `verify_invariants` and `hash_into` for deterministic state verification.

## Verification

```sh
cargo test -p ferrux-sysfs
cargo clippy -p ferrux-sysfs --all-targets -- -D warnings
```
