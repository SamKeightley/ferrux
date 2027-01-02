# Tracker Fragment: Sysfs & Kernfs (`fs-sysfs-kernfs`)

**Branch:** `feat/fs-sysfs-kernfs` (base `main` at `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
**Scope:** `crates/ferrux-sysfs/`, `docs/tracker-fragments/fs-sysfs-kernfs.md` (zero `ferrux-procnet*`, `ferrux-kernel`, root `Cargo.toml`, or `.github/workflows/` edits).

## Verified Status

Extended `crates/ferrux-sysfs/` with a deterministic `#![no_std]`, `#![forbid(unsafe_code)]`, heap-free `kernfs` backing store (`fs/kernfs/`):

- **`crates/ferrux-sysfs/src/kernfs.rs`**:
  - `KernfsTree` (`MAX_KERNFS_NODES = 64`), `KernfsId`, `KernfsNode`, `KernfsKind` (`Dir`, `Attr`, `Link`), and `KernfsStat`.
  - Operations: `create_dir`, `create_attr` (clears `0o222` when `writable == false`), `create_link`, `remove_node` (`EBUSY` when non-empty, root, or `active_refs > 0`), `lookup_path` (`.` / `..` / `/sys/` prefix), `stat`, `get_active` / `put_active`, `read_attr`, `write_attr` (`EACCES` on read-only attrs), `read_link`, `verify_invariants`, and `hash_into`.
- **`crates/ferrux-sysfs/src/lib.rs`**: exported `pub mod kernfs;` and re-exported public types/constants while preserving 100% of existing `Sysfs` API.
- **`crates/ferrux-sysfs/README.md`** and **`crates/ferrux-sysfs/tests/kernfs_it.rs`** added.

## Test & Lint Results (Observed)

- `cargo test -p ferrux-sysfs`: **10 passed, 0 failed** (4 `tests/kernfs_it.rs`, 6 `tests/sysfs_it.rs`)
- `cargo clippy -p ferrux-sysfs --all-targets -- -D warnings`: **0 warnings, 0 errors**
