# Tracker Fragment: `kernel/nsproxy.c` & `kernel/cgroup/`

Branch: `feat/kernel-ns-cgroup` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
Owned paths: `crates/ferrux-ns/`, `crates/ferrux-cgroup/`, `docs/tracker-fragments/kernel-ns-cgroup.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `kernel/nsproxy.c` (`unshare`, `setns`, `exit_task_namespaces`) | `crates/ferrux-ns/src/lib.rs`, `crates/ferrux-ns/tests/ns_it.rs`, `crates/ferrux-ns/README.md` | Partial | **Partial** | Added `unshare_checked`, `validate_setns`, `setns_checked` (rejecting multi-threaded `CLONE_NEWUSER` transitions and re-entering strict ancestor user namespaces), `is_ancestor_or_self`, `exit_task` (returning reclaimed namespace slot count on process exit), recursive `map_uid_hierarchical` / `map_gid_hierarchical` translation to root, and strengthened `verify_invariants` for `parent` kind/depth and `user_ns` ownership. |
| `kernel/cgroup/` (`cgroup.c`, `pids.c`, `memcontrol.c`, `cpu`, `io`) | `crates/ferrux-cgroup/src/lib.rs`, `crates/ferrux-cgroup/tests/cgroup_it.rs`, `crates/ferrux-cgroup/README.md` | Partial | **Partial** | Added hierarchical `effective_pids_max`, `effective_memory_max`, and `effective_cpu_max` (exact `u128` cross-multiplication), `exit_proc` (returning reclaimed RSS bytes), full `verify_invariants()` validating tree topology, sibling uniqueness, `nr_children`/`nr_descendants`, sorted `procs`, and recomputed `pids`/`memory` totals, and fixed `hash_state()` to include in-window I/O counters (`window_read_bytes`, `window_write_bytes`, `window_read_ios`, `window_write_ios`). |

## Explicit Remaining Gaps

- **`kernel/nsproxy.c`:**
  - Not yet wired into `ferrux-kernel` `ProcessStateTable` (`sys_unshare`, `sys_setns`, `sys_exit`).
  - No `CAP_SYS_ADMIN` / user-namespace capability bitset enforcement beyond hierarchy and threaded checks.
  - No `/proc/<pid>/ns/*` file-descriptor representation inside `ferrux-vfs`/`ferrux-procfs`.
- **`kernel/cgroup/`:**
  - Not yet wired into `ferrux-kernel` task fork/exec/exit paths or `ferrux-vfs` cgroupfs virtual files.
  - `nr_dying_descendants` remains `0` (synchronous removal on empty leaf).
  - No `cpu.weight` proportional scheduler share calculation or `memory.reclaim` active reclaim loop.

## Verification

- `cargo test -p ferrux-ns -p ferrux-cgroup`: **19 passed; 0 failed; 0 ignored**
  - `ferrux-ns` `tests/ns_it.rs`: 11 passed; 0 failed
  - `ferrux-cgroup` `tests/cgroup_it.rs`: 8 passed; 0 failed
- `cargo clippy -p ferrux-ns -p ferrux-cgroup --all-targets -- -D warnings`: **0 warnings / exit 0**
