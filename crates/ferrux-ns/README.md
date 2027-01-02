# `ferrux-ns`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, fixed-capacity model of the Linux namespaces subsystem (`kernel/nsproxy.c`, `kernel/user_namespace.c`).

## Features

- All eight Linux namespace kinds (`NsKind`): `Mount`, `Uts`, `Ipc`, `User`, `Pid`, `Net`, `Cgroup`, and `Time`.
- Fixed-capacity `NamespaceTable` with atomic `clone_set`, `unshare`, `unshare_checked`, `setns`, and `setns_checked` transitions.
- Linux `unshare`/`setns` validation:
  - Unknown `CLONE_NEW*` flag rejection (`Errno::Einval`).
  - Multi-threaded `CLONE_NEWUSER` rejection in `unshare_checked` and `setns_checked` (`threaded == true` -> `Errno::Einval`).
  - Ancestry check (`is_ancestor_or_self`) rejecting re-entry into a strict ancestor user namespace.
  - Nesting depth limit (`MAX_NS_DEPTH`) and slot capacity rollback atomicity.
- Process exit refcount cleanup via `release_set` and `exit_task` (returning the count of reclaimed slots).
- User namespace UID/GID `IdMap` with overlap detection, overflow checks, one-shot write semantics, forward/reverse lookup, and recursive `map_uid_hierarchical` / `map_gid_hierarchical` translation to the root user namespace.
- Structural invariant verification (`verify_invariants`), including `parent` kind/depth consistency and `user_ns` ownership, plus deterministic 64-bit FNV-1a state hashing (`hash_state`).

## Verification

```bash
cargo test -p ferrux-ns
cargo clippy -p ferrux-ns --all-targets -- -D warnings
```
