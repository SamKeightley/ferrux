# ferrux-cred

Deterministic `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Linux process credentials and 64-bit capability sets (`credentials(7)`, `capabilities(7)`).

## Implemented Semantics

- Real/effective/saved/filesystem UIDs and GIDs with bounded supplementary groups (`Cred<const MAX_GROUPS: usize = 32>`).
- All five Linux capability sets: `effective`, `permitted`, `inheritable`, `bounding`, and `ambient` (`CapSet`, `Caps`).
- `setresuid`, `setresgid`, `setgroups`, `capset` subset enforcement with automatic ambient pruning, `drop_bounding_cap` (`CAP_SETPCAP`), `raise_ambient_cap`, and `lower_ambient_cap`.
- `PR_SET_NO_NEW_PRIVS` one-way latch (`no_new_privs()` / `set_no_new_privs()`): suppresses `setuid`/`setgid` escalation on `execve_transition` and clamps post-exec `permitted` to the pre-exec `permitted` set.
- `execve_transition` handling for file capabilities (`FileCaps`), root/bounding rules, and ambient preservation vs clearing.
- Structural invariant verification (`verify_invariants()`) and deterministic FNV-1a state digest (`hash_state()`).

## Verification

```sh
cargo test -p ferrux-cred
cargo clippy -p ferrux-cred --all-targets -- -D warnings
```
