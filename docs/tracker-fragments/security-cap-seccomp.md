# Tracker Fragment: `security/capability.c` & `kernel/seccomp.c`

Branch: `feat/security-cap-seccomp` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
Owned paths: `crates/ferrux-cred/`, `crates/ferrux-seccomp/`, `crates/ferrux-sec/` (read-only verification), `docs/tracker-fragments/security-cap-seccomp.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `security/capability.c` (`cred`/caps) | `crates/ferrux-cred/src/lib.rs`, `crates/ferrux-cred/tests/cred_it.rs`, `crates/ferrux-cred/README.md` | Partial | **Partial** | Added one-way `PR_SET_NO_NEW_PRIVS` latch (`no_new_privs()` / `set_no_new_privs()`), enforced `no_new_privs` inside `execve_transition` (suppresses `setuid`/`setgid` escalation and clamps post-exec `permitted` to pre-exec `permitted`), included `no_new_privs` in `hash_state()`, and added `verify_invariants()` checking group bounds and `effective`/`ambient` subset rules. Added deterministic tests covering `no_new_privs` exec clamping, ambient clearing on `setuid`/file-cap exec, root bounding drops, and invariant failure detection. |
| `kernel/seccomp.c` (`seccomp-bpf`) | `crates/ferrux-seccomp/src/lib.rs`, `crates/ferrux-seccomp/tests/seccomp_it.rs`, `crates/ferrux-seccomp/README.md` | Partial | **Partial** | Added one-way `PR_SET_NO_NEW_PRIVS` latch (`no_new_privs()` / `set_no_new_privs()`), `push_filter_checked(filter, has_cap_sys_admin)` returning `SeccompError::NoNewPrivsRequired` when neither flag nor `CAP_SYS_ADMIN` is present, cumulative cross-filter instruction budget (`MAX_TOTAL_STACK_INSNS = 1024` / `total_instructions()`), fail-closed handling for inconsistent filter stacks (`SeccompError::InvalidStackState`), `evaluate_fail_closed()` mapping any error to `SeccompAction::KillProcess`, `verify_invariants()`, and deterministic FNV-1a `hash_state()`. Added deterministic tests for all new paths and unknown `SECCOMP_RET_*` fail-closed decoding. |

## Explicit Remaining Gaps

- **`security/capability.c`:**
  - `securebits` (`SECBIT_NOROOT`, `SECBIT_NO_SETUID_FIXUP`, `SECBIT_KEEP_CAPS`) are not yet modeled in `ferrux-cred`.
  - User-namespace-scoped capabilities (`ns_capable`) and `CAP_LAST_CAP` (40) strict range enforcement in `capset`/`from_bit` remain open.
  - Overlapping capability types exist in `crates/ferrux-sec` (`ProcessCaps`) and `crates/ferrux-cred` (`Cred`); unification and wiring into `ferrux-kernel`'s `sys_execve` remain open.
- **`kernel/seccomp.c`:**
  - `SECCOMP_FILTER_FLAG_TSYNC`, `SECCOMP_RET_USER_NOTIF`, and `BPF_LD | BPF_W | BPF_LEN` are not implemented.
  - Per-syscall dispatch wiring from `ferrux-kernel` into `ferrux-seccomp::SeccompStack::evaluate_fail_closed` is outside this crate's exclusive ownership.

## Verification

- `cargo test -p ferrux-cred -p ferrux-seccomp -p ferrux-sec`: **29 passed; 0 failed; 0 ignored**
  - `ferrux-cred` `tests/cred_it.rs`: 8 passed; 0 failed
  - `ferrux-seccomp` `tests/seccomp_it.rs`: 11 passed; 0 failed
  - `ferrux-sec` unit tests: 4 passed; 0 failed
  - `ferrux-sec` `tests/sec_it.rs`: 6 passed; 0 failed
- `cargo clippy -p ferrux-cred -p ferrux-seccomp -p ferrux-sec --all-targets -- -D warnings`: **0 warnings / exit 0**
- Remote push / Draft PR: **Not Run** (GitHub MCP Server connector is not available in this session; exported as `security-cap-seccomp.patch` on branch `feat/security-cap-seccomp`).
