# Tracker Fragment: `security/landlock/`

Branch: `feat/security-landlock-nnp` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
Owned paths: `crates/ferrux-landlock/`, `docs/tracker-fragments/security-landlock.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `security/landlock/` | `crates/ferrux-landlock/src/lib.rs`, `crates/ferrux-landlock/tests/landlock_it.rs`, `crates/ferrux-landlock/README.md` | Partial | **Partial** | Added `LandlockError::Eperm` (`-1`), one-way `PR_SET_NO_NEW_PRIVS` latch (`no_new_privs()` / `set_no_new_privs()`), `restrict_self_checked()` enforcing `no_new_privs` before pushing a domain layer, `verify_invariants()` validating ruleset/layer counts and `allowed_access ⊆ handled_access_fs`, and `no_new_privs` coverage in `hash_state()`. Added deterministic test and crate `README.md`. |

## Explicit Remaining Gaps

- Network access rights (`LANDLOCK_ACCESS_NET_BIND_TCP`, `LANDLOCK_ACCESS_NET_CONNECT_TCP`) and IOCTL device rights are not yet modeled.
- Not yet wired into `ferrux-kernel` syscall dispatch (`landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`).

## Verification

- `cargo test -p ferrux-landlock`: **5 passed; 0 failed; 0 ignored**
- `cargo clippy -p ferrux-landlock --all-targets -- -D warnings`: **0 warnings / exit 0**
