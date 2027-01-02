# ferrux-landlock

Deterministic `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Landlock LSM filesystem sandboxing model (`landlock(7)`).

## Implemented Semantics

- Validated `AccessFs` bitmask covering `EXECUTE`, `WRITE_FILE`, `READ_FILE`, `READ_DIR`, `REMOVE_DIR`, `REMOVE_FILE`, `MAKE_CHAR`, `MAKE_DIR`, `MAKE_REG`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_BLOCK`, `MAKE_SYM`, `REFER`, and `TRUNCATE`.
- Ruleset lifecycle: `create_ruleset`, `add_rule`, `restrict_self`, `restrict_self_checked`, `check_access`, and `ruleset_allows`.
- `PR_SET_NO_NEW_PRIVS` one-way latch (`no_new_privs()` / `set_no_new_privs()`): `restrict_self_checked` returns `LandlockError::Eperm` (`-1`) until latched.
- Bounded domain stacking where every active layer must permit any handled access bit.
- Structural invariant verification (`verify_invariants()`) and deterministic FNV-1a state digest (`hash_state()`).

## Verification

```sh
cargo test -p ferrux-landlock
cargo clippy -p ferrux-landlock --all-targets -- -D warnings
```
