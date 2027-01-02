# ferrux-keyring

Deterministic `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Linux kernel keyring subsystem (`security/keys/`).

## Implemented Semantics

- Key types `KeyType::User` (`"user"`) and `KeyType::Keyring` (`"keyring"`) with monotonic `KeySerial` IDs.
- Linux-compatible `KeyPerm` bitmask (`possessor`, `user`, `group`, `other` for `View`, `Read`, `Write`, `Search`, `Link`, `SetAttr`).
- Optional expiration via `LogicalTick`, revocation (`EKEYREVOKED`), invalidation with recursive unlink cleanup, and bounded nested `request_key` search (`MAX_SEARCH_DEPTH = 8`).
- Deterministic FNV-1a state hashing (`KeyringTable::hash_state()`).

## Verification

```sh
cargo test -p ferrux-keyring
cargo clippy -p ferrux-keyring --all-targets -- -D warnings
```
