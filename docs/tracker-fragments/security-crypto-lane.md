# Tracker Fragment: Security & Crypto Lane (Agent 4/10)

Base: `main` at `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`

## Lane Status Summary

| Linux Path | Ferrux Path(s) | Status | PR / Branch | Verification |
| :--- | :--- | :--- | :--- | :--- |
| `security/commoncap.c`, `security/capability.c` | `crates/ferrux-cred/` | **Partial** | PR #218 (`feat/security-cap-seccomp`, `ab930bf7f9d1e899cc1e518c733c32e7e36692ff`) | `cargo test`: 8/8 passed; `clippy -D warnings`: 0 warnings |
| `kernel/seccomp.c` | `crates/ferrux-seccomp/` | **Partial** | PR #218 (`feat/security-cap-seccomp`, `ab930bf7f9d1e899cc1e518c733c32e7e36692ff`) | `cargo test`: 11/11 passed; `clippy -D warnings`: 0 warnings |
| `security/landlock/` | `crates/ferrux-landlock/` | **Partial** | PR #222 (`feat/security-landlock-nnp`, `75a6887bff76b1ac8408da03ae1dd2c0bdf4ba66`) | `cargo test`: 5/5 passed; `clippy -D warnings`: 0 warnings |
| `security/keys/` | `crates/ferrux-keyring/` | **Partial** | `feat/security-crypto-lane-docs` (README added) | `cargo test`: 4/4 passed; `clippy -D warnings`: 0 warnings |
| `crypto/`, `drivers/char/random.c` | `crates/ferrux-csprng/` (plus root `src/sha256.rs`, `src/aes*.rs`, `src/crc32.rs`, `src/xxhash.rs`) | **Partial** (`lib/crypto/` Completed in root crate) | `feat/security-crypto-lane-docs` (README added) | `cargo test`: 11/11 passed; `clippy -D warnings`: 0 warnings |
| `kernel/audit.c` | `crates/ferrux-audit/` | **Partial** | `feat/security-crypto-lane-docs` (README added) | `cargo test`: 4/4 passed; `clippy -D warnings`: 0 warnings |
| `drivers/char/tpm/` | `crates/ferrux-tpm/` | **Partial** | `feat/security-crypto-lane-docs` (README added) | `cargo test`: 4/4 passed; `clippy -D warnings`: 0 warnings |
| `security/` (LSM / caps / seccomp) | `crates/ferrux-sec/` | **Partial** | Verified read-only on `main` | `cargo test`: 10/10 passed; `clippy -D warnings`: 0 warnings |
| `security/selinux/` | None on `main` | **Not Started** | No dedicated `ferrux-selinux` crate exists at `4a23fd24` | N/A |
| `security/apparmor/` | None on `main` | **Not Started** | No dedicated `ferrux-apparmor` crate exists at `4a23fd24` | N/A |

## Explicit Remaining Gaps

- `security/selinux/` and `security/apparmor/` have no dedicated crates on `main` (`4a23fd24`).
- `crates/ferrux-tpm-eventlog` exists in `crates/` but is not listed in root `Cargo.toml` workspace members (root `Cargo.toml` intentionally left untouched to avoid sibling merge conflicts).
- Syscall wiring into `ferrux-kernel` remains open across all security/crypto crates.
