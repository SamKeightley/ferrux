# Assurance Ledger — rlinux-nrp

> Finite coverage record for bounded, convergent security and fault audits (`convergent-audit`). Keep this file concise: agents skip `Accepted Risk` entries and unchanged `Verified` surfaces instead of re-auditing from scratch.

## Threat Model & Severity Floor

- **Trust Boundaries:** Future syscall/`uapi` inputs will be untrusted. Slice 1 APIs take in-memory bitmaps and integer codes; short slices and unknown errno values fail closed.
- **Out of Scope / Attacker Assumptions:** Hardware, boot, and userspace ABI compatibility are out of scope until those slices land.
- **Release Gate:** `0 open Blocker / High findings`, deterministic gates green, convergence delta `= 0`.

## Attack-Surface & Invariant Coverage Matrix

| Surface / Invariant | Location | Lane | Status | Verified Commit | Notes / Proof |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Last-word don't-care bits ignored | `src/bitmap.rs` | Correctness | Pending | — | Host tests vs Linux `BITMAP_LAST_WORD_MASK` |
| Short bitmap slice rejected | `src/bitmap.rs` | Safety | Pending | — | Returns `Errno::EINVAL` |
| `unsafe` forbidden | crate lints | Safety | Pending | — | `unsafe_code = forbid` |
| Zero crates.io deps | `Cargo.toml` | Supply chain | Pending | — | Empty `[dependencies]` |

> Allowed statuses: `Pending` · `Verified (Tool + Test)` · `Verified (Audit + Retraction)` · `Accepted Risk` · `Open Finding`

## Accepted Risks (Do Not Re-Report Unless Assumptions Change)

| ID | Risk Summary | Rationale / Compensating Control | Approved By & Date |
| :--- | :--- | :--- | :--- |
| _None yet_ | — | — | — |

## Audit Sign-Off History

| Date | Commit | Scope | Deterministic Gate | Confirmed Blocker/High | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `<YYYY-MM-DD>` | `<sha>` | Initial setup | Pending | — | Pending |
