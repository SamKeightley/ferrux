# rlinux-nrp

> Native `#![no_std]` `#![forbid(unsafe_code)]` zero-dependency Rust port of the Linux kernel. Rewrite semantics; do not bind to or vendor the C tree.

- **Stack:** Rust 2024 (`rlinux` crate, zero crates.io deps, `unsafe_code = forbid`), Linux 7.4 semantics as the oracle.
- **Single Source of Truth:** This file and `.agents/` govern all coding agents. Check `.agents/handoff.md` (if present) and any local `AGENTS.md` in subdirectories you touch.

## Commands

| Task | Command |
| :--- | :--- |
| Install | `cargo fetch` |
| Dev | `cargo test --workspace` |
| Single Test | `cargo test <test_name> -- --nocapture` |
| Affected / Package Test | `cargo test --workspace` |
| Full Test | `cargo test --workspace` |
| Lint / Format | `cargo fmt --all -- --check` · `cargo clippy --workspace --all-targets -- -D warnings` |
| Typecheck | `cargo check --workspace` |
| Build | `cargo build --workspace` |

## Boundaries

| Policy | Scope |
| :--- | :--- |
| **Do freely** | Read code, trace callers/graphs, run local tests/linters/builds, make focused edits on a feature branch, and execute approved plans continuously to completion without pausing between subtasks (recording reversible `[ASSUMPTION]` defaults for optional user override instead of stalling). |
| **Ask first** | *(Unless already covered by an approved plan)* Add/upgrade dependencies, alter public APIs, rename/delete shared modules, change CI/infra, edit `AGENTS.md` or `.agents/`, merge PRs, or do broad refactors. |
| **Never do** | Push directly to `main`, pass `--no-verify`, force-push shared branches, commit secrets/env files, add crates.io dependencies, introduce `unsafe`, weaken checks/characterization tests, imitate quarantined legacy code, or guess past 2 failed bug hypotheses. |

## Task-Tier Routing

| Tier | Scope | Required Rigor |
| :--- | :--- | :--- |
| **Tier 1** | Localized fix / 1–2 files | Edit directly, run single test + lint, atomic commit, report concisely. No ceremony. |
| **Tier 2** | Multi-file feature or refactor | Use `plan-and-verify`. `sync-docs` if the public surface changed. Orchestrate only when opted in and shards are disjoint. |
| **Tier 3** | ABI, syscall numbers, `uapi` layouts, architecture | Explicit approval, `spec-feature`/`threat-model`, full suite, Draft PR, ADR (`record-decision`). |

## Canonical Examples vs. Legacy Quarantine

| Pattern | Canonical Reference (Mirror This) |
| :--- | :--- |
| Linux errno table and aliases | [`src/errno.rs`](./src/errno.rs) |
| 64-bit `BIT` / `GENMASK` / last-word masks | [`src/bits.rs`](./src/bits.rs) |
| Bitmap ops with last-word don't-care bits | [`src/bitmap.rs`](./src/bitmap.rs) |
| Index-linked `list_head` operations | [`src/list.rs`](./src/list.rs) |
| Arena red-black tree insert/erase | [`src/rbtree.rs`](./src/rbtree.rs) |
| Cpumask over the bitmap core | [`src/cpumask.rs`](./src/cpumask.rs) |
| Hash-list `hlist` operations | [`src/hlist.rs`](./src/hlist.rs) |
| XArray 64-slot radix map | [`src/xarray.rs`](./src/xarray.rs) |
| Newest-first `llist` operations | [`src/llist.rs`](./src/llist.rs) |
| Linux heapsort `sort` / `sort_r` | [`src/sort.rs`](./src/sort.rs) |
| IDR allocator on XArray | [`src/idr.rs`](./src/idr.rs) |
| Maple-tree range store/load/erase/alloc | [`src/maple.rs`](./src/maple.rs) |
| IDA bitmap allocator | [`src/ida.rs`](./src/ida.rs) |
| String, cmdline, kstrtox, hex, UUID | [`src/string.rs`](./src/string.rs) · [`src/cmdline.rs`](./src/cmdline.rs) · [`src/kstrtox.rs`](./src/kstrtox.rs) · [`src/hex.rs`](./src/hex.rs) · [`src/uuid.rs`](./src/uuid.rs) |

- **Legacy Quarantine (Do Not Imitate):** Linux C sources and in-tree Rust-for-Linux bindings. Use them as a semantic oracle only; do not copy `unsafe` FFI, `unsigned long *` APIs, or vendored C.

## Known Landmines & Non-Obvious Rules

- **64-bit words:** This port sets `BITS_PER_LONG = 64` to match x86_64/arm64 Linux `unsigned long`. Do not silently switch to 32-bit words.
- **Last-word don't-care bits:** Unused bits past `nbits` in the final word must not affect `weight`, `equal`, `empty`, `full`, `intersects`, or `subset`.
- **Safe buffer checks:** C bitmap helpers assume the caller allocated `BITS_TO_LONGS(nbits)` words. Rust APIs return `Errno::EINVAL` when the slice is short. `bitmap_parselist` zeros first; `bitmap_parse` reads 32-bit hex chunks.
- **Reference tree:** Local oracle is `D:\-dev\_mega-bench-tmp\linux` (Linux 7.4.0). Do not vendor it into this repo.
- **Index links:** `list_head`, `hlist`, and `rb_node` use arena indices instead of pointers so `forbid(unsafe_code)` holds. Do not reintroduce raw links.
- **XArray nodes:** Default `XA_CHUNK_SHIFT` is 6 (64 slots). Exhausting the caller arena returns `ENOMEM`.
- **llist order:** `llist_add` pushes; deleted chains run newest to oldest. Reverse with `llist_reverse_order` when oldest-first is required.
- **sort contract:** Comparators return negative/zero/positive like Linux `cmp_int`. The heapsort is not stable.
- **IDR ranges:** `idr_alloc` `end` is exclusive; `end == 0` means `INT_MAX`. Full ranges return `ENOSPC`. `xa_alloc` returns `EBUSY`.
- **Maple ranges:** `last` is inclusive. `mtree_erase` removes the whole range containing the index. Overlapping `store_range` splits remainders. Insert into an occupied range returns `EEXIST`.
- **Maple gaps:** `alloc_range` takes the lowest fitting gap; `alloc_rrange` takes the highest. No gap returns `EBUSY`. `size == 0` or `min > max` returns `EINVAL`.
- **Maple cyclic:** `alloc_cyclic` searches from `*next` for one free index, then wraps to `range_lo`. Success reports whether the search wrapped.
- **Maple walk:** `find` returns the entry at or after `*index` and advances `*index` past that range. `next`/`prev` skip the range containing the start index.
- **Maple destroy/dup:** `destroy` clears the arena. `dup` needs an empty destination; a short arena returns `ENOMEM` and leaves it empty.
- **IDA ranges:** `ida_alloc_range` `min`/`max` are inclusive. `max > INT_MAX` clamps to `INT_MAX`. No free ID returns `ENOSPC`.
- **C strings:** Slice helpers stop at the first NUL or the slice end. `sized_strscpy` returns `E2BIG` when truncated. Short copy buffers return `EINVAL`.
- **Whitespace:** Linux `isspace` is tab–CR, space, and `0xA0`. `strim` writes a NUL over the first trailing space.
- **sysfs_streq:** Strings match if they are equal, or if one has exactly one trailing newline.
- **String match/copy:** `match_string` / `sysfs_match_string` stop at `None` and return `EINVAL` on a miss. `kbasename` is the index after the last `/`. `strreplace` stops at NUL. `memcpy_and_pad` pads leftover `dest` bytes.
- **Cmdline parse:** `memparse` applies a size suffix. `get_option` returns 0/1/2/3. `get_options` stores the count in `ints[0]`. `parse_option_str` matches a whole token. `next_arg` splits `param[=value]`. Integer `kstrto*` rejects junk; `kstrtobool` matches a prefix; `kstrto*dec64` scales. Hex groups 2/4/8 are little-endian.

## On-Demand Context Hub

- **Rules & Skills Catalog:** [`.agents/INDEX.md`](./.agents/INDEX.md) *(skills under `.agents/skills/` are auto-discovered natively; read `INDEX.md` for all installed core, stack, and domain packs)*
- **Project Docs:** [`docs/architecture.md`](./docs/architecture.md) · [`docs/assurance-ledger.md`](./docs/assurance-ledger.md) · [`docs/decisions/`](./docs/decisions/0000-template.md) · [`.github/pull_request_template.md`](./.github/pull_request_template.md)
