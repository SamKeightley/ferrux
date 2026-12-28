# Architecture Overview — rlinux-nrp

> Keep this document concise and high-signal so any engineer or coding agent can understand the system in one read. Update it when boundaries or data flows change.

## System Summary

`rlinux-nrp` is a native Rust rewrite of the Linux kernel. The crate is `#![no_std]`, forbids `unsafe`, and takes zero crates.io dependencies. Linux C and in-tree Rust-for-Linux code are semantic oracles only.

Slice 1 ports errno, 64-bit bit helpers, and bitmaps. Slice 2 adds index-linked lists, red-black trees, and cpumasks.

## Components & Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| Errno table | [`src/errno.rs`](../src/errno.rs) | Generic uapi codes 1–134, aliases, and kernel-internal codes 512–531 |
| Bit helpers | [`src/bits.rs`](../src/bits.rs) | `BITS_PER_LONG = 64`, `BIT`, `GENMASK`, first/last word masks |
| Bitmap / find-bit | [`src/bitmap.rs`](../src/bitmap.rs) | Linux `lib/bitmap.c` and `lib/find_bit.c` core ops on `&[u64]` |
| List heads | [`src/list.rs`](../src/list.rs) | Linux `list_head` add/del/splice/rotate on arena indices |
| Red-black tree | [`src/rbtree.rs`](../src/rbtree.rs) | Linux `lib/rbtree.c` insert/erase with keyed lookup |
| Cpumask | [`src/cpumask.rs`](../src/cpumask.rs) | Linux `cpumask_*` ops over the bitmap core |

## Key Invariants & Contracts

1. Keep root AGENTS.md under 100 lines.
2. Run Single -> Affected -> Full verification before completion.
3. `unsafe_code` stays forbidden; no crates.io dependencies.
4. Bitmap comparisons ignore unused bits past `nbits` in the last word.
5. Short bitmap slices fail with `Errno::EINVAL` instead of reading past the buffer.
6. List and rbtree links are arena indices; nodes cannot be double-linked.

## External Integrations & Data Stores

- Semantic oracle: local Linux 7.4.0 tree at `D:\-dev\_mega-bench-tmp\linux`. Not vendored.

## Decision History

Significant architectural choices are recorded in [`docs/decisions/`](./decisions/0000-template.md).
