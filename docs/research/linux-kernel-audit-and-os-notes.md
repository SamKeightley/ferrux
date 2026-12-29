# Linux Kernel Audit & OS Architecture Notes

**Source:** Consolidated from the *OS Creation* Gemini Notebook (Linux Kernel Audit chat, 2026-12-28) and [torvalds/linux](https://github.com/torvalds/linux) reference.

## 1. Core Strengths & Escape Hatches of Linux

- **Strengths:** Monolithic fast paths (no IPC round-trips), lockless RCU read-mostly scalability, verified extensibility (`eBPF`, `io_uring`), and unmatched hardware quirk/errata coverage in `drivers/` and `arch/`.
- **Key Escape Hatches to Audit:** Compare synchronous VFS vs. `io_uring`; EEVDF vs. `sched_ext`; classic `sk_buff` vs. XDP/AF_XDP; 4 KiB `struct page` vs. variable-sized folios & MGLRU; and C-to-Rust glue in `rust/kernel/`.

## 2. First-Principles OS Frontier Theories

- **Exokernel / Control-Data Separation:** Kernel securely multiplexes raw hardware slices (DMA queues, NVMe namespaces, NIC rings, frames); specialized user-space LibOSes own policy (POSIX/Linux compat, AI/data bypass, hard real-time, capability desktop).
- **Formal Verification & Capabilities:** Automated Rust verifiers (Verus/Kani) + object-capability tokens; CHERI 128-bit hardware capabilities where available.
- **Heterogeneous Dataflow Scheduling:** Replace sequential-thread-centric scheduling with compute/memory DAGs across CPU, GPU, NPU, and DMA engines.
- **Extent-First Memory & Universal Ring Protocol (URP):** Power-of-two variable extents (2 MB / 1 GB default) with explicit memory tiers (HBM, DRAM, CXL) and affine zero-copy `MemSlice` ownership tokens.

## 3. Clean-Room Hardware & Quirk Extraction Pipeline

1. Parse declarative hardware schemas first (`Documentation/devicetree/bindings/`, ACPI, PCI IDs, SVD maps).
2. Mine initialization state machines and silicon errata via AST / Coccinelle patterns into neutral YAML specs (`vault/hardware-specs/*.yaml`) — no GPL C code copied.
3. Generate fresh Safe Rust Framekernel drivers strictly from datasheets + neutral interface specs.

## 4. Reference Systems Corpus

- **Memory-Safe / Framekernels:** Asterinas (OSTD), Theseus OS, RedLeaf, Hubris, Tock OS.
- **Verified & Capability Kernels:** seL4 + LionsOS, KeyKOS/EROS/CapROS, CHERI/CheriBSD.
- **Scale-Out & Bypass:** Barrelfish, Demikernel, IX/Arrakis, DBOS, Fuchsia/Zircon (Starnix).
