// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic kernel diagnostics and tracing (`kmsg`, `perf_event`,
//! `ptrace`, and `sysctl`) for Ferrux (`no_std`, zero `unsafe`, zero heap
//! allocation).

#![no_std]
#![forbid(unsafe_code)]

pub mod kmsg;
pub mod perf;
pub mod ptrace;
pub mod sysctl;
