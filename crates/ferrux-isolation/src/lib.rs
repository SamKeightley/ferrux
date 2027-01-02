// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic Linux process isolation primitives for Ferrux: namespaces,
//! cgroup v2 resource controllers, and POSIX resource limits (`rlimit`).

#![no_std]
#![forbid(unsafe_code)]

pub mod cgroup;
pub mod ns;
pub mod rlimit;
