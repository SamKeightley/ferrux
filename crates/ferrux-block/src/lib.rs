// SPDX-License-Identifier: GPL-2.0-only
//! Consolidated block subsystem primitives for Ferrux (`dm`, `ioprio`, `loopdev`, `nvme`).

#![no_std]
#![forbid(unsafe_code)]

pub mod dm;
pub mod ioprio;
pub mod loopdev;
pub mod nvme;
