// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic System V IPC (shared memory, message queues, semaphores) and
//! POSIX message queues for Ferrux (`no_std`, zero `unsafe`, zero heap
//! allocation).

#![no_std]
#![forbid(unsafe_code)]

pub mod mqueue;
pub mod msg;
pub mod sem;
pub mod shm;
