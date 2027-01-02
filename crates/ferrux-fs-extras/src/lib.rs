// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic filesystem extras (advisory file locks, extended attributes,
//! disk quotas, `inotify`, and `fanotify`) for Ferrux (`no_std`, zero `unsafe`,
//! zero heap allocation).

#![no_std]
#![forbid(unsafe_code)]

pub mod fanotify;
pub mod flock;
pub mod inotify;
pub mod quota;
pub mod xattr;
