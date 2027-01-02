// SPDX-License-Identifier: GPL-2.0-only
//! Consolidated media and input subsystem primitives for Ferrux (`drm`, `evdev`, `fb`, `hid`).

#![no_std]
#![forbid(unsafe_code)]

pub mod drm;
pub mod evdev;
pub mod fb;
pub mod hid;
