// SPDX-License-Identifier: GPL-2.0-only
//! Native no-unsafe, zero-dependency Rust port of Linux kernel primitives.
//!
//! Slice 1 covers generic and kernel-internal errno values, 64-bit bit helpers,
//! and bitmap / find-bit operations that match Linux last-word don't-care rules.

#![no_std]
#![forbid(unsafe_code)]

pub mod bitmap;
pub mod bits;
pub mod errno;

pub use bitmap::Bitmap;
pub use bits::{BITS_PER_BYTE, BITS_PER_LONG, Word};
pub use errno::Errno;
