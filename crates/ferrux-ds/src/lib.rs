// SPDX-License-Identifier: GPL-2.0-only
//! Layer 1a bounded, `#![no_std]`, `#![forbid(unsafe_code)]` deterministic containers
//! and bounds-checked binary wire cursors.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod bytes;
pub mod cursor;
pub mod map;
pub mod ring;
pub mod vec;

pub use bytes::{FixedBytes, FixedStr};
pub use cursor::{ByteReader, ByteWriter};
pub use ferrux_types::{Arena, GenId};
pub use map::FixedMap;
pub use ring::{ByteRing, FullPolicy, RingBuf};
pub use vec::{FixedVec, InlineVec};
