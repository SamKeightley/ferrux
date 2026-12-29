// SPDX-License-Identifier: GPL-2.0-only
//! Plain pointer hashing and `%px` formatting for kernel `vsnprintf`.

use core::sync::atomic::Ordering;

use super::{PTR_KEY0, PTR_KEY1, PTR_WIDTH, SMALL, Spec, Writer, ZEROPAD, write_number};
use crate::siphash::{SiphashKey, siphash_1u64};

pub(crate) fn hash_pointer(ptr: u64) -> u64 {
    let key = SiphashKey::new(
        PTR_KEY0.load(Ordering::Relaxed),
        PTR_KEY1.load(Ordering::Relaxed),
    );
    siphash_1u64(ptr, &key) & 0xffff_ffff
}

pub(crate) fn write_pointer(out: &mut Writer<'_>, ptr: u64, mut spec: Spec) {
    spec.base = 16;
    spec.flags |= SMALL;
    if spec.width < 0 {
        spec.width = PTR_WIDTH;
        spec.flags |= ZEROPAD;
    }
    write_number(out, ptr, spec);
}
