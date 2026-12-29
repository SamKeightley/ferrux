// SPDX-License-Identifier: GPL-2.0-only
//! `%pK` restricted kernel-pointer conversion for kernel `vsnprintf`.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::{
    NO_HASH_POINTERS, PTR_WIDTH, Spec, Writer, hash_pointer, is_err_or_null, write_pointer,
    write_str,
};

static KPTR_RESTRICT: AtomicU32 = AtomicU32::new(0);
static KPTR_CAPABLE: AtomicBool = AtomicBool::new(false);
static IN_IRQ: AtomicBool = AtomicBool::new(false);

/// Linux `kptr_restrict`. `0` hashes like `%p`, `1` prints the raw pointer
/// only when the caller is capable, and `2` always prints zeros.
pub fn set_kptr_restrict(level: u32) {
    KPTR_RESTRICT.store(level, Ordering::Relaxed);
}

/// Whether the current caller may see raw `%pK` values under restrict `1`.
pub fn set_kptr_capable(capable: bool) {
    KPTR_CAPABLE.store(capable, Ordering::Relaxed);
}

/// Whether `%pK` is being formatted from hardirq, softirq, or NMI context.
pub fn set_in_irq(in_irq: bool) {
    IN_IRQ.store(in_irq, Ordering::Relaxed);
}

pub(super) fn write_kptr(out: &mut Writer<'_>, ptr: u64, mut spec: Spec) {
    match KPTR_RESTRICT.load(Ordering::Relaxed) {
        0 => write_default_pointer(out, ptr, spec),
        1 => {
            if IN_IRQ.load(Ordering::Relaxed) {
                if spec.width < 0 {
                    spec.width = PTR_WIDTH;
                }
                write_str(out, b"pK-error", spec);
                return;
            }
            if KPTR_CAPABLE.load(Ordering::Relaxed) {
                write_pointer(out, ptr, spec);
            } else {
                write_pointer(out, 0, spec);
            }
        }
        _ => write_pointer(out, 0, spec),
    }
}

fn write_default_pointer(out: &mut Writer<'_>, ptr: u64, spec: Spec) {
    if is_err_or_null(ptr) || NO_HASH_POINTERS.load(Ordering::Relaxed) {
        write_pointer(out, ptr, spec);
    } else {
        write_pointer(out, hash_pointer(ptr), spec);
    }
}
