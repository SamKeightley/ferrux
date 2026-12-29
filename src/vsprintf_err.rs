// SPDX-License-Identifier: GPL-2.0-only
//! `%pe` error-pointer conversion for kernel `vsnprintf`.

use core::sync::atomic::Ordering;

use super::{
    MAX_ERRNO, NO_HASH_POINTERS, SIGN, Spec, Writer, hash_pointer, write_number, write_pointer,
    write_str,
};

pub(super) fn write_err_ptr(out: &mut Writer<'_>, ptr: u64, mut spec: Spec) {
    if ptr <= u64::MAX - MAX_ERRNO {
        if ptr == 0 || NO_HASH_POINTERS.load(Ordering::Relaxed) {
            write_pointer(out, ptr, spec);
        } else {
            write_pointer(out, hash_pointer(ptr), spec);
        }
        return;
    }
    let err = ptr as i64;
    let code = err.unsigned_abs() as u32;
    if let Some(errno) = crate::errno::Errno::from_code(code) {
        let name = errno.name().as_bytes();
        let mut text = [0u8; 24];
        text[0] = b'-';
        let len = name.len().min(23);
        text[1..1 + len].copy_from_slice(&name[..len]);
        write_str(out, &text[..1 + len], spec);
        return;
    }
    spec.flags |= SIGN;
    spec.base = 10;
    write_number(out, err as u64, spec);
}
