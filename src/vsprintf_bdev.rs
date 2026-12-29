// SPDX-License-Identifier: GPL-2.0-only
//! `%pg` block-device name conversion for kernel `vsnprintf`.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_number, write_str};
use crate::ctype::isdigit;

pub(super) fn write_bdev(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    mut spec: Spec,
) -> Result<(), u8> {
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            return Ok(());
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            return Ok(());
        }
        Some(PrintfArg::Str(_)) => {}
        _ => return Err(b'g'),
    }
    let name = match args.get(*arg) {
        Some(PrintfArg::Str(name)) => cstr(name),
        _ => return Err(b'g'),
    };
    *arg += 1;
    let partno = match args.get(*arg) {
        Some(PrintfArg::Int(value)) => {
            *arg += 1;
            *value
        }
        _ => 0,
    };
    write_str(out, name, spec);
    if partno != 0 {
        if !name.is_empty() && isdigit(name[name.len() - 1]) {
            out.push(b'p');
        }
        spec.base = 10;
        write_number(out, partno as u64, spec);
    }
    Ok(())
}

fn cstr(name: &[u8]) -> &[u8] {
    let mut end = 0usize;
    while end < name.len() && name[end] != 0 {
        end += 1;
    }
    &name[..end]
}
