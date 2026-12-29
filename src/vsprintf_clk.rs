// SPDX-License-Identifier: GPL-2.0-only
//! `%pC` clock-name conversion for kernel `vsnprintf`.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_str};

pub(super) fn write_clk(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fmt: &[u8],
    i: &mut usize,
) -> Result<(), u8> {
    while *i < fmt.len() && fmt[*i].is_ascii_alphanumeric() {
        *i += 1;
    }
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Str(name)) => {
            *arg += 1;
            write_str(out, name, spec);
            Ok(())
        }
        _ => Err(b'C'),
    }
}
