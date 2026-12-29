// SPDX-License-Identifier: GPL-2.0-only
//! `%pV` recursive `va_format` and `%pA` nested-format conversions.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, vsnprintf, write_str};

pub(super) fn write_va(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
) -> Result<(), u8> {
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
        Some(PrintfArg::Nested { fmt, args: nested }) => {
            *arg += 1;
            write_nested(out, fmt, nested)
        }
        _ => Err(b'V'),
    }
}

pub(super) fn write_args(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
) -> Result<(), u8> {
    match args.get(*arg) {
        Some(PrintfArg::Nested { fmt, args: nested }) => {
            *arg += 1;
            write_nested(out, fmt, nested)
        }
        _ => Err(b'A'),
    }
}

fn write_nested(out: &mut Writer<'_>, fmt: &[u8], args: &[PrintfArg<'_>]) -> Result<(), u8> {
    let start = out.written;
    let n = if start < out.buf.len() {
        vsnprintf(&mut out.buf[start..], fmt, args)?
    } else {
        vsnprintf(&mut [], fmt, args)?
    };
    out.written = start.saturating_add(n);
    Ok(())
}
