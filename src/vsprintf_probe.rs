// SPDX-License-Identifier: GPL-2.0-only
//! `%pus` and `%pks` probed-string conversions for kernel `vsnprintf`.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_str};

pub(super) fn write_probe(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fmt: &[u8],
    i: &mut usize,
) -> Result<(), u8> {
    if *i >= fmt.len() || fmt[*i] != b's' {
        skip_alnum(fmt, i);
        write_einval(out, spec);
        consume_arg(args, arg)?;
        return Ok(());
    }
    *i += 1;
    skip_alnum(fmt, i);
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
        Some(PrintfArg::Str(text)) => {
            *arg += 1;
            write_str(out, text, spec);
            Ok(())
        }
        _ => Err(b'p'),
    }
}

fn write_einval(out: &mut Writer<'_>, mut spec: Spec) {
    if spec.precision < 0 {
        spec.precision = 16;
    }
    write_str(out, b"(einval)", spec);
}

fn consume_arg(args: &[PrintfArg<'_>], arg: &mut usize) -> Result<(), u8> {
    match args.get(*arg) {
        Some(PrintfArg::Ptr(_)) | Some(PrintfArg::Int(_)) | Some(PrintfArg::Str(_)) => {
            *arg += 1;
            Ok(())
        }
        _ => Err(b'p'),
    }
}

fn skip_alnum(fmt: &[u8], i: &mut usize) {
    while *i < fmt.len() && fmt[*i].is_ascii_alphanumeric() {
        *i += 1;
    }
}
