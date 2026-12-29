// SPDX-License-Identifier: GPL-2.0-only
//! `%pfw`, `%pfwf`, and `%pfwP` firmware-node conversions for kernel `vsnprintf`.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_str};

pub(super) fn write_fwnode(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fmt: &[u8],
    i: &mut usize,
) -> Result<(), u8> {
    if *i >= fmt.len() || fmt[*i] != b'w' {
        skip_alnum(fmt, i);
        return write_checked(out, args, arg, spec, b"(%pf?)");
    }
    *i += 1;
    let name_only = *i < fmt.len() && fmt[*i] == b'P';
    if name_only || (*i < fmt.len() && fmt[*i] == b'f') {
        *i += 1;
    }
    skip_alnum(fmt, i);
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) | Some(PrintfArg::Int(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Str(path)) => {
            *arg += 1;
            let text = node_bytes(path, name_only);
            write_str(out, text, spec);
            Ok(())
        }
        _ => Err(b'f'),
    }
}

fn write_checked(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fallback: &[u8],
) -> Result<(), u8> {
    match args.get(*arg) {
        Some(PrintfArg::Ptr(_)) | Some(PrintfArg::Int(_)) | Some(PrintfArg::Str(_)) => {
            *arg += 1;
            write_str(out, fallback, spec);
            Ok(())
        }
        _ => Err(b'f'),
    }
}

fn node_bytes(path: &[u8], name_only: bool) -> &[u8] {
    let mut end = 0usize;
    while end < path.len() && path[end] != 0 {
        end += 1;
    }
    let path = &path[..end];
    if !name_only {
        return path;
    }
    match path.iter().rposition(|byte| *byte == b'/') {
        Some(at) if at + 1 < path.len() => &path[at + 1..],
        Some(_) => path,
        None => path,
    }
}

fn skip_alnum(fmt: &[u8], i: &mut usize) {
    while *i < fmt.len() && fmt[*i].is_ascii_alphanumeric() {
        *i += 1;
    }
}
