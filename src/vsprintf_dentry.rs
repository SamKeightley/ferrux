// SPDX-License-Identifier: GPL-2.0-only
//! `%pd` and `%pD` dentry-name conversions for kernel `vsnprintf`.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_str};

pub(super) fn write_dentry(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    depth: usize,
) -> Result<(), u8> {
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
            let mut text = [0u8; 256];
            let len = format_dentry(path, depth, &mut text);
            write_str(out, &text[..len], spec);
            Ok(())
        }
        _ => Err(b'd'),
    }
}

fn format_dentry(path: &[u8], depth: usize, out: &mut [u8]) -> usize {
    let mut end = 0usize;
    while end < path.len() && path[end] != 0 {
        end += 1;
    }
    let path = &path[..end];
    if path.is_empty() {
        return 0;
    }
    let mut count = 1usize;
    for byte in path {
        if *byte == b'/' {
            count += 1;
        }
    }
    let take = depth.min(count);
    let skip = count - take;
    let omit_root = skip == 0 && take > 1;
    let mut at = 0usize;
    let mut comp = 0usize;
    let mut i = 0usize;
    while i < path.len() && comp < skip {
        if path[i] == b'/' {
            comp += 1;
        }
        i += 1;
    }
    let mut first = true;
    while comp < count {
        if !first && at < out.len() {
            out[at] = b'/';
            at += 1;
        }
        first = false;
        let hide = omit_root && comp == 0;
        while i < path.len() && path[i] != b'/' {
            if !hide && at < out.len() {
                out[at] = path[i];
                at += 1;
            }
            i += 1;
        }
        if i < path.len() && path[i] == b'/' {
            i += 1;
        }
        comp += 1;
    }
    at
}
