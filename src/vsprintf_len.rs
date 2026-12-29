// SPDX-License-Identifier: GPL-2.0-only
//! Integer length modifiers for kernel `vsnprintf`.

pub(super) fn take_length(fmt: &[u8], i: &mut usize) -> i32 {
    if *i >= fmt.len() {
        return 4;
    }
    match fmt[*i] {
        b'h' => {
            *i += 1;
            if *i < fmt.len() && fmt[*i] == b'h' {
                *i += 1;
                1
            } else {
                2
            }
        }
        b'H' => {
            *i += 1;
            1
        }
        b'l' => {
            *i += 1;
            if *i < fmt.len() && fmt[*i] == b'l' {
                *i += 1;
            }
            8
        }
        b'L' | b'z' | b't' => {
            *i += 1;
            8
        }
        _ => 4,
    }
}
