use super::*;

fn push(out: &mut [u8], at: &mut usize, bytes: &[u8]) {
    out[*at..*at + bytes.len()].copy_from_slice(bytes);
    *at += bytes.len();
}

fn hex8(value: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    let mut n = value;
    let mut i = 8;
    while i > 0 {
        i -= 1;
        let digit = (n & 0xf) as u8;
        out[i] = if digit < 10 {
            b'0' + digit
        } else {
            b'A' + (digit - 10)
        };
        n >>= 4;
    }
    out
}

fn append_member(out: &mut [u8], at: &mut usize, name: &[u8], mode: u32, body: &[u8]) {
    push(out, at, b"070701");
    push(out, at, &hex8(1));
    push(out, at, &hex8(mode));
    push(out, at, &hex8(0));
    push(out, at, &hex8(0));
    push(out, at, &hex8(1));
    push(out, at, &hex8(0));
    push(out, at, &hex8(body.len() as u32));
    push(out, at, &hex8(0));
    push(out, at, &hex8(0));
    push(out, at, &hex8(0));
    push(out, at, &hex8(0));
    push(out, at, &hex8((name.len() + 1) as u32));
    push(out, at, &hex8(0));
    push(out, at, name);
    push(out, at, &[0]);
    while !at.is_multiple_of(4) {
        push(out, at, &[0]);
    }
    push(out, at, body);
    while !at.is_multiple_of(4) {
        push(out, at, &[0]);
    }
}

fn archive() -> ([u8; 768], usize) {
    let mut out = [0u8; 768];
    let mut at = 0usize;
    append_member(&mut out, &mut at, b"kernel", 0o040755, b"");
    append_member(
        &mut out,
        &mut at,
        b"kernel/x86/microcode/GenuineIntel.bin",
        0o100644,
        b"intel-ucode",
    );
    append_member(
        &mut out,
        &mut at,
        b"kernel/x86/microcode/AuthenticAMD.bin",
        0o100644,
        b"amd-ucode",
    );
    append_member(
        &mut out,
        &mut at,
        b"kernel/x86/microcode/VeryLongMicrocodeName.bin",
        0o100644,
        b"long-ucode",
    );
    append_member(&mut out, &mut at, b"TRAILER!!!", 0, b"");
    (out, at)
}

fn name_bytes<'a>(found: &'a CpioData<'a>) -> &'a [u8] {
    let mut end = 0usize;
    while end < found.name.len() && found.name[end] != 0 {
        end += 1;
    }
    &found.name[..end]
}

#[test]
fn find_cpio_data_matches_directory_prefix_and_full_name() {
    let (buf, len) = archive();
    let found = find_cpio_data(b"kernel/x86/microcode/", &buf[..len], None);
    assert_eq!(found.data, Some(&b"intel-ucode"[..]));
    assert_eq!(name_bytes(&found), b"GenuineIntel.bin");

    let found = find_cpio_data(b"kernel/x86/microcode/AuthenticAMD.bin", &buf[..len], None);
    assert_eq!(found.data, Some(&b"amd-ucode"[..]));
    assert_eq!(name_bytes(&found), b"");

    let found = find_cpio_data(
        b"kernel/x86/microcode/VeryLongMicrocodeName.bin",
        &buf[..len],
        None,
    );
    assert_eq!(found.data, Some(&b"long-ucode"[..]));
    assert_eq!(name_bytes(&found), b"");
}

#[test]
fn find_cpio_data_iterates_with_nextoff_and_rejects_bad_archives() {
    let (buf, len) = archive();
    let mut next = 0i64;
    let first = find_cpio_data(b"kernel/x86/microcode/", &buf[..len], Some(&mut next));
    assert_eq!(first.data, Some(&b"intel-ucode"[..]));
    let mut pos = next as usize;
    let second = find_cpio_data(b"kernel/x86/microcode/", &buf[pos..len], Some(&mut next));
    assert_eq!(second.data, Some(&b"amd-ucode"[..]));
    assert_eq!(name_bytes(&second), b"AuthenticAMD.bin");
    pos += next as usize;

    let missing = find_cpio_data(b"no/such/", &buf[..len], None);
    assert_eq!(missing.data, None);

    let mut bad = [0u8; 768];
    bad[..len].copy_from_slice(&buf[..len]);
    bad[5] = b'0';
    assert_eq!(find_cpio_data(b"kernel/", &bad[..len], None).data, None);
    assert_eq!(find_cpio_data(b"kernel/", &buf[..40], None).data, None);

    let long = find_cpio_data(b"kernel/x86/microcode/", &buf[pos..len], None);
    assert_eq!(long.data, Some(&b"long-ucode"[..]));
    assert_eq!(name_bytes(&long), b"VeryLongMicrocode");
    assert_eq!(name_bytes(&long).len(), MAX_CPIO_FILE_NAME - 1);
}
