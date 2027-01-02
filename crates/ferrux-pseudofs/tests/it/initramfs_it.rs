// SPDX-License-Identifier: GPL-2.0-only

use ferrux_pseudofs::initramfs::{
    CPIO_NEWC_MAGIC, CPIO_TRAILER_NAME, CpioArchive, EntryKind, InitramfsError, S_IFCHR, S_IFDIR,
    S_IFLNK, S_IFREG, validate_path,
};
use ferrux_types::{Errno, Gid, Uid};

#[derive(Default)]
struct EntrySpec<'a> {
    ino: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime: u32,
    devmajor: u32,
    devminor: u32,
    rdevmajor: u32,
    rdevminor: u32,
    name: &'a [u8],
    data: &'a [u8],
    nul_terminate: bool,
    custom_magic: Option<&'a [u8; 6]>,
    custom_filesize: Option<u32>,
    custom_namesize: Option<u32>,
}

fn push_hex_u32(out: &mut Vec<u8>, value: u32) {
    let encoded = format!("{value:08x}");
    out.extend_from_slice(encoded.as_bytes());
}

fn push_align4(out: &mut Vec<u8>) {
    let rem = out.len() & 3;
    if rem != 0 {
        let pad = 4usize.saturating_sub(rem);
        out.resize(out.len().saturating_add(pad), 0);
    }
}

fn push_entry(out: &mut Vec<u8>, spec: &EntrySpec<'_>) {
    let start = out.len();
    let magic = spec.custom_magic.unwrap_or(CPIO_NEWC_MAGIC);
    out.extend_from_slice(magic);

    let namesize = spec.custom_namesize.unwrap_or_else(|| {
        let base = spec.name.len();
        let total = if spec.nul_terminate {
            base.saturating_add(1)
        } else {
            base
        };
        u32::try_from(total).unwrap_or(0)
    });
    let filesize = spec
        .custom_filesize
        .unwrap_or_else(|| u32::try_from(spec.data.len()).unwrap_or(0));

    push_hex_u32(out, spec.ino);
    push_hex_u32(out, spec.mode);
    push_hex_u32(out, spec.uid);
    push_hex_u32(out, spec.gid);
    push_hex_u32(out, spec.nlink);
    push_hex_u32(out, spec.mtime);
    push_hex_u32(out, filesize);
    push_hex_u32(out, spec.devmajor);
    push_hex_u32(out, spec.devminor);
    push_hex_u32(out, spec.rdevmajor);
    push_hex_u32(out, spec.rdevminor);
    push_hex_u32(out, namesize);
    push_hex_u32(out, 0);

    out.extend_from_slice(spec.name);
    if spec.nul_terminate {
        out.push(0);
    }

    let after_name = out.len().saturating_sub(start);
    let name_rem = after_name & 3;
    if name_rem != 0 {
        let pad = 4usize.saturating_sub(name_rem);
        out.resize(out.len().saturating_add(pad), 0);
    }

    out.extend_from_slice(spec.data);
    push_align4(out);
}

fn push_trailer(out: &mut Vec<u8>) {
    push_entry(
        out,
        &EntrySpec {
            name: CPIO_TRAILER_NAME.as_bytes(),
            nul_terminate: true,
            nlink: 1,
            ..EntrySpec::default()
        },
    );
}

fn build_sample_archive(file_data: &[u8], mtime: u32, mode_perm: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    push_entry(
        &mut buf,
        &EntrySpec {
            ino: 1,
            mode: S_IFDIR | 0o755,
            uid: 0,
            gid: 0,
            nlink: 2,
            mtime,
            name: b"bin",
            nul_terminate: true,
            ..EntrySpec::default()
        },
    );
    push_entry(
        &mut buf,
        &EntrySpec {
            ino: 2,
            mode: S_IFREG | mode_perm,
            uid: 1000,
            gid: 1001,
            nlink: 1,
            mtime,
            devmajor: 8,
            devminor: 1,
            name: b"bin/init",
            data: file_data,
            nul_terminate: true,
            ..EntrySpec::default()
        },
    );
    push_entry(
        &mut buf,
        &EntrySpec {
            ino: 3,
            mode: S_IFLNK | 0o777,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime,
            name: b"sbin/init",
            data: b"../bin/init",
            nul_terminate: true,
            ..EntrySpec::default()
        },
    );
    push_entry(
        &mut buf,
        &EntrySpec {
            ino: 4,
            mode: S_IFCHR | 0o600,
            uid: 0,
            gid: 5,
            nlink: 1,
            mtime,
            rdevmajor: 5,
            rdevminor: 1,
            name: b"dev/console",
            nul_terminate: true,
            ..EntrySpec::default()
        },
    );
    push_trailer(&mut buf);
    buf
}

#[test]
fn parses_empty_trailer_only_archive() {
    let mut buf = Vec::new();
    push_trailer(&mut buf);
    let archive = CpioArchive::parse(&buf);
    assert!(archive.is_ok());
    if let Ok(parsed) = archive {
        assert_eq!(parsed.entry_count(), 0);
        assert_eq!(parsed.consumed_bytes(), buf.len());
        assert_eq!(parsed.entries().count(), 0);
        assert_eq!(parsed.summary().total_payload_bytes, 0);
    }
}

#[test]
fn parses_dir_file_symlink_and_special_metadata() {
    let mut buf = build_sample_archive(b"hello!", 1_700_000_000, 0o755);
    // Append 512-byte-style trailing zero padding after TRAILER!!!
    let expected_consumed = buf.len();
    buf.resize(buf.len().saturating_add(32), 0);

    let archive = CpioArchive::parse(&buf);
    assert!(archive.is_ok());
    if let Ok(parsed) = archive {
        assert_eq!(parsed.entry_count(), 4);
        assert_eq!(parsed.consumed_bytes(), expected_consumed);

        let summary = parsed.summary();
        assert_eq!(summary.file_count, 1);
        assert_eq!(summary.dir_count, 1);
        assert_eq!(summary.symlink_count, 1);
        assert_eq!(summary.special_count, 1);
        assert_eq!(summary.total_payload_bytes, 17);

        let dir = parsed.find("bin");
        assert!(dir.is_some());
        if let Some(d) = dir {
            assert!(d.is_dir());
            assert_eq!(d.permissions(), 0o755);
            assert_eq!(d.symlink_target(), Ok(None));
        }

        let file = parsed.find("bin/init");
        assert!(file.is_some());
        if let Some(f) = file {
            assert!(f.is_file());
            assert_eq!(f.header.ino, 2);
            assert_eq!(f.header.uid, Uid(1000));
            assert_eq!(f.header.gid, Gid(1001));
            assert_eq!(f.header.devmajor, 8);
            assert_eq!(f.header.devminor, 1);
            assert_eq!(f.header.mtime, 1_700_000_000);
            assert_eq!(f.data, b"hello!");
            assert_eq!(f.permissions(), 0o755);
        }

        let link = parsed.find("sbin/init");
        assert!(link.is_some());
        if let Some(l) = link {
            assert!(l.is_symlink());
            assert_eq!(l.symlink_target(), Ok(Some("../bin/init")));
        }

        let dev = parsed.find("dev/console");
        assert!(dev.is_some());
        if let Some(c) = dev {
            assert_eq!(c.kind, EntryKind::CharDevice);
            assert_eq!(c.header.rdevmajor, 5);
            assert_eq!(c.header.rdevminor, 1);
            assert_eq!(c.permissions(), 0o600);
        }
    }
}

#[test]
fn deterministic_digest_tracks_content_and_metadata() {
    let a = build_sample_archive(b"payload-1", 100, 0o644);
    let b = build_sample_archive(b"payload-1", 100, 0o644);
    let c = build_sample_archive(b"payload-2", 100, 0o644);
    let d = build_sample_archive(b"payload-1", 101, 0o644);
    let e = build_sample_archive(b"payload-1", 100, 0o755);

    let pa = CpioArchive::parse(&a);
    let pb = CpioArchive::parse(&b);
    let pc = CpioArchive::parse(&c);
    let pd = CpioArchive::parse(&d);
    let pe = CpioArchive::parse(&e);

    if let (Ok(da), Ok(db), Ok(dc), Ok(dd), Ok(de)) = (pa, pb, pc, pd, pe) {
        assert_eq!(da.digest(), db.digest());
        assert_ne!(da.digest(), dc.digest());
        assert_ne!(da.digest(), dd.digest());
        assert_ne!(da.digest(), de.digest());
    } else {
        assert_eq!(1, 0);
    }
}

#[test]
fn rejects_missing_and_invalid_trailer() {
    let mut no_trailer = Vec::new();
    push_entry(
        &mut no_trailer,
        &EntrySpec {
            ino: 1,
            mode: S_IFREG | 0o644,
            name: b"a",
            data: b"x",
            nul_terminate: true,
            ..EntrySpec::default()
        },
    );
    assert_eq!(
        CpioArchive::parse(&no_trailer),
        Err(InitramfsError::MissingTrailer)
    );
    assert_eq!(InitramfsError::MissingTrailer.to_errno(), Errno::Einval);

    let mut bad_trailer = Vec::new();
    push_entry(
        &mut bad_trailer,
        &EntrySpec {
            name: CPIO_TRAILER_NAME.as_bytes(),
            data: b"nope",
            nul_terminate: true,
            ..EntrySpec::default()
        },
    );
    assert_eq!(
        CpioArchive::parse(&bad_trailer),
        Err(InitramfsError::InvalidTrailer)
    );
}

#[test]
fn rejects_path_traversal_and_invalid_names() {
    assert_eq!(validate_path(""), Err(InitramfsError::EmptyPath));
    assert_eq!(
        validate_path("/etc/passwd"),
        Err(InitramfsError::AbsolutePath)
    );
    assert_eq!(validate_path(".."), Err(InitramfsError::PathTraversal));
    assert_eq!(
        validate_path("../secret"),
        Err(InitramfsError::PathTraversal)
    );
    assert_eq!(
        validate_path("usr/../etc/shadow"),
        Err(InitramfsError::PathTraversal)
    );
    assert_eq!(validate_path("a\0b"), Err(InitramfsError::InteriorNul));
    assert_eq!(validate_path("usr/bin/sh"), Ok("usr/bin/sh"));

    let mut trav_archive = Vec::new();
    push_entry(
        &mut trav_archive,
        &EntrySpec {
            ino: 1,
            mode: S_IFREG | 0o644,
            name: b"foo/../bar",
            data: b"bad",
            nul_terminate: true,
            ..EntrySpec::default()
        },
    );
    push_trailer(&mut trav_archive);
    assert_eq!(
        CpioArchive::parse(&trav_archive),
        Err(InitramfsError::PathTraversal)
    );

    let mut no_nul = Vec::new();
    push_entry(
        &mut no_nul,
        &EntrySpec {
            ino: 1,
            mode: S_IFREG | 0o644,
            name: b"abc",
            nul_terminate: false,
            ..EntrySpec::default()
        },
    );
    assert_eq!(
        CpioArchive::parse(&no_nul),
        Err(InitramfsError::MissingNulTerminator)
    );

    let mut zero_name = Vec::new();
    push_entry(
        &mut zero_name,
        &EntrySpec {
            ino: 1,
            mode: S_IFREG | 0o644,
            name: b"",
            nul_terminate: false,
            custom_namesize: Some(0),
            ..EntrySpec::default()
        },
    );
    assert_eq!(
        CpioArchive::parse(&zero_name),
        Err(InitramfsError::InvalidNameSize)
    );

    let mut bad_utf8 = Vec::new();
    push_entry(
        &mut bad_utf8,
        &EntrySpec {
            ino: 1,
            mode: S_IFREG | 0o644,
            name: &[0xff, 0xfe],
            nul_terminate: true,
            ..EntrySpec::default()
        },
    );
    assert_eq!(
        CpioArchive::parse(&bad_utf8),
        Err(InitramfsError::InvalidUtf8)
    );
}

#[test]
fn rejects_bad_magic_truncation_hex_and_bad_modes() {
    let mut crc_magic = Vec::new();
    push_entry(
        &mut crc_magic,
        &EntrySpec {
            name: CPIO_TRAILER_NAME.as_bytes(),
            nul_terminate: true,
            custom_magic: Some(b"070702"),
            ..EntrySpec::default()
        },
    );
    assert_eq!(
        CpioArchive::parse(&crc_magic),
        Err(InitramfsError::BadMagic)
    );

    assert_eq!(
        CpioArchive::parse(b"070701"),
        Err(InitramfsError::TruncatedHeader)
    );

    let mut bad_hex = build_sample_archive(b"ok", 1, 0o644);
    if let Some(byte) = bad_hex.get_mut(10) {
        *byte = b'z';
    }
    assert_eq!(
        CpioArchive::parse(&bad_hex),
        Err(InitramfsError::InvalidHex)
    );

    let valid = build_sample_archive(b"abcdef", 1, 0o644);
    if let Some(trunc) = valid.get(..valid.len().saturating_sub(2)) {
        assert_eq!(
            CpioArchive::parse(trunc),
            Err(InitramfsError::TruncatedPadding)
        );
    }

    let mut trunc_data = Vec::new();
    push_entry(
        &mut trunc_data,
        &EntrySpec {
            ino: 1,
            mode: S_IFREG | 0o644,
            name: b"file",
            data: b"ab",
            nul_terminate: true,
            custom_filesize: Some(64),
            ..EntrySpec::default()
        },
    );
    assert_eq!(
        CpioArchive::parse(&trunc_data),
        Err(InitramfsError::TruncatedEntry)
    );

    let mut nonempty_dir = Vec::new();
    push_entry(
        &mut nonempty_dir,
        &EntrySpec {
            ino: 1,
            mode: S_IFDIR | 0o755,
            name: b"dir",
            data: b"oops",
            nul_terminate: true,
            ..EntrySpec::default()
        },
    );
    push_trailer(&mut nonempty_dir);
    assert_eq!(
        CpioArchive::parse(&nonempty_dir),
        Err(InitramfsError::NonEmptyDirectory)
    );

    let mut unknown_type = Vec::new();
    push_entry(
        &mut unknown_type,
        &EntrySpec {
            ino: 1,
            mode: 0o050_644,
            name: b"weird",
            nul_terminate: true,
            ..EntrySpec::default()
        },
    );
    push_trailer(&mut unknown_type);
    assert_eq!(
        CpioArchive::parse(&unknown_type),
        Err(InitramfsError::UnknownFileType)
    );
}
