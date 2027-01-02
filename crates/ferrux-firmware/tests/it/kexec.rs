// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-kexec`.

use ferrux_firmware::kexec::{KEXEC_ON_CRASH, KexecImage, KexecSegment};
use ferrux_types::{Errno, PAGE_SIZE};

#[test]
fn valid_load_validate_reboot_and_unload() {
    let mut img1: KexecImage<8> = KexecImage::new();
    let mut img2: KexecImage<8> = KexecImage::new();
    let empty_hash = img1.hash_state();

    // Rebooting with no loaded image -> ENOENT.
    assert!(!img1.is_loaded());
    assert_eq!(img1.validate_reboot(), Err(Errno::Enoent));

    let segs = [
        KexecSegment::new(0x0010_0000, 4 * PAGE_SIZE, 3 * PAGE_SIZE, 0),
        KexecSegment::new(0x0020_0000, 2 * PAGE_SIZE, 2 * PAGE_SIZE, 0),
    ];
    let entry = 0x0010_0000 + PAGE_SIZE;

    assert_eq!(img1.load(entry, &segs, KEXEC_ON_CRASH), Ok(()));
    assert_eq!(img2.load(entry, &segs, KEXEC_ON_CRASH), Ok(()));
    assert!(img1.is_loaded());
    assert_eq!(img1.entry(), Some(entry));
    assert_eq!(img1.segment_count(), 2);
    assert_eq!(img1.validate_reboot(), Ok(entry));
    assert_eq!(img1.hash_state(), img2.hash_state());
    assert_ne!(img1.hash_state(), empty_hash);

    // Unload resets to empty state and rejects reboot with ENOENT again.
    img1.unload();
    assert!(!img1.is_loaded());
    assert_eq!(img1.entry(), None);
    assert_eq!(img1.segment_count(), 0);
    assert_eq!(img1.validate_reboot(), Err(Errno::Enoent));
    assert_eq!(img1.hash_state(), empty_hash);
}

#[test]
fn rejects_unaligned_overflow_buf_len_and_overlap() {
    let mut img: KexecImage<4> = KexecImage::new();

    // Unaligned mem_addr.
    assert_eq!(
        img.load(
            0x1001,
            &[KexecSegment::new(0x1001, PAGE_SIZE, PAGE_SIZE, 0)],
            0
        ),
        Err(Errno::Einval)
    );
    // Unaligned mem_size.
    assert_eq!(
        img.load(
            0x1000,
            &[KexecSegment::new(0x1000, PAGE_SIZE + 16, 16, 0)],
            0
        ),
        Err(Errno::Einval)
    );
    // Zero mem_size.
    assert_eq!(
        img.load(0x1000, &[KexecSegment::new(0x1000, 0, 0, 0)], 0),
        Err(Errno::Einval)
    );
    // buf_len > mem_size.
    assert_eq!(
        img.load(
            0x1000,
            &[KexecSegment::new(0x1000, PAGE_SIZE, PAGE_SIZE + 1, 0)],
            0
        ),
        Err(Errno::Einval)
    );
    // End-address overflow.
    assert_eq!(
        img.load(
            u64::MAX - PAGE_SIZE + 1,
            &[KexecSegment::new(
                u64::MAX - PAGE_SIZE + 1,
                2 * PAGE_SIZE,
                0,
                0
            )],
            0
        ),
        Err(Errno::Einval)
    );
    // Overlapping segments.
    let overlapping = [
        KexecSegment::new(0x1000, 2 * PAGE_SIZE, PAGE_SIZE, 0),
        KexecSegment::new(0x2000, 2 * PAGE_SIZE, PAGE_SIZE, 0),
    ];
    assert_eq!(img.load(0x1000, &overlapping, 0), Err(Errno::Einval));
    assert!(!img.is_loaded());

    // Empty segments and unknown flags rejected.
    assert_eq!(img.load(0x1000, &[], 0), Err(Errno::Einval));
    assert_eq!(
        img.load(
            0x1000,
            &[KexecSegment::new(0x1000, PAGE_SIZE, 0, 0)],
            0x8000
        ),
        Err(Errno::Einval)
    );
}

#[test]
fn rejects_entry_outside_loaded_segments_and_preserves_prior_image() {
    let mut img: KexecImage<4> = KexecImage::new();
    let valid_segs = [KexecSegment::new(0x4000, 2 * PAGE_SIZE, PAGE_SIZE, 0)];
    assert_eq!(img.load(0x4000, &valid_segs, 0), Ok(()));
    let staged_hash = img.hash_state();

    // Entry point outside segment range -> EINVAL, prior image untouched.
    assert_eq!(img.load(0x6000, &valid_segs, 0), Err(Errno::Einval));
    assert_eq!(img.load(0x3FFF, &valid_segs, 0), Err(Errno::Einval));
    assert_eq!(img.hash_state(), staged_hash);
    assert_eq!(img.validate_reboot(), Ok(0x4000));

    // Too many segments for fixed capacity -> EINVAL, prior image untouched.
    let too_many = [
        KexecSegment::new(0x1000, PAGE_SIZE, 0, 0),
        KexecSegment::new(0x2000, PAGE_SIZE, 0, 0),
        KexecSegment::new(0x3000, PAGE_SIZE, 0, 0),
        KexecSegment::new(0x4000, PAGE_SIZE, 0, 0),
        KexecSegment::new(0x5000, PAGE_SIZE, 0, 0),
    ];
    assert_eq!(img.load(0x1000, &too_many, 0), Err(Errno::Einval));
    assert_eq!(img.hash_state(), staged_hash);
}
