use ferrux_abi::ProtFlags;
use ferrux_mm::{
    DEFAULT_MMAP_BASE, MemoryManager, MprotectPolicy, PageFaultAccess, PageFaultOutcome,
};
use ferrux_types::{Errno, PAGE_SIZE, Pid, VirtAddr};

const PROT_R: ProtFlags = ProtFlags {
    read: true,
    write: false,
    exec: false,
};
const PROT_RW: ProtFlags = ProtFlags {
    read: true,
    write: true,
    exec: false,
};
const PROT_RX: ProtFlags = ProtFlags {
    read: true,
    write: false,
    exec: true,
};
const PROT_RWX: ProtFlags = ProtFlags {
    read: true,
    write: true,
    exec: true,
};

#[test]
fn mmap_enforces_user_canonical_max_and_wx() -> Result<(), Errno> {
    let mut mm = MemoryManager::new();
    let space = mm.create_space(Pid(1))?;

    // W^X rejected on mmap_anon.
    assert_eq!(
        mm.sys_mmap_anon(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE, PROT_RWX),
        Err(Errno::Eacces)
    );

    // Non-canonical / kernel hint rejected.
    assert_eq!(
        mm.sys_mmap_anon(
            space,
            VirtAddr(VirtAddr::KERNEL_CANONICAL_MIN),
            PAGE_SIZE,
            PROT_RW
        ),
        Err(Errno::Einval)
    );

    // Hint at USER_CANONICAL_MAX cannot fit a full page below USER_CANONICAL_MAX.
    assert_eq!(
        mm.sys_mmap_anon(
            space,
            VirtAddr(VirtAddr::USER_CANONICAL_MAX),
            PAGE_SIZE,
            PROT_RW
        ),
        Err(Errno::Enomem)
    );

    // One page below USER_CANONICAL_MAX succeeds.
    let top_page = VirtAddr(VirtAddr::USER_CANONICAL_MAX.saturating_sub(PAGE_SIZE));
    assert_eq!(
        mm.sys_mmap_anon(space, top_page, PAGE_SIZE, PROT_RW),
        Ok(top_page)
    );
    assert_eq!(mm.used_frames(), 1);
    mm.verify_invariants()
}

#[test]
fn munmap_supports_partial_split_and_unmapped_noop() -> Result<(), Errno> {
    let mut mm = MemoryManager::new();
    let space = mm.create_space(Pid(1))?;

    // Unmapping an already-unmapped canonical range succeeds (POSIX no-op).
    assert_eq!(
        mm.sys_munmap(space, VirtAddr(DEFAULT_MMAP_BASE), PAGE_SIZE),
        Ok(())
    );

    // Map 4 contiguous pages and write distinct signatures to each page.
    let base = mm.sys_mmap_anon(
        space,
        VirtAddr(DEFAULT_MMAP_BASE),
        PAGE_SIZE.saturating_mul(4),
        PROT_RW,
    )?;
    let p0 = base;
    let p1 = VirtAddr(base.0.saturating_add(PAGE_SIZE));
    let p2 = VirtAddr(base.0.saturating_add(PAGE_SIZE.saturating_mul(2)));
    let p3 = VirtAddr(base.0.saturating_add(PAGE_SIZE.saturating_mul(3)));
    assert_eq!(mm.write_page_bytes(space, p0, b"P0"), Ok(2));
    assert_eq!(mm.write_page_bytes(space, p1, b"P1"), Ok(2));
    assert_eq!(mm.write_page_bytes(space, p2, b"P2"), Ok(2));
    assert_eq!(mm.write_page_bytes(space, p3, b"P3"), Ok(2));
    assert_eq!(mm.used_frames(), 4);

    // Middle-hole split: unmap page 1 -> splits into [p0] and [p2, p3], frees 1 frame.
    assert_eq!(mm.sys_munmap(space, p1, PAGE_SIZE), Ok(()));
    assert_eq!(mm.used_frames(), 3);
    mm.verify_invariants()?;

    let mut buf = [0u8; 2];
    assert_eq!(mm.read_page_bytes(space, p0, &mut buf), Ok(2));
    assert_eq!(&buf, b"P0");
    assert_eq!(mm.read_page_bytes(space, p1, &mut buf), Err(Errno::Efault));
    assert_eq!(mm.read_page_bytes(space, p2, &mut buf), Ok(2));
    assert_eq!(&buf, b"P2");
    assert_eq!(mm.read_page_bytes(space, p3, &mut buf), Ok(2));
    assert_eq!(&buf, b"P3");

    // Prefix trim on [p2, p3]: unmap p2, leaving [p3].
    assert_eq!(mm.sys_munmap(space, p2, PAGE_SIZE), Ok(()));
    assert_eq!(mm.used_frames(), 2);
    assert_eq!(mm.read_page_bytes(space, p2, &mut buf), Err(Errno::Efault));
    assert_eq!(mm.read_page_bytes(space, p3, &mut buf), Ok(2));
    assert_eq!(&buf, b"P3");

    // Unmapping across an entire range with holes clears remaining pages cleanly.
    assert_eq!(
        mm.sys_munmap(space, p0, PAGE_SIZE.saturating_mul(4)),
        Ok(())
    );
    assert_eq!(mm.used_frames(), 0);
    mm.verify_invariants()
}

#[test]
fn mprotect_supports_three_way_partial_split_with_cow() -> Result<(), Errno> {
    let mut mm = MemoryManager::new();
    let parent = mm.create_space(Pid(1))?;
    let base = mm.sys_mmap_anon(
        parent,
        VirtAddr(DEFAULT_MMAP_BASE),
        PAGE_SIZE.saturating_mul(3),
        PROT_RW,
    )?;
    let p0 = base;
    let p1 = VirtAddr(base.0.saturating_add(PAGE_SIZE));
    let p2 = VirtAddr(base.0.saturating_add(PAGE_SIZE.saturating_mul(2)));
    assert_eq!(mm.write_page_bytes(parent, p1, b"mid"), Ok(3));

    let child = mm.clone_space_cow(parent, Pid(2))?;
    // Split middle page of child to RX while keeping p0 and p2 RW (and CoW).
    assert_eq!(
        mm.sys_mprotect(child, p1, PAGE_SIZE, PROT_RX, MprotectPolicy::EnforceWx),
        Ok(())
    );
    assert_eq!(mm.page_effective_prot(child, p0), Ok(PROT_R)); // RW + CoW
    assert_eq!(mm.page_effective_prot(child, p1), Ok(PROT_RX));
    assert_eq!(mm.page_effective_prot(child, p2), Ok(PROT_R)); // RW + CoW
    assert_eq!(
        mm.handle_page_fault(child, p1, PageFaultAccess::Exec),
        Ok(PageFaultOutcome::Resolved)
    );
    assert_eq!(
        mm.handle_page_fault(child, p1, PageFaultAccess::Write),
        Err(Errno::Eacces)
    );
    assert_eq!(
        mm.handle_page_fault(child, p2, PageFaultAccess::Write),
        Ok(PageFaultOutcome::CowCopied)
    );

    // Re-enabling RW on shared p1 must re-arm CoW so parent is never mutated!
    assert_eq!(
        mm.sys_mprotect(child, p1, PAGE_SIZE, PROT_RW, MprotectPolicy::EnforceWx),
        Ok(())
    );
    assert_eq!(mm.is_page_cow(child, p1), Ok(true));
    assert_eq!(mm.write_page_bytes(child, p1, b"NEW"), Ok(3));
    let mut pbuf = [0u8; 3];
    assert_eq!(mm.read_page_bytes(parent, p1, &mut pbuf), Ok(3));
    assert_eq!(&pbuf, b"mid");

    mm.verify_invariants()
}
