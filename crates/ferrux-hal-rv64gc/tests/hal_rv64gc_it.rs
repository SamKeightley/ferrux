#![forbid(unsafe_code)]

use ferrux_abi::ProtFlags;
use ferrux_hal_rv64gc::MockRv64Backend;
use ferrux_hal_rv64gc::csr::{
    SSTATUS_SIE, SSTATUS_SPIE, SSTATUS_UXL_64, Scause, Sepc, Sstatus, Stvec, StvecMode, TrapCause,
};
use ferrux_hal_rv64gc::irq::{CLINT_DEFAULT_BASE, ClintLayout, PLIC_DEFAULT_BASE, PlicLayout};
use ferrux_hal_rv64gc::paging::{
    Asid, PTE_R, PTE_U, PTE_V, PTE_W, PTE_X, PagingMode, PteFlags, Satp, SvPte, is_canonical_sv39,
    is_canonical_sv48, vpn_index,
};
use ferrux_hal_tcb::{PageTableContract, PhysAddr};
use ferrux_types::{Errno, PAGE_SIZE, Pid, VirtAddr};

#[test]
fn sv39_and_sv48_pte_satp_asid_round_trip() -> Result<(), Errno> {
    let satp39 = Satp::from_root_pa(PagingMode::Sv39, Asid(0x1234), PhysAddr(0x8020_0000))?;
    assert_eq!(satp39.mode()?, PagingMode::Sv39);
    assert_eq!(satp39.asid(), Asid(0x1234));
    assert_eq!(satp39.root_phys_addr(), PhysAddr(0x8020_0000));

    let satp48 = Satp::from_root_pa(PagingMode::Sv48, Asid(7), PhysAddr(0x8040_0000))?;
    assert_eq!(satp48.mode()?, PagingMode::Sv48);
    assert_eq!(satp48.asid(), Asid(7));
    assert_eq!(satp48.root_phys_addr(), PhysAddr(0x8040_0000));

    assert_eq!(
        Satp::from_root_pa(PagingMode::Sv39, Asid(1), PhysAddr(0x8020_0001)),
        Err(Errno::Einval)
    );

    let rw = ProtFlags {
        read: true,
        write: true,
        exec: false,
    };
    let flags = PteFlags::from_prot(rw, true, false)?;
    let leaf = SvPte::leaf(PhysAddr(0x8100_0000), flags)?;
    assert!(leaf.is_valid());
    assert!(leaf.is_leaf());
    assert!(!leaf.is_branch());
    assert_eq!(leaf.phys_addr(), PhysAddr(0x8100_0000));
    assert_ne!(leaf.raw() & (PTE_V | PTE_R | PTE_W | PTE_U), 0);
    assert_eq!(leaf.raw() & PTE_X, 0);
    leaf.verify_invariants()?;

    let branch = SvPte::branch(PhysAddr(0x8030_0000))?;
    assert!(branch.is_valid());
    assert!(branch.is_branch());
    assert!(!branch.is_leaf());
    branch.verify_invariants()?;

    let wx = ProtFlags {
        read: true,
        write: true,
        exec: true,
    };
    assert_eq!(PteFlags::from_prot(wx, true, false), Err(Errno::Eperm));

    let w_only = ProtFlags {
        read: false,
        write: true,
        exec: false,
    };
    assert_eq!(PteFlags::from_prot(w_only, true, false), Err(Errno::Einval));

    assert!(is_canonical_sv39(VirtAddr(0x0000_0000_0040_1000)));
    assert!(is_canonical_sv39(VirtAddr(0xffff_ffc0_0000_0000)));
    assert!(!is_canonical_sv39(VirtAddr(0x0000_0040_0000_0000)));

    assert!(is_canonical_sv48(VirtAddr(0x0000_7fff_ffff_f000)));
    assert!(is_canonical_sv48(VirtAddr(0xffff_8000_0000_0000)));
    assert!(!is_canonical_sv48(VirtAddr(0x0001_0000_0000_0000)));

    let va = VirtAddr(0x0000_003f_c020_1000);
    assert_eq!(vpn_index(PagingMode::Sv39, va, 0), Some(1));
    assert_eq!(vpn_index(PagingMode::Sv39, va, 1), Some(1));
    assert_eq!(vpn_index(PagingMode::Sv39, va, 2), Some(0xff));
    assert_eq!(vpn_index(PagingMode::Sv39, va, 3), None);
    assert_eq!(vpn_index(PagingMode::Sv48, va, 3), Some(0));

    Ok(())
}

#[test]
fn csr_masks_and_trap_cause_decoding() -> Result<(), Errno> {
    let sstatus = Sstatus::new_user_return(true);
    assert_eq!(
        sstatus.raw() & (SSTATUS_UXL_64 | SSTATUS_SPIE),
        SSTATUS_UXL_64 | SSTATUS_SPIE
    );
    assert!(!sstatus.sie());
    assert!(sstatus.spie());
    assert!(!sstatus.spp_supervisor());
    let enabled = sstatus.with_sie(true);
    assert_ne!(enabled.raw() & SSTATUS_SIE, 0);

    let stvec = Stvec::new(0xffff_ffc0_8000_0100, StvecMode::Vectored)?;
    assert_eq!(stvec.base(), 0xffff_ffc0_8000_0100);
    assert_eq!(stvec.mode()?, StvecMode::Vectored);
    assert_eq!(Stvec::new(0x1002, StvecMode::Direct), Err(Errno::Einval));

    let timer = Scause::encode_interrupt(5);
    assert!(timer.is_interrupt());
    assert_eq!(timer.decode(), TrapCause::SupervisorTimerInterrupt);

    let ecall = Scause::encode_exception(8);
    assert!(!ecall.is_interrupt());
    assert_eq!(ecall.decode(), TrapCause::UserEnvCall);

    let spf = Scause::encode_exception(15);
    assert_eq!(spf.decode(), TrapCause::StorePageFault);

    let sepc = Sepc::new(0x40_1002, true)?;
    assert!(!sepc.is_aligned_4());
    assert_eq!(Sepc::new(0x40_1002, false), Err(Errno::Einval));
    Ok(())
}

#[test]
fn clint_and_plic_layouts_validate_bounds() -> Result<(), Errno> {
    let clint = ClintLayout::new(PhysAddr(CLINT_DEFAULT_BASE))?;
    assert_eq!(clint.msip_addr(0)?, PhysAddr(CLINT_DEFAULT_BASE));
    assert_eq!(clint.msip_addr(1)?, PhysAddr(CLINT_DEFAULT_BASE + 4));
    assert_eq!(
        clint.mtimecmp_addr(0)?,
        PhysAddr(CLINT_DEFAULT_BASE + 0x4000)
    );
    assert_eq!(clint.mtime_addr()?, PhysAddr(CLINT_DEFAULT_BASE + 0xbff8));

    let plic = PlicLayout::new(PhysAddr(PLIC_DEFAULT_BASE))?;
    assert_eq!(plic.priority_addr(10)?, PhysAddr(PLIC_DEFAULT_BASE + 40));
    assert_eq!(plic.priority_addr(0), Err(Errno::Erange));
    assert_eq!(plic.priority_addr(1024), Err(Errno::Erange));
    assert_eq!(
        plic.pending_word_addr(33)?,
        PhysAddr(PLIC_DEFAULT_BASE + 0x1004)
    );
    assert_eq!(
        plic.enable_word_addr(1, 10)?,
        PhysAddr(PLIC_DEFAULT_BASE + 0x2080)
    );
    assert_eq!(
        plic.threshold_addr(1)?,
        PhysAddr(PLIC_DEFAULT_BASE + 0x20_1000)
    );
    assert_eq!(
        plic.claim_complete_addr(1)?,
        PhysAddr(PLIC_DEFAULT_BASE + 0x20_1004)
    );
    Ok(())
}

#[test]
fn mock_backend_page_table_contract_invariants_and_determinism() -> Result<(), Errno> {
    let mut a: MockRv64Backend<16> =
        MockRv64Backend::new(PagingMode::Sv39, Asid(42), PhysAddr(0x8020_0000))?;
    let mut b: MockRv64Backend<16> =
        MockRv64Backend::new(PagingMode::Sv39, Asid(42), PhysAddr(0x8020_0000))?;

    let rx = ProtFlags {
        read: true,
        write: false,
        exec: true,
    };
    let rw = ProtFlags {
        read: true,
        write: true,
        exec: false,
    };

    for m in [&mut a, &mut b] {
        m.set_stvec(Stvec::new(0xffff_ffc0_8000_0000, StvecMode::Direct)?);
        m.set_scause(Scause::encode_exception(8));
        m.set_sepc(Sepc::new(0x40_1000, false)?);
        m.map_page(Pid(1), VirtAddr(0x40_1000), PhysAddr(0x8100_0000), rx)?;
        m.map_page(Pid(1), VirtAddr(0x40_2000), PhysAddr(0x8100_1000), rw)?;
        m.flush_tlb_range(Pid(1), VirtAddr(0x40_1000), 2 * PAGE_SIZE)?;
        m.set_mtime(100);
        m.set_mtimecmp(90);
        assert!(m.timer_irq_pending());
        m.plic_set_enabled(10, true)?;
        m.plic_raise_irq(10)?;
        assert_eq!(m.plic_claim(), Some(10));
        m.plic_complete(10)?;
        m.verify_invariants()?;
    }

    assert_eq!(a.mapped_count(), 2);
    assert_eq!(a.tlb_flushes(), 1);
    assert_eq!(a.hash_state(), b.hash_state());

    // Duplicate VA and duplicate PA are rejected.
    assert_eq!(
        a.map_page(Pid(1), VirtAddr(0x40_1000), PhysAddr(0x8100_2000), rx),
        Err(Errno::Eexist)
    );
    assert_eq!(
        a.map_page(Pid(2), VirtAddr(0x50_0000), PhysAddr(0x8100_0000), rx),
        Err(Errno::Eexist)
    );
    // Non-canonical VA rejected.
    assert_eq!(
        a.map_page(
            Pid(1),
            VirtAddr(0x0000_0040_0000_0000),
            PhysAddr(0x8100_3000),
            rx
        ),
        Err(Errno::Efault)
    );
    // Unmap returns backing frame and changes deterministic digest.
    let before = a.hash_state();
    assert_eq!(
        a.unmap_page(Pid(1), VirtAddr(0x40_2000)),
        Ok(PhysAddr(0x8100_1000))
    );
    assert_ne!(a.hash_state(), before);
    a.verify_invariants()?;

    Ok(())
}

#[test]
fn rv64_forbids_user_higher_half_branch_uad_bad_sstatus_clint_oob_and_plic_threshold()
-> Result<(), Errno> {
    use ferrux_hal_rv64gc::csr::{SSTATUS_FS_MASK, SSTATUS_SD};
    use ferrux_hal_rv64gc::irq::CLINT_MAX_HARTS;
    use ferrux_hal_rv64gc::paging::{PTE_A, PTE_D};

    // Non-leaf (branch) PTE with U, A, or D bit set must fail verify_invariants.
    let base_branch = SvPte::branch(PhysAddr(0x8030_0000))?;
    assert_eq!(
        SvPte(base_branch.raw() | PTE_U).verify_invariants(),
        Err(Errno::Einval)
    );
    assert_eq!(
        SvPte(base_branch.raw() | PTE_A).verify_invariants(),
        Err(Errno::Einval)
    );
    assert_eq!(
        SvPte(base_branch.raw() | PTE_D).verify_invariants(),
        Err(Errno::Einval)
    );

    // Higher-half (kernel) VA with PTE_U=1 forbidden in verify_for_va and map_page.
    let rw = ProtFlags {
        read: true,
        write: true,
        exec: false,
    };
    let u_leaf = SvPte::leaf(PhysAddr(0x8100_0000), PteFlags::from_prot(rw, true, false)?)?;
    assert_eq!(
        u_leaf.verify_for_va(PagingMode::Sv39, VirtAddr(0xffff_ffc0_0000_1000)),
        Err(Errno::Eperm)
    );

    let mut backend: MockRv64Backend<8> =
        MockRv64Backend::new(PagingMode::Sv39, Asid(1), PhysAddr(0x8020_0000))?;
    assert_eq!(
        backend.map_page(
            Pid(1),
            VirtAddr(0xffff_ffc0_0000_1000),
            PhysAddr(0x8100_0000),
            rw
        ),
        Err(Errno::Eperm)
    );

    // Sstatus validation: reject missing UXL=64, reserved bits, inconsistent SD, and SUM on U-return.
    assert_eq!(Sstatus(0).validate(), Err(Errno::Einval));
    assert_eq!(
        Sstatus(SSTATUS_UXL_64 | (1u64 << 40)).validate(),
        Err(Errno::Einval)
    );
    assert_eq!(
        Sstatus(SSTATUS_UXL_64 | SSTATUS_SD).validate(),
        Err(Errno::Einval)
    );
    assert_eq!(
        Sstatus(SSTATUS_UXL_64 | SSTATUS_FS_MASK).validate(),
        Err(Errno::Einval)
    );
    assert_eq!(
        Sstatus(SSTATUS_UXL_64 | SSTATUS_FS_MASK | SSTATUS_SD).validate(),
        Ok(())
    );
    assert_eq!(
        Sstatus::new_user_return(true)
            .with_sum(true)
            .sret_transition(),
        Err(Errno::Eperm)
    );
    let after_sret = Sstatus::new_user_return(true).sret_transition()?;
    assert!(after_sret.sie());
    assert!(after_sret.spie());
    assert!(!after_sret.spp_supervisor());
    assert_eq!(backend.set_sstatus(Sstatus(0)), Err(Errno::Einval));

    // CLINT hart ID bounds prevent msip/mtimecmp aliasing into mtime.
    let clint = ClintLayout::new(PhysAddr(CLINT_DEFAULT_BASE))?;
    assert!(clint.msip_addr(CLINT_MAX_HARTS.saturating_sub(1)).is_ok());
    assert_eq!(clint.msip_addr(CLINT_MAX_HARTS), Err(Errno::Erange));
    assert!(
        clint
            .mtimecmp_addr(CLINT_MAX_HARTS.saturating_sub(1))
            .is_ok()
    );
    assert_eq!(clint.mtimecmp_addr(CLINT_MAX_HARTS), Err(Errno::Erange));

    // PLIC claim enforces priority > threshold and highest-priority selection.
    backend.plic_set_enabled(5, true)?;
    backend.plic_set_enabled(12, true)?;
    backend.plic_set_priority(5, 2)?;
    backend.plic_set_priority(12, 5)?;
    backend.plic_raise_irq(5)?;
    backend.plic_raise_irq(12)?;
    backend.plic_set_threshold(5);
    assert_eq!(backend.plic_claim(), None);
    backend.plic_set_threshold(2);
    assert_eq!(backend.plic_claim(), Some(12));
    assert_eq!(backend.plic_claim(), None);
    backend.plic_set_threshold(1);
    assert_eq!(backend.plic_claim(), Some(5));
    Ok(())
}
