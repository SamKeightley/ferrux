use ferrux_abi::ProtFlags;
use ferrux_hal_tcb::{PageTableContract, PhysAddr};
use ferrux_hal_x86_64::{
    COM1_BASE_PORT, COM1_PORT_COUNT, Cr0Flags, Cr3Value, Cr4Flags, EferFlags, GdtLayout,
    IdtEntry64, IdtGateType, IdtLayout, KERNEL_CS_SELECTOR, LAPIC_BASE_DEFAULT, LAPIC_MMIO_SIZE,
    LapicTimerConfig, LapicTimerMode, MAX_PCID, MockX86Hal, PageTableEntry, Pcid, PteFlags,
    SyscallMsrLayout, TSS_SIZE_BYTES, TaskStateSegment64, TssDescriptor64, VirtAddrSplit,
};
use ferrux_types::{Errno, PAGE_SIZE, Pid, VirtAddr};

fn default_mock() -> Result<MockX86Hal, Errno> {
    let pcid = Pcid::new(7)?;
    MockX86Hal::new(
        PhysAddr(0x0010_0000),
        pcid,
        0xFFFF_8000_0020_0000,
        0xFFFF_8000_0030_0000,
        0xFFFF_8000_0000_1000,
        0xFFFF_8000_0040_0000,
    )
}

#[test]
fn control_registers_and_efer_validate() {
    assert_eq!(Cr0Flags::default_kernel().validate(), Ok(()));
    assert_eq!(Cr4Flags::default_kernel().validate(), Ok(()));
    assert_eq!(EferFlags::default_kernel().validate(), Ok(()));

    assert_eq!(Cr0Flags(Cr0Flags::PG).validate(), Err(Errno::Einval));
    assert_eq!(Cr0Flags(Cr0Flags::NW).validate(), Err(Errno::Einval));
    assert_eq!(Cr4Flags(Cr4Flags::PCIDE).validate(), Err(Errno::Einval));
    assert_eq!(EferFlags(EferFlags::LMA).validate(), Err(Errno::Einval));
}

#[test]
fn gdt_tss_and_idt_layouts_round_trip() -> Result<(), Errno> {
    let tss_base = 0xFFFF_8000_0020_1000;
    let gdt = GdtLayout::new(tss_base)?;
    gdt.verify()?;
    let desc = gdt.tss_descriptor();
    assert!(desc.is_valid());
    assert_eq!(desc.base(), tss_base);
    assert_eq!(desc.limit(), (TSS_SIZE_BYTES - 1) as u32);
    assert_eq!(TssDescriptor64::new(tss_base, 0), Err(Errno::Einval));

    let tss = TaskStateSegment64::new(0xFFFF_8000_0030_0000, [0xFFFF_8000_0031_0000; 7]);
    tss.verify()?;
    let bytes = tss.to_bytes();
    assert_eq!(bytes.len(), TSS_SIZE_BYTES);
    assert_eq!(
        u16::from_le_bytes([bytes[102], bytes[103]]),
        TSS_SIZE_BYTES as u16
    );

    let bad_tss = TaskStateSegment64::new(0xFFFF_8000_0030_0008, [0; 7]);
    assert_eq!(bad_tss.verify(), Err(Errno::Einval));

    let mut idt = IdtLayout::new();
    let handler = 0xFFFF_8000_0000_8040;
    let gate = IdtEntry64::new(
        handler,
        KERNEL_CS_SELECTOR,
        1,
        0,
        IdtGateType::InterruptGate,
    )?;
    assert_eq!(gate.handler_addr(), handler);
    assert_eq!(gate.selector(), KERNEL_CS_SELECTOR);
    assert_eq!(gate.ist(), 1);
    assert_eq!(gate.dpl(), 0);
    assert!(gate.is_present());
    assert_eq!(gate.gate_type(), Some(IdtGateType::InterruptGate));

    idt.set_entry(0x20, gate)?;
    assert_eq!(idt.get_entry(0x20), Some(gate));
    idt.verify()?;
    assert_eq!(
        IdtEntry64::new(
            0x0001_0000_0000_0000,
            KERNEL_CS_SELECTOR,
            0,
            0,
            IdtGateType::TrapGate
        ),
        Err(Errno::Einval)
    );
    Ok(())
}

#[test]
fn paging_pcid_cr3_and_va_split() -> Result<(), Errno> {
    assert_eq!(Pcid::new(MAX_PCID.saturating_add(1)), Err(Errno::Einval));
    let pcid = Pcid::new(42)?;
    let cr3 = Cr3Value::new(PhysAddr(0x0020_0000), pcid, true)?;
    assert_eq!(cr3.pml4_phys(), PhysAddr(0x0020_0000));
    assert_eq!(cr3.pcid().get(), 42);
    assert!(cr3.no_flush());
    assert_eq!(
        Cr3Value::new(PhysAddr(0x0020_0001), pcid, false),
        Err(Errno::Einval)
    );

    let split = VirtAddrSplit::from_virt_addr(VirtAddr(0x0000_0000_0040_1234))?;
    assert_eq!(split.pml4_idx, 0);
    assert_eq!(split.pdpt_idx, 0);
    assert_eq!(split.pd_idx, 2);
    assert_eq!(split.pt_idx, 1);
    assert_eq!(split.page_offset, 0x234);
    assert_eq!(
        VirtAddrSplit::from_virt_addr(VirtAddr(0x0000_8000_0000_0000)),
        Err(Errno::Einval)
    );

    let rw_nx = PteFlags(PteFlags::PRESENT | PteFlags::WRITABLE | PteFlags::NO_EXECUTE);
    let pte = PageTableEntry::new_leaf(PhysAddr(0x0050_0000), rw_nx)?;
    assert!(pte.is_present());
    assert!(pte.is_writable());
    assert!(pte.is_no_execute());
    assert!(!pte.is_wx());
    assert_eq!(pte.phys_addr(), PhysAddr(0x0050_0000));

    let wx = PteFlags(PteFlags::PRESENT | PteFlags::WRITABLE);
    assert_eq!(
        PageTableEntry::new_leaf(PhysAddr(0x0050_0000), wx),
        Err(Errno::Einval)
    );
    Ok(())
}

#[test]
fn syscall_lapic_and_com1_layouts() -> Result<(), Errno> {
    let msrs =
        SyscallMsrLayout::default_linux_compat(0xFFFF_8000_0000_1234, 0xFFFF_8000_0040_0000)?;
    msrs.validate()?;
    assert_eq!((msrs.star >> 32) as u16, KERNEL_CS_SELECTOR);
    assert_eq!((msrs.star >> 48) as u16, 0x10);

    let timer = LapicTimerConfig {
        base_phys: PhysAddr(LAPIC_BASE_DEFAULT),
        vector: 0x30,
        mode: LapicTimerMode::Periodic,
        masked: false,
        divide_config: 0x3,
        initial_count: 50_000,
    };
    timer.validate()?;
    assert_eq!(timer.encode_lvt(), 0x30 | (1 << 17));
    let region = timer.region()?;
    assert_eq!(region.base(), PhysAddr(LAPIC_BASE_DEFAULT));
    assert_eq!(region.len(), LAPIC_MMIO_SIZE);

    let com1 = LapicTimerConfig::default();
    assert_eq!(com1.validate(), Ok(()));

    let uart = ferrux_hal_x86_64::Com1Config::new_115200_8n1();
    uart.validate()?;
    let ports = uart.port_range()?;
    assert_eq!(ports.base(), COM1_BASE_PORT);
    assert_eq!(ports.len(), COM1_PORT_COUNT);
    Ok(())
}

#[test]
fn mock_hal_page_table_contract_invariants_and_determinism() -> Result<(), Errno> {
    let mut a = default_mock()?;
    let mut b = default_mock()?;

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
    let wx = ProtFlags {
        read: true,
        write: true,
        exec: true,
    };

    for hal in [&mut a, &mut b] {
        assert_eq!(
            hal.map_page(Pid(1), VirtAddr(0x40_0000), PhysAddr(0x80_0000), wx),
            Err(Errno::Einval)
        );
        hal.map_page(Pid(1), VirtAddr(0x40_0000), PhysAddr(0x80_0000), rx)?;
        assert_eq!(
            hal.map_page(Pid(1), VirtAddr(0x40_0000), PhysAddr(0x80_1000), rw),
            Err(Errno::Eexist)
        );
        assert_eq!(
            hal.map_page(Pid(2), VirtAddr(0x50_0000), PhysAddr(0x80_0000), rw),
            Err(Errno::Ebusy)
        );
        hal.map_page(Pid(2), VirtAddr(0x50_0000), PhysAddr(0x80_1000), rw)?;
        hal.flush_tlb_range(Pid(1), VirtAddr(0x40_0000), PAGE_SIZE)?;
        assert_eq!(
            hal.flush_tlb_range(Pid(1), VirtAddr(0x40_0000), 0),
            Err(Errno::Einval)
        );
        hal.com1_write_byte(b'O')?;
        hal.com1_write_byte(b'K')?;
        hal.verify_invariants()?;
    }

    assert_eq!(a.mapping_count(), 2);
    assert_eq!(a.tlb_flushes(), 1);
    assert_eq!(a.com1_tx_log(), b"OK");
    assert_eq!(a.hash_state(), b.hash_state());

    assert_eq!(
        a.unmap_page(Pid(1), VirtAddr(0x40_0000)),
        Ok(PhysAddr(0x80_0000))
    );
    assert_eq!(a.mapping_count(), 1);
    assert_eq!(
        a.unmap_page(Pid(1), VirtAddr(0x40_0000)),
        Err(Errno::Enoent)
    );
    assert_ne!(a.hash_state(), b.hash_state());
    a.verify_invariants()?;
    Ok(())
}

#[test]
fn fmask_star_idt_dpl_tss_canonical_pte_mask_and_va_hardening() -> Result<(), Errno> {
    // DEFAULT_FMASK must include TF|IF|DF|IOPL|NT|RF|AC|ID.
    let expected_fmask =
        (1 << 8) | (1 << 9) | (1 << 10) | (3 << 12) | (1 << 14) | (1 << 16) | (1 << 18) | (1 << 21);
    assert_eq!(SyscallMsrLayout::DEFAULT_FMASK, expected_fmask);

    // Missing any mandatory FMASK bit (e.g. IOPL or IF) rejected.
    let lstar = 0xFFFF_8000_0000_1000;
    let gs = 0xFFFF_8000_0040_0000;
    assert_eq!(
        SyscallMsrLayout::new(
            KERNEL_CS_SELECTOR,
            0x10,
            lstar,
            SyscallMsrLayout::DEFAULT_FMASK & !(3 << 12),
            gs,
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        SyscallMsrLayout::new(
            KERNEL_CS_SELECTOR,
            0x10,
            lstar,
            SyscallMsrLayout::DEFAULT_FMASK & !(1 << 9),
            gs,
        ),
        Err(Errno::Einval)
    );

    // Invalid STAR segment selectors rejected.
    assert_eq!(
        SyscallMsrLayout::new(0x10, 0x10, lstar, SyscallMsrLayout::DEFAULT_FMASK, gs),
        Err(Errno::Einval)
    );
    assert_eq!(
        SyscallMsrLayout::new(
            KERNEL_CS_SELECTOR,
            0x20,
            lstar,
            SyscallMsrLayout::DEFAULT_FMASK,
            gs,
        ),
        Err(Errno::Einval)
    );

    // Non-canonical TSS base rejected in TssDescriptor64 and GdtLayout.
    assert_eq!(
        TssDescriptor64::new(0x0001_0000_0000_0000, (TSS_SIZE_BYTES - 1) as u32),
        Err(Errno::Einval)
    );
    assert_eq!(GdtLayout::new(0x0000_8000_0000_0000), Err(Errno::Einval));

    // IDT DPL=3 allowed only on int3 (vector 3) and int 0x80; forbidden on hardware/fault vectors.
    let mut idt = IdtLayout::new();
    let handler = 0xFFFF_8000_0000_8040;
    let dpl3_trap = IdtEntry64::new(handler, KERNEL_CS_SELECTOR, 0, 3, IdtGateType::TrapGate)?;
    assert_eq!(idt.set_entry(3, dpl3_trap), Ok(()));
    assert_eq!(idt.set_entry(0x80, dpl3_trap), Ok(()));
    assert_eq!(idt.set_entry(14, dpl3_trap), Err(Errno::Einval));
    assert_eq!(idt.set_entry(0x20, dpl3_trap), Err(Errno::Einval));
    idt.verify()?;

    // PteFlags bits overlapping PTE_ADDR_MASK cannot corrupt the physical frame address.
    let polluted_flags = PteFlags(PteFlags::PRESENT | PteFlags::NO_EXECUTE | 0x0000_0000_1234_F000);
    let pte = PageTableEntry::new_leaf(PhysAddr(0x0050_0000), polluted_flags)?;
    assert_eq!(pte.phys_addr(), PhysAddr(0x0050_0000));

    // map_page rejects VA 0 and kernel-half VAs.
    let mut hal = default_mock()?;
    let rw = ProtFlags {
        read: true,
        write: true,
        exec: false,
    };
    assert_eq!(
        hal.map_page(Pid(1), VirtAddr(0), PhysAddr(0x80_0000), rw),
        Err(Errno::Einval)
    );
    assert_eq!(
        hal.map_page(
            Pid(1),
            VirtAddr(0xFFFF_8000_0000_1000),
            PhysAddr(0x80_0000),
            rw
        ),
        Err(Errno::Eperm)
    );

    // flush_tlb_range rejects ranges whose end crosses into non-canonical hole.
    assert_eq!(
        hal.flush_tlb_range(Pid(1), VirtAddr(0x0000_7FFF_FFFF_F000), PAGE_SIZE),
        Ok(())
    );
    assert_eq!(
        hal.flush_tlb_range(Pid(1), VirtAddr(0x0000_7FFF_FFFF_F000), PAGE_SIZE * 2),
        Err(Errno::Einval)
    );
    Ok(())
}
