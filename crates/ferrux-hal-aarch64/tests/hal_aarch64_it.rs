use ferrux_hal_aarch64::{
    Aarch64MockBackend, AccessPermission, Asid, ESR_EC_DATA_ABORT_LOWER_EL, ESR_EC_SVC_AARCH64,
    EsrEl1, GicdLayout, GicrLayout, Gicv3State, GranuleSize, IpsSize, MairEl1, PageDescriptor,
    PageTableLevel, Pl011Layout, Pl011Mock, SPSR_MODE_EL0T, SPSR_MODE_EL1H, Shareability, SpsrEl1,
    TableDescriptor, TcrEl1, Ttbr0El1, VbarEl1, gicd, gicr, mair_attr, pl011,
};
use ferrux_hal_tcb::{PageTableContract, PhysAddr};
use ferrux_types::{DeterministicHasher, Errno, PAGE_SIZE, Pid, ProtFlags, VirtAddr};

#[test]
fn descriptors_enforce_alignment_wx_and_roundtrip() {
    assert_eq!(TableDescriptor::new(PhysAddr(0x1001)), Err(Errno::Einval));
    let tbl = TableDescriptor::new(PhysAddr(0x4000));
    assert!(tbl.is_ok());
    if let Ok(t) = tbl {
        assert!(t.is_valid_table());
        assert_eq!(t.next_table_pa(), PhysAddr(0x4000));
        assert_eq!(t.verify_invariants(), Ok(()));
    }

    let rw = ProtFlags {
        read: true,
        write: true,
        exec: false,
    };
    let rx = ProtFlags {
        read: true,
        write: false,
        exec: true,
    };
    let wx = ProtFlags {
        read: true,
        write: true,
        exec: true,
    };

    assert_eq!(
        PageDescriptor::new_from_prot(PhysAddr(0x8000), wx, 3, true, false),
        Err(Errno::Einval)
    );
    assert_eq!(
        PageDescriptor::new_from_prot(PhysAddr(0x8001), rw, 3, true, false),
        Err(Errno::Einval)
    );

    let d_rw = PageDescriptor::new_from_prot(PhysAddr(0x8000), rw, 3, true, false);
    assert!(d_rw.is_ok());
    if let Ok(d) = d_rw {
        assert!(d.is_valid_page());
        assert_eq!(d.output_pa(), PhysAddr(0x8000));
        assert_eq!(d.attr_index(), 3);
        assert_eq!(d.access_permission(), AccessPermission::El1El0Rw);
        assert_eq!(d.shareability(), Some(Shareability::InnerShareable));
        assert!(d.is_accessed());
        assert!(d.is_non_global());
        assert!(d.is_uxn());
        assert!(d.is_pxn());
        assert_eq!(d.to_prot_flags(true), rw);
        assert_eq!(d.verify_invariants(), Ok(()));
    }

    let d_rx = PageDescriptor::new_from_prot(PhysAddr(0x9000), rx, 3, true, false);
    assert!(d_rx.is_ok());
    if let Ok(d) = d_rx {
        assert_eq!(d.to_prot_flags(true), rx);
        assert_eq!(d.verify_invariants(), Ok(()));
    }

    assert_eq!(PageTableLevel::L0.va_index(VirtAddr(1 << 39)), 1);
    assert_eq!(PageTableLevel::L1.va_index(VirtAddr(2 << 30)), 2);
    assert_eq!(PageTableLevel::L2.va_index(VirtAddr(3 << 21)), 3);
    assert_eq!(PageTableLevel::L3.va_index(VirtAddr(4 << 12)), 4);
}

#[test]
fn sysregs_ttbr0_tcr_mair_vbar_esr_spsr() {
    let ttbr = Ttbr0El1::new(PhysAddr(0x20_0000), Asid::new(0x1234), true);
    assert!(ttbr.is_ok());
    if let Ok(t) = ttbr {
        assert_eq!(t.baddr(), PhysAddr(0x20_0000));
        assert_eq!(t.asid(), Asid(0x1234));
        assert!(t.cnp());
        assert_eq!(t.verify_invariants(), Ok(()));
    }
    assert_eq!(
        Ttbr0El1::new(PhysAddr(0x20_0001), Asid(1), false),
        Err(Errno::Einval)
    );

    let tcr = TcrEl1::new_4k_48bit();
    assert_eq!(tcr.t0sz(), 16);
    assert_eq!(tcr.t1sz(), 16);
    assert_eq!(tcr.tg0(), Some(GranuleSize::Kb4));
    assert_eq!(tcr.tg1(), Some(GranuleSize::Kb4));
    assert_eq!(tcr.ips(), Some(IpsSize::Bits48));
    assert!(tcr.asid_16bit());
    assert_eq!(tcr.verify_invariants(), Ok(()));

    let mair = MairEl1::default_kernel();
    assert_eq!(mair.attr_at(0), Ok(mair_attr::DEVICE_NGNRNE));
    assert_eq!(mair.attr_at(1), Ok(mair_attr::DEVICE_NGNRE));
    assert_eq!(mair.attr_at(3), Ok(mair_attr::NORMAL_WB_RWA));
    assert_eq!(mair.attr_at(8), Err(Errno::Einval));

    assert_eq!(VbarEl1::new(0x400), Err(Errno::Einval));
    let vbar = VbarEl1::new(0xFFFF_0000_0000_0800);
    assert!(vbar.is_ok());
    if let Ok(v) = vbar {
        assert_eq!(v.vector_addr(0), Ok(VirtAddr(0xFFFF_0000_0000_0800)));
        assert_eq!(v.vector_addr(15), Ok(VirtAddr(0xFFFF_0000_0000_0F80)));
        assert_eq!(v.vector_addr(16), Err(Errno::Erange));
        assert_eq!(v.verify_invariants(), Ok(()));
    }

    let svc = EsrEl1::new(ESR_EC_SVC_AARCH64, true, 0);
    assert!(svc.is_svc());
    assert!(svc.instruction_length_32());
    assert!(!svc.is_data_abort());

    let dabt = EsrEl1::new(ESR_EC_DATA_ABORT_LOWER_EL, true, (1 << 6) | 0x07);
    assert!(dabt.is_data_abort());
    assert!(dabt.data_abort_is_write());
    assert_eq!(dabt.data_abort_dfsc(), Some(0x07));

    let el0 = SpsrEl1::default_el0t();
    assert_eq!(el0.mode(), SPSR_MODE_EL0T);
    assert!(el0.is_aarch64());
    assert_eq!(el0.verify_invariants(), Ok(()));

    let el1 = SpsrEl1::default_el1h_masked();
    assert_eq!(el1.mode(), SPSR_MODE_EL1H);
    assert_eq!(el1.verify_invariants(), Ok(()));
}

#[test]
fn gicv3_and_pl011_layouts_and_mocks() {
    let gicd_layout = GicdLayout::new(PhysAddr(0x0800_0000), gicd::MIN_SIZE);
    assert!(gicd_layout.is_ok());
    if let Ok(l) = gicd_layout {
        assert_eq!(l.reg32_addr(gicd::CTLR), Ok(PhysAddr(0x0800_0000)));
        assert_eq!(l.reg64_addr(gicd::IROUTER0), Ok(PhysAddr(0x0800_6000)));
        assert_eq!(l.reg32_addr(0x0001), Err(Errno::Einval));
    }

    let gicr_layout = GicrLayout::new(PhysAddr(0x080A_0000), gicr::STRIDE * 2);
    assert!(gicr_layout.is_ok());
    if let Ok(l) = gicr_layout {
        assert_eq!(l.pe_reg32_addr(0, gicr::WAKER), Ok(PhysAddr(0x080A_0014)));
        assert_eq!(
            l.pe_reg32_addr(1, gicr::ISENABLER0),
            Ok(PhysAddr(0x080D_0100))
        );
        assert_eq!(l.pe_reg32_addr(2, gicr::WAKER), Err(Errno::Erange));
    }

    let mut gic = Gicv3State::new();
    assert_eq!(gic.verify_invariants(), Ok(()));
    assert_eq!(gic.write_gicr(gicr::WAKER, 0), Ok(()));
    assert_eq!(gic.read_gicr(gicr::WAKER), Ok(0));
    assert_eq!(gic.write_gicd(gicd::ISENABLER0, 1 << 5), Ok(()));
    assert_eq!(gic.read_gicd(gicd::ISENABLER0), Ok(1 << 5));
    assert_eq!(gic.write_gicd(gicd::ICENABLER0, 1 << 5), Ok(()));
    assert_eq!(gic.read_gicd(gicd::ISENABLER0), Ok(0));
    assert_eq!(gic.verify_invariants(), Ok(()));

    let uart_layout = Pl011Layout::new(PhysAddr(0x0900_0000), pl011::MIN_SIZE);
    assert!(uart_layout.is_ok());
    if let Ok(l) = uart_layout {
        assert_eq!(l.reg32_addr(pl011::DR), Ok(PhysAddr(0x0900_0000)));
        assert_eq!(l.reg32_addr(pl011::FR), Ok(PhysAddr(0x0900_0018)));
    }

    let mut uart = Pl011Mock::new();
    assert_eq!(uart.flags() & pl011::FR_RXFE, pl011::FR_RXFE);
    assert_eq!(uart.flags() & pl011::FR_TXFE, pl011::FR_TXFE);
    assert_eq!(uart.write_byte(b'A'), Ok(()));
    assert_eq!(uart.pop_tx_byte(), Some(b'A'));
    assert_eq!(uart.push_rx_byte(b'Z'), Ok(()));
    assert_eq!(uart.read_byte(), Ok(b'Z'));
    assert_eq!(uart.read_byte(), Err(Errno::Eagain));
    assert_eq!(uart.verify_invariants(), Ok(()));
}

#[test]
fn mock_backend_page_table_contract_and_determinism() {
    let rw = ferrux_abi::ProtFlags {
        read: true,
        write: true,
        exec: false,
    };
    let wx = ferrux_abi::ProtFlags {
        read: true,
        write: true,
        exec: true,
    };

    let mut a: Aarch64MockBackend<4> = Aarch64MockBackend::new();
    let mut b: Aarch64MockBackend<4> = Aarch64MockBackend::new();

    for backend in [&mut a, &mut b] {
        assert_eq!(
            backend.map_page(Pid(1), VirtAddr(0x1000), PhysAddr(0x4000), rw),
            Ok(())
        );
        assert_eq!(
            backend.map_page(Pid(1), VirtAddr(0x1000), PhysAddr(0x5000), rw),
            Err(Errno::Eexist)
        );
        assert_eq!(
            backend.map_page(Pid(1), VirtAddr(0x2000), PhysAddr(0x5000), wx),
            Err(Errno::Einval)
        );
        assert_eq!(
            backend.flush_tlb_range(Pid(1), VirtAddr(0x1000), 0),
            Err(Errno::Einval)
        );
        assert_eq!(
            backend.flush_tlb_range(Pid(1), VirtAddr(0x1000), PAGE_SIZE),
            Ok(())
        );
        assert_eq!(backend.verify_invariants(), Ok(()));
    }

    let mut ha = DeterministicHasher::new();
    let mut hb = DeterministicHasher::new();
    a.hash_state(&mut ha);
    b.hash_state(&mut hb);
    assert_eq!(ha.finish(), hb.finish());

    assert_eq!(a.unmap_page(Pid(1), VirtAddr(0x1000)), Ok(PhysAddr(0x4000)));
    assert_eq!(a.lookup(Pid(1), VirtAddr(0x1000)), None);
    assert_eq!(a.verify_invariants(), Ok(()));

    let mut ha2 = DeterministicHasher::new();
    a.hash_state(&mut ha2);
    assert_ne!(ha.finish(), ha2.finish());
}

#[test]
fn aarch64_prot_none_pxn_pa_exclusivity_gicd_are_ns_and_pl011_txris() {
    // 1. PROT_NONE must NOT map as El1El0Ro; it must produce an invalid/inaccessible descriptor.
    let none = ProtFlags {
        read: false,
        write: false,
        exec: false,
    };
    let d_none = PageDescriptor::new_from_prot(PhysAddr(0x8000), none, 3, true, false);
    assert_eq!(d_none, Ok(PageDescriptor::invalid()));
    if let Ok(d) = d_none {
        assert!(!d.is_valid());
        assert!(!d.is_valid_page());
        assert_eq!(d.to_prot_flags(true), none);
        assert_eq!(d.verify_invariants(), Ok(()));
    }

    // 2. PXN enforced on all user-mapped pages (both constructor and verify_invariants).
    assert_eq!(
        PageDescriptor::new(
            PhysAddr(0x8000),
            AccessPermission::El1El0Ro,
            Shareability::InnerShareable,
            3,
            false,
            true,
            true,
            true,
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(
        PageDescriptor::new(
            PhysAddr(0x8000),
            AccessPermission::El1El0Rw,
            Shareability::InnerShareable,
            3,
            false,
            true,
            true,
            true,
        ),
        Err(Errno::Eperm)
    );
    let raw_user_no_pxn = PageDescriptor::new_from_prot(
        PhysAddr(0x8000),
        ProtFlags {
            read: true,
            write: false,
            exec: false,
        },
        3,
        true,
        false,
    )
    .map(|d| PageDescriptor::from_raw(d.raw() & !ferrux_hal_aarch64::DESC_PXN));
    if let Ok(bad) = raw_user_no_pxn {
        assert_eq!(bad.verify_invariants(), Err(Errno::Eperm));
    }

    // 3. Physical-address exclusivity enforced across mappings, and PROT_NONE rejected in map_page.
    let mut backend: Aarch64MockBackend<4> = Aarch64MockBackend::new();
    let rw = ferrux_abi::ProtFlags {
        read: true,
        write: true,
        exec: false,
    };
    let abi_none = ferrux_abi::ProtFlags {
        read: false,
        write: false,
        exec: false,
    };
    assert_eq!(
        backend.map_page(Pid(1), VirtAddr(0x1000), PhysAddr(0x4000), abi_none),
        Err(Errno::Einval)
    );
    assert_eq!(
        backend.map_page(Pid(1), VirtAddr(0x1000), PhysAddr(0x4000), rw),
        Ok(())
    );
    assert_eq!(
        backend.map_page(Pid(2), VirtAddr(0x2000), PhysAddr(0x4000), rw),
        Err(Errno::Ebusy)
    );
    assert_eq!(backend.verify_invariants(), Ok(()));

    // 4. GICD_CTLR_ARE_NS == 1 << 4.
    assert_eq!(gicd::CTLR_ARE_NS, 1 << 4);

    // 5. PL011 TXRIS polarity: asserted when TX FIFO empty, cleared on write, re-asserted on drain.
    let mut uart = Pl011Mock::new();
    uart.set_imsc(pl011::IMSC_TXIM);
    assert_eq!(uart.mis() & pl011::IMSC_TXIM, pl011::IMSC_TXIM);
    assert_eq!(uart.write_byte(b'X'), Ok(()));
    assert_eq!(uart.mis() & pl011::IMSC_TXIM, 0);
    assert_eq!(uart.pop_tx_byte(), Some(b'X'));
    assert_eq!(uart.mis() & pl011::IMSC_TXIM, pl011::IMSC_TXIM);
}
