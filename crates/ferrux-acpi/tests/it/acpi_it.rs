// SPDX-License-Identifier: GPL-2.0-only

use ferrux_acpi::{
    AcpiError, FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_HEADER_LEN, FDT_MAGIC, FDT_NOP, FDT_PROP,
    FadtSummary, Fdt, FdtError, FdtToken, MADT_FLAG_PCAT_COMPAT, MADT_LAPIC_FLAG_ENABLED,
    MADT_LAPIC_FLAG_ONLINE_CAPABLE, MADT_TYPE_GICC, MADT_TYPE_IO_APIC, MADT_TYPE_ISO,
    MADT_TYPE_LOCAL_APIC, MADT_TYPE_LOCAL_APIC_NMI, MADT_TYPE_X2APIC, MadtEntry, MadtEntryIter,
    MadtRawEntry, MadtSummary, MemReserveEntry, RSDP_SIGNATURE, Rsdp, Rsdt, SdtHeader, SdtTable,
    Xsdt, acpi_checksum_valid,
};
use ferrux_types::{DeterministicHasher, Errno};

fn write_byte(buf: &mut [u8], off: usize, val: u8) {
    if let Some(slot) = buf.get_mut(off) {
        *slot = val;
    }
}

fn write_bytes(buf: &mut [u8], off: usize, src: &[u8]) {
    if let Some(end) = off.checked_add(src.len())
        && let Some(dst) = buf.get_mut(off..end)
    {
        dst.copy_from_slice(src);
    }
}

fn fix_checksum(buf: &mut [u8], checksum_offset: usize) {
    let mut sum: u8 = 0;
    for (idx, &b) in buf.iter().enumerate() {
        if idx != checksum_offset {
            sum = sum.wrapping_add(b);
        }
    }
    write_byte(buf, checksum_offset, 0u8.wrapping_sub(sum));
}

fn build_rsdp_v1(rsdt_addr: u32) -> [u8; 20] {
    let mut buf = [0u8; 20];
    write_bytes(&mut buf, 0, &RSDP_SIGNATURE);
    write_bytes(&mut buf, 9, b"FERRUX");
    write_byte(&mut buf, 15, 0);
    write_bytes(&mut buf, 16, &rsdt_addr.to_le_bytes());
    fix_checksum(&mut buf, 8);
    buf
}

fn build_rsdp_v2(rsdt_addr: u32, xsdt_addr: u64) -> [u8; 36] {
    let mut buf = [0u8; 36];
    write_bytes(&mut buf, 0, &RSDP_SIGNATURE);
    write_bytes(&mut buf, 9, b"FERRUX");
    write_byte(&mut buf, 15, 2);
    write_bytes(&mut buf, 16, &rsdt_addr.to_le_bytes());
    write_bytes(&mut buf, 20, &36u32.to_le_bytes());
    write_bytes(&mut buf, 24, &xsdt_addr.to_le_bytes());
    if let Some(base) = buf.get_mut(0..20) {
        fix_checksum(base, 8);
    }
    fix_checksum(&mut buf, 32);
    buf
}

fn build_sdt(signature: &[u8; 4], revision: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = 36usize.saturating_add(payload.len());
    let mut buf = vec![0u8; total_len];
    write_bytes(&mut buf, 0, signature);
    write_bytes(&mut buf, 4, &(total_len as u32).to_le_bytes());
    write_byte(&mut buf, 8, revision);
    write_bytes(&mut buf, 10, b"FERRUX");
    write_bytes(&mut buf, 16, b"TESTTBL1");
    write_bytes(&mut buf, 36, payload);
    fix_checksum(&mut buf, 9);
    buf
}

fn build_sample_fdt() -> Vec<u8> {
    let mut struct_block = Vec::new();
    let push_be32 = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_be_bytes());
    let push_padded = |v: &mut Vec<u8>, bytes: &[u8]| {
        v.extend_from_slice(bytes);
        let rem = bytes.len().wrapping_rem(4);
        if rem != 0 {
            let pad = 4usize.saturating_sub(rem);
            v.resize(v.len().saturating_add(pad), 0);
        }
    };

    // Root node ""
    push_be32(&mut struct_block, FDT_BEGIN_NODE);
    push_padded(&mut struct_block, b"\0");

    // Property "compatible" = "ferrux,virt\0" (strings offset 0)
    push_be32(&mut struct_block, FDT_PROP);
    let compat = b"ferrux,virt\0";
    push_be32(&mut struct_block, compat.len() as u32);
    push_be32(&mut struct_block, 0);
    push_padded(&mut struct_block, compat);

    // NOP padding token
    push_be32(&mut struct_block, FDT_NOP);

    // Child node "memory@80000000"
    push_be32(&mut struct_block, FDT_BEGIN_NODE);
    push_padded(&mut struct_block, b"memory@80000000\0");

    // Property "device_type" = "memory\0" (strings offset 11)
    push_be32(&mut struct_block, FDT_PROP);
    let dev_type = b"memory\0";
    push_be32(&mut struct_block, dev_type.len() as u32);
    push_be32(&mut struct_block, 11);
    push_padded(&mut struct_block, dev_type);

    push_be32(&mut struct_block, FDT_END_NODE);
    push_be32(&mut struct_block, FDT_END_NODE);
    push_be32(&mut struct_block, FDT_END);

    let strings_block = b"compatible\0device_type\0".to_vec();

    // Header (40 bytes) + mem_rsvmap (2 entries + terminator = 48 bytes)
    let off_mem_rsvmap = FDT_HEADER_LEN as u32;
    let mem_rsv_len = 48u32;
    let off_dt_struct = off_mem_rsvmap.saturating_add(mem_rsv_len);
    let size_dt_struct = struct_block.len() as u32;
    let off_dt_strings = off_dt_struct.saturating_add(size_dt_struct);
    let size_dt_strings = strings_block.len() as u32;
    let totalsize = off_dt_strings.saturating_add(size_dt_strings);

    let mut dtb = Vec::with_capacity(totalsize as usize);
    dtb.extend_from_slice(&FDT_MAGIC.to_be_bytes());
    dtb.extend_from_slice(&totalsize.to_be_bytes());
    dtb.extend_from_slice(&off_dt_struct.to_be_bytes());
    dtb.extend_from_slice(&off_dt_strings.to_be_bytes());
    dtb.extend_from_slice(&off_mem_rsvmap.to_be_bytes());
    dtb.extend_from_slice(&17u32.to_be_bytes()); // version
    dtb.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version
    dtb.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys
    dtb.extend_from_slice(&size_dt_strings.to_be_bytes());
    dtb.extend_from_slice(&size_dt_struct.to_be_bytes());

    // Two memory reservation entries + (0, 0) terminator
    dtb.extend_from_slice(&0x8000_0000u64.to_be_bytes());
    dtb.extend_from_slice(&0x0010_0000u64.to_be_bytes());
    dtb.extend_from_slice(&0x8100_0000u64.to_be_bytes());
    dtb.extend_from_slice(&0x0002_0000u64.to_be_bytes());
    dtb.extend_from_slice(&0u64.to_be_bytes());
    dtb.extend_from_slice(&0u64.to_be_bytes());

    dtb.extend_from_slice(&struct_block);
    dtb.extend_from_slice(&strings_block);
    dtb
}

fn hash_of(f: impl FnOnce(&mut DeterministicHasher)) -> u64 {
    let mut h = DeterministicHasher::new();
    f(&mut h);
    h.finish()
}

#[test]
fn rsdp_v1_and_v2_checksum_validation() {
    let v1_bytes = build_rsdp_v1(0x7ffe_0000);
    assert!(acpi_checksum_valid(&v1_bytes));
    let v1 = Rsdp::parse(&v1_bytes);
    assert_eq!(
        v1,
        Ok(Rsdp {
            oem_id: *b"FERRUX",
            revision: 0,
            rsdt_address: 0x7ffe_0000,
            length: 20,
            xsdt_address: None,
        })
    );

    let mut bad_v1 = v1_bytes;
    if let Some(b) = bad_v1.get_mut(16) {
        *b = b.wrapping_add(1);
    }
    assert_eq!(Rsdp::parse(&bad_v1), Err(AcpiError::BadChecksum));
    assert_eq!(AcpiError::BadChecksum.to_errno(), Errno::Einval);

    let v2_bytes = build_rsdp_v2(0x7ffe_0000, 0x0000_0001_8000_0000);
    let v2 = Rsdp::parse(&v2_bytes);
    assert!(v2.is_ok());
    if let Ok(parsed) = v2 {
        assert_eq!(parsed.revision, 2);
        assert_eq!(parsed.xsdt_address, Some(0x0000_0001_8000_0000));
        let h1 = hash_of(|h| parsed.hash_state(h));
        let h2 = hash_of(|h| parsed.hash_state(h));
        assert_eq!(h1, h2);
    }

    let mut bad_ext = v2_bytes;
    if let Some(b) = bad_ext.get_mut(24) {
        *b = b.wrapping_add(1);
    }
    assert_eq!(Rsdp::parse(&bad_ext), Err(AcpiError::BadChecksum));
}

#[test]
fn sdt_header_and_table_validation() {
    let raw = build_sdt(b"RSDT", 1, &[0x10, 0x20, 0x30, 0x40]);
    let table = SdtTable::parse(&raw);
    assert!(table.is_ok());
    if let Ok(t) = table {
        assert_eq!(t.header.signature, *b"RSDT");
        assert_eq!(t.header.length, 40);
        assert_eq!(t.payload, &[0x10, 0x20, 0x30, 0x40]);
    }
    let short = raw.get(..10).unwrap_or(&[]);
    assert_eq!(SdtHeader::parse(short), Err(AcpiError::BufferTooShort));

    let mut bad_len = raw;
    write_bytes(&mut bad_len, 4, &12u32.to_le_bytes());
    assert_eq!(SdtHeader::parse(&bad_len), Err(AcpiError::BadLength));
}

#[test]
fn madt_summary_extracts_all_controller_counts() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0xfee0_0000u32.to_le_bytes()); // local APIC address
    payload.extend_from_slice(&MADT_FLAG_PCAT_COMPAT.to_le_bytes());

    // Local APIC (enabled)
    let mut lapic_on = [0u8; 8];
    write_byte(&mut lapic_on, 0, MADT_TYPE_LOCAL_APIC);
    write_byte(&mut lapic_on, 1, 8);
    write_bytes(&mut lapic_on, 4, &MADT_LAPIC_FLAG_ENABLED.to_le_bytes());
    payload.extend_from_slice(&lapic_on);

    // Local APIC (disabled)
    let mut lapic_off = [0u8; 8];
    write_byte(&mut lapic_off, 0, MADT_TYPE_LOCAL_APIC);
    write_byte(&mut lapic_off, 1, 8);
    payload.extend_from_slice(&lapic_off);

    // I/O APIC
    let mut ioapic = [0u8; 12];
    write_byte(&mut ioapic, 0, MADT_TYPE_IO_APIC);
    write_byte(&mut ioapic, 1, 12);
    payload.extend_from_slice(&ioapic);

    // ISO
    let mut iso = [0u8; 10];
    write_byte(&mut iso, 0, MADT_TYPE_ISO);
    write_byte(&mut iso, 1, 10);
    payload.extend_from_slice(&iso);

    // Local APIC NMI
    let mut nmi = [0u8; 6];
    write_byte(&mut nmi, 0, MADT_TYPE_LOCAL_APIC_NMI);
    write_byte(&mut nmi, 1, 6);
    payload.extend_from_slice(&nmi);

    // x2APIC (online-capable)
    let mut x2 = [0u8; 16];
    write_byte(&mut x2, 0, MADT_TYPE_X2APIC);
    write_byte(&mut x2, 1, 16);
    write_bytes(&mut x2, 8, &MADT_LAPIC_FLAG_ONLINE_CAPABLE.to_le_bytes());
    payload.extend_from_slice(&x2);

    // GICC
    let mut gicc = [0u8; 16];
    write_byte(&mut gicc, 0, MADT_TYPE_GICC);
    write_byte(&mut gicc, 1, 16);
    payload.extend_from_slice(&gicc);

    // Unknown vendor entry
    payload.extend_from_slice(&[0x7f, 4, 0, 0]);

    let madt_bytes = build_sdt(b"APIC", 4, &payload);
    let summary = MadtSummary::parse(&madt_bytes);
    assert!(summary.is_ok());
    if let Ok(s) = summary {
        assert_eq!(s.local_apic_address, 0xfee0_0000);
        assert!(s.has_pcat_compat());
        assert_eq!(s.local_apic_count, 2);
        assert_eq!(s.enabled_local_apic_count, 1);
        assert_eq!(s.io_apic_count, 1);
        assert_eq!(s.iso_count, 1);
        assert_eq!(s.nmi_count, 1);
        assert_eq!(s.x2apic_count, 1);
        assert_eq!(s.enabled_x2apic_count, 1);
        assert_eq!(s.gicc_count, 1);
        assert_eq!(s.unknown_entry_count, 1);
        assert_eq!(s.total_entry_count, 8);
        assert_eq!(hash_of(|h| s.hash_state(h)), hash_of(|h| s.hash_state(h)));
    }

    // Wrong signature rejected
    let wrong = build_sdt(b"FACP", 4, &payload);
    assert_eq!(MadtSummary::parse(&wrong), Err(AcpiError::BadSignature));

    // Malformed zero-length entry rejected
    let mut bad_payload = Vec::new();
    bad_payload.extend_from_slice(&0xfee0_0000u32.to_le_bytes());
    bad_payload.extend_from_slice(&0u32.to_le_bytes());
    bad_payload.extend_from_slice(&[MADT_TYPE_LOCAL_APIC, 0]);
    let bad_madt = build_sdt(b"APIC", 4, &bad_payload);
    assert_eq!(MadtSummary::parse(&bad_madt), Err(AcpiError::InvalidEntry));
}

#[test]
fn fadt_summary_extracts_base_and_extended_fields() {
    // 148-byte FADT => 112-byte payload after 36-byte header
    let mut payload = vec![0u8; 112];
    write_bytes(&mut payload, 0, &0x1000_0000u32.to_le_bytes()); // firmware_ctrl (off 36)
    write_bytes(&mut payload, 4, &0x2000_0000u32.to_le_bytes()); // dsdt (off 40)
    write_byte(&mut payload, 9, 2); // preferred_pm_profile (off 45)
    write_bytes(&mut payload, 10, &9u16.to_le_bytes()); // sci_interrupt (off 46)
    write_bytes(&mut payload, 12, &0x00b2u32.to_le_bytes()); // smi_command_port (off 48)
    write_byte(&mut payload, 16, 0xa0); // acpi_enable (off 52)
    write_byte(&mut payload, 17, 0xa1); // acpi_disable (off 53)
    write_bytes(&mut payload, 20, &0x0600u32.to_le_bytes()); // pm1a_event_block (off 56)
    write_bytes(&mut payload, 28, &0x0604u32.to_le_bytes()); // pm1a_control_block (off 64)
    write_bytes(&mut payload, 40, &0x0608u32.to_le_bytes()); // pm_timer_block (off 76)
    write_byte(&mut payload, 55, 4); // pm_timer_length (off 91)
    write_byte(&mut payload, 72, 0x32); // century (off 108)
    write_bytes(&mut payload, 73, &0x0002u16.to_le_bytes()); // iapc_boot_arch (off 109)
    write_bytes(&mut payload, 76, &0x0001_0005u32.to_le_bytes()); // flags (off 112)
    write_byte(&mut payload, 92, 0xcf); // reset_value (off 128)
    write_bytes(&mut payload, 96, &0x0000_0001_1000_0000u64.to_le_bytes()); // x_firmware_ctrl (off 132)
    write_bytes(&mut payload, 104, &0x0000_0001_2000_0000u64.to_le_bytes()); // x_dsdt (off 140)

    let fadt_bytes = build_sdt(b"FACP", 6, &payload);
    let fadt = FadtSummary::parse(&fadt_bytes);
    assert!(fadt.is_ok());
    if let Ok(f) = fadt {
        assert_eq!(f.firmware_ctrl, 0x1000_0000);
        assert_eq!(f.dsdt, 0x2000_0000);
        assert_eq!(f.preferred_pm_profile, 2);
        assert_eq!(f.sci_interrupt, 9);
        assert_eq!(f.smi_command_port, 0x00b2);
        assert_eq!(f.acpi_enable, 0xa0);
        assert_eq!(f.acpi_disable, 0xa1);
        assert_eq!(f.pm1a_event_block, 0x0600);
        assert_eq!(f.pm1a_control_block, 0x0604);
        assert_eq!(f.pm_timer_block, 0x0608);
        assert_eq!(f.pm_timer_length, 4);
        assert_eq!(f.century, 0x32);
        assert_eq!(f.iapc_boot_arch, 0x0002);
        assert_eq!(f.flags, 0x0001_0005);
        assert_eq!(f.reset_value, Some(0xcf));
        assert_eq!(f.x_firmware_ctrl, Some(0x0000_0001_1000_0000));
        assert_eq!(f.x_dsdt, Some(0x0000_0001_2000_0000));
        assert_eq!(hash_of(|h| f.hash_state(h)), hash_of(|h| f.hash_state(h)));
    }

    let short_fadt = build_sdt(b"FACP", 1, &[0u8; 40]);
    assert_eq!(
        FadtSummary::parse(&short_fadt),
        Err(AcpiError::BufferTooShort)
    );
}

#[test]
fn fdt_header_mem_reserves_tokens_and_summary() {
    let dtb = build_sample_fdt();
    let fdt = Fdt::parse(&dtb);
    assert!(fdt.is_ok());
    let Ok(fdt) = fdt else { return };

    let reserves: Result<Vec<MemReserveEntry>, FdtError> = fdt.mem_reservations().collect();
    assert_eq!(
        reserves,
        Ok(vec![
            MemReserveEntry {
                address: 0x8000_0000,
                size: 0x0010_0000,
            },
            MemReserveEntry {
                address: 0x8100_0000,
                size: 0x0002_0000,
            },
        ])
    );

    let tokens: Result<Vec<FdtToken<'_>>, FdtError> = fdt.tokens().collect();
    assert_eq!(
        tokens,
        Ok(vec![
            FdtToken::BeginNode { name: b"" },
            FdtToken::Property {
                name: b"compatible",
                value: b"ferrux,virt\0",
            },
            FdtToken::Nop,
            FdtToken::BeginNode {
                name: b"memory@80000000",
            },
            FdtToken::Property {
                name: b"device_type",
                value: b"memory\0",
            },
            FdtToken::EndNode,
            FdtToken::EndNode,
            FdtToken::End,
        ])
    );

    let summary = fdt.summarize();
    assert!(summary.is_ok());
    if let Ok(s) = summary {
        assert_eq!(s.mem_reserve_count, 2);
        assert_eq!(s.node_count, 2);
        assert_eq!(s.property_count, 2);
        assert_eq!(s.max_depth, 2);
        assert_eq!(hash_of(|h| s.hash_state(h)), hash_of(|h| s.hash_state(h)));
    }

    // Bad magic rejected
    let mut bad_magic = dtb;
    write_byte(&mut bad_magic, 0, 0);
    assert_eq!(Fdt::parse(&bad_magic), Err(FdtError::BadMagic));
}

#[test]
fn fdt_rejects_misaligned_and_unbalanced_blobs() {
    let mut misaligned = build_sample_fdt();
    // Set off_mem_rsvmap to 41 (not 8-byte aligned)
    write_bytes(&mut misaligned, 16, &41u32.to_be_bytes());
    assert_eq!(Fdt::parse(&misaligned), Err(FdtError::BadAlignment));

    // Build unbalanced FDT: BeginNode + End (missing EndNode)
    let mut struct_block = Vec::new();
    struct_block.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    struct_block.extend_from_slice(&[0u8; 4]);
    struct_block.extend_from_slice(&FDT_END.to_be_bytes());

    let off_mem_rsvmap = 40u32;
    let off_dt_struct = 56u32;
    let size_dt_struct = struct_block.len() as u32;
    let off_dt_strings = off_dt_struct.saturating_add(size_dt_struct);
    let totalsize = off_dt_strings;

    let mut unbal = Vec::new();
    unbal.extend_from_slice(&FDT_MAGIC.to_be_bytes());
    unbal.extend_from_slice(&totalsize.to_be_bytes());
    unbal.extend_from_slice(&off_dt_struct.to_be_bytes());
    unbal.extend_from_slice(&off_dt_strings.to_be_bytes());
    unbal.extend_from_slice(&off_mem_rsvmap.to_be_bytes());
    unbal.extend_from_slice(&17u32.to_be_bytes());
    unbal.extend_from_slice(&16u32.to_be_bytes());
    unbal.extend_from_slice(&0u32.to_be_bytes());
    unbal.extend_from_slice(&0u32.to_be_bytes());
    unbal.extend_from_slice(&size_dt_struct.to_be_bytes());
    unbal.extend_from_slice(&[0u8; 16]); // terminator reserve entry
    unbal.extend_from_slice(&struct_block);

    let parsed = Fdt::parse(&unbal);
    assert!(parsed.is_ok());
    if let Ok(fdt) = parsed {
        assert_eq!(fdt.summarize(), Err(FdtError::UnbalancedNode));
    }
}

#[test]
fn rsdt_and_xsdt_validation_and_truncation_rejection() {
    let mut rsdt_payload = Vec::new();
    rsdt_payload.extend_from_slice(&0x7ffe_1000u32.to_le_bytes());
    rsdt_payload.extend_from_slice(&0x7ffe_2000u32.to_le_bytes());
    let rsdt_bytes = build_sdt(b"RSDT", 1, &rsdt_payload);
    let rsdt = Rsdt::parse(&rsdt_bytes);
    assert!(rsdt.is_ok());
    if let Ok(t) = rsdt {
        assert_eq!(t.entry_count(), 2);
        assert_eq!(t.get(0), Some(0x7ffe_1000));
        assert_eq!(t.get(1), Some(0x7ffe_2000));
        assert_eq!(t.get(2), None);
        let collected: Vec<u32> = t.entries().collect();
        assert_eq!(collected, vec![0x7ffe_1000, 0x7ffe_2000]);
        assert_eq!(hash_of(|h| t.hash_state(h)), hash_of(|h| t.hash_state(h)));
    }

    // Wrong signature and misaligned entry length rejected
    let wrong_rsdt = build_sdt(b"XSDT", 1, &rsdt_payload);
    assert_eq!(Rsdt::parse(&wrong_rsdt), Err(AcpiError::BadSignature));
    let unaligned_rsdt = build_sdt(b"RSDT", 1, &[0x11, 0x22, 0x33]);
    assert_eq!(Rsdt::parse(&unaligned_rsdt), Err(AcpiError::BadLength));

    // Corrupt RSDT checksum rejected
    let mut bad_rsdt = rsdt_bytes;
    if let Some(b) = bad_rsdt.get_mut(36) {
        *b = b.wrapping_add(1);
    }
    assert_eq!(Rsdt::parse(&bad_rsdt), Err(AcpiError::BadChecksum));

    let mut xsdt_payload = Vec::new();
    xsdt_payload.extend_from_slice(&0x0000_0001_8000_1000u64.to_le_bytes());
    xsdt_payload.extend_from_slice(&0x0000_0001_8000_2000u64.to_le_bytes());
    let xsdt_bytes = build_sdt(b"XSDT", 1, &xsdt_payload);
    let xsdt = Xsdt::parse(&xsdt_bytes);
    assert!(xsdt.is_ok());
    if let Ok(t) = xsdt {
        assert_eq!(t.entry_count(), 2);
        assert_eq!(t.get(0), Some(0x0000_0001_8000_1000));
        assert_eq!(t.get(1), Some(0x0000_0001_8000_2000));
        assert_eq!(t.get(2), None);
        let collected: Vec<u64> = t.entries().collect();
        assert_eq!(
            collected,
            vec![0x0000_0001_8000_1000, 0x0000_0001_8000_2000]
        );
        assert_eq!(hash_of(|h| t.hash_state(h)), hash_of(|h| t.hash_state(h)));
    }

    // Wrong signature, non-multiple-of-8 payload, and truncated buffer rejected
    let wrong_xsdt = build_sdt(b"RSDT", 1, &xsdt_payload);
    assert_eq!(Xsdt::parse(&wrong_xsdt), Err(AcpiError::BadSignature));
    let unaligned_xsdt = build_sdt(b"XSDT", 1, &[0u8; 12]);
    assert_eq!(Xsdt::parse(&unaligned_xsdt), Err(AcpiError::BadLength));
    let trunc_xsdt = xsdt_bytes.get(..40).unwrap_or(&[]);
    assert_eq!(Xsdt::parse(trunc_xsdt), Err(AcpiError::BadLength));
}

#[test]
fn madt_typed_entry_decoding_and_truncation_rejection() {
    let mut entries = Vec::new();

    // Local APIC: proc_id=1, apic_id=2, flags=ENABLED
    let mut lapic = [0u8; 8];
    write_byte(&mut lapic, 0, MADT_TYPE_LOCAL_APIC);
    write_byte(&mut lapic, 1, 8);
    write_byte(&mut lapic, 2, 1);
    write_byte(&mut lapic, 3, 2);
    write_bytes(&mut lapic, 4, &MADT_LAPIC_FLAG_ENABLED.to_le_bytes());
    entries.extend_from_slice(&lapic);

    // I/O APIC: id=4, addr=0xfec0_0000, gsi_base=0
    let mut ioapic = [0u8; 12];
    write_byte(&mut ioapic, 0, MADT_TYPE_IO_APIC);
    write_byte(&mut ioapic, 1, 12);
    write_byte(&mut ioapic, 2, 4);
    write_bytes(&mut ioapic, 4, &0xfec0_0000u32.to_le_bytes());
    write_bytes(&mut ioapic, 8, &0u32.to_le_bytes());
    entries.extend_from_slice(&ioapic);

    // ISO: bus=0, source=0, gsi=2, flags=0
    let mut iso = [0u8; 10];
    write_byte(&mut iso, 0, MADT_TYPE_ISO);
    write_byte(&mut iso, 1, 10);
    write_byte(&mut iso, 2, 0);
    write_byte(&mut iso, 3, 0);
    write_bytes(&mut iso, 4, &2u32.to_le_bytes());
    write_bytes(&mut iso, 8, &0u16.to_le_bytes());
    entries.extend_from_slice(&iso);

    // Local APIC NMI: proc_id=0xff, flags=0x0005, lint=1
    let mut nmi = [0u8; 6];
    write_byte(&mut nmi, 0, MADT_TYPE_LOCAL_APIC_NMI);
    write_byte(&mut nmi, 1, 6);
    write_byte(&mut nmi, 2, 0xff);
    write_bytes(&mut nmi, 3, &0x0005u16.to_le_bytes());
    write_byte(&mut nmi, 5, 1);
    entries.extend_from_slice(&nmi);

    // x2APIC: x2apic_id=9, flags=ONLINE_CAPABLE, uid=3
    let mut x2 = [0u8; 16];
    write_byte(&mut x2, 0, MADT_TYPE_X2APIC);
    write_byte(&mut x2, 1, 16);
    write_bytes(&mut x2, 4, &9u32.to_le_bytes());
    write_bytes(&mut x2, 8, &MADT_LAPIC_FLAG_ONLINE_CAPABLE.to_le_bytes());
    write_bytes(&mut x2, 12, &3u32.to_le_bytes());
    entries.extend_from_slice(&x2);

    // GICC: cpu_iface=0, uid=7, flags=1
    let mut gicc = [0u8; 16];
    write_byte(&mut gicc, 0, MADT_TYPE_GICC);
    write_byte(&mut gicc, 1, 16);
    write_bytes(&mut gicc, 4, &0u32.to_le_bytes());
    write_bytes(&mut gicc, 8, &7u32.to_le_bytes());
    write_bytes(&mut gicc, 12, &1u32.to_le_bytes());
    entries.extend_from_slice(&gicc);

    let decoded: Result<Vec<MadtEntry<'_>>, AcpiError> = MadtEntryIter::new(&entries)
        .map(|raw| raw.and_then(MadtEntry::parse))
        .collect();
    assert_eq!(
        decoded,
        Ok(vec![
            MadtEntry::LocalApic {
                acpi_processor_id: 1,
                apic_id: 2,
                flags: MADT_LAPIC_FLAG_ENABLED,
            },
            MadtEntry::IoApic {
                io_apic_id: 4,
                address: 0xfec0_0000,
                global_system_interrupt_base: 0,
            },
            MadtEntry::InterruptSourceOverride {
                bus: 0,
                source: 0,
                global_system_interrupt: 2,
                flags: 0,
            },
            MadtEntry::LocalApicNmi {
                acpi_processor_id: 0xff,
                flags: 0x0005,
                lint: 1,
            },
            MadtEntry::X2Apic {
                x2apic_id: 9,
                flags: MADT_LAPIC_FLAG_ONLINE_CAPABLE,
                acpi_processor_uid: 3,
            },
            MadtEntry::Gicc {
                cpu_interface_number: 0,
                acpi_processor_uid: 7,
                flags: 1,
            },
        ])
    );

    // Truncated typed entries rejected
    let trunc_lapic = MadtRawEntry {
        entry_type: MADT_TYPE_LOCAL_APIC,
        data: &[MADT_TYPE_LOCAL_APIC, 4, 0, 0],
    };
    assert_eq!(MadtEntry::parse(trunc_lapic), Err(AcpiError::InvalidEntry));

    // Entry length exceeding remaining bytes rejected by iterator
    let overrun = [MADT_TYPE_IO_APIC, 12, 0, 0];
    let mut it = MadtEntryIter::new(&overrun);
    assert_eq!(it.next(), Some(Err(AcpiError::InvalidEntry)));
    assert_eq!(it.next(), None);
}

#[test]
fn rsdp_and_madt_reject_truncated_and_corrupt_inputs() {
    assert_eq!(Rsdp::parse(&[]), Err(AcpiError::BufferTooShort));
    assert_eq!(
        Rsdp::parse(b"NOT RSDP PADDING 123"),
        Err(AcpiError::BadSignature)
    );

    // v2 revision with truncated extended bytes
    let mut short_v2 = build_rsdp_v1(0x1000_0000);
    write_byte(&mut short_v2, 15, 2);
    fix_checksum(&mut short_v2, 8);
    assert_eq!(Rsdp::parse(&short_v2), Err(AcpiError::BufferTooShort));

    // v2 length shorter than RSDP_V2_MIN_LEN
    let mut bad_len_v2 = build_rsdp_v2(0x1000_0000, 0x2000_0000);
    write_bytes(&mut bad_len_v2, 20, &24u32.to_le_bytes());
    if let Some(base) = bad_len_v2.get_mut(0..20) {
        fix_checksum(base, 8);
    }
    fix_checksum(&mut bad_len_v2, 32);
    assert_eq!(Rsdp::parse(&bad_len_v2), Err(AcpiError::BadLength));

    // v2 length exceeding buffer size
    let mut over_len_v2 = build_rsdp_v2(0x1000_0000, 0x2000_0000);
    write_bytes(&mut over_len_v2, 20, &64u32.to_le_bytes());
    if let Some(base) = over_len_v2.get_mut(0..20) {
        fix_checksum(base, 8);
    }
    fix_checksum(&mut over_len_v2, 32);
    assert_eq!(Rsdp::parse(&over_len_v2), Err(AcpiError::BadLength));

    // MADT shorter than MADT_MIN_LEN (44 bytes)
    let short_madt = build_sdt(b"APIC", 4, &[0u8; 4]);
    assert_eq!(
        MadtSummary::parse(&short_madt),
        Err(AcpiError::BufferTooShort)
    );

    // MADT with corrupted payload checksum
    let mut corrupt_madt = build_sdt(b"APIC", 4, &[0u8; 8]);
    if let Some(b) = corrupt_madt.get_mut(36) {
        *b = b.wrapping_add(1);
    }
    assert_eq!(
        MadtSummary::parse(&corrupt_madt),
        Err(AcpiError::BadChecksum)
    );
}
