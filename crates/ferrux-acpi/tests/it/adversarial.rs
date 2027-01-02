// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_acpi::wmi::{ACPI_WMI_EVENT, WDG_ENTRY_LEN, WdgEntry, WmiRegistry};
use ferrux_acpi::{
    FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_HEADER_LEN, FDT_MAGIC, FadtSummary, Fdt,
    MADT_LAPIC_FLAG_ENABLED, MADT_TYPE_IO_APIC, MADT_TYPE_LOCAL_APIC, MadtEntry, MadtEntryIter,
    MadtSummary, RSDP_SIGNATURE, Rsdp, Rsdt, SdtHeader, SdtTable, Xsdt,
};

const CASES: usize = 500;

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        let val = self.next_u64();
        let b = u64::try_from(bound).unwrap_or(u64::MAX);
        let rem = val.checked_rem(b).unwrap_or(0);
        usize::try_from(rem).unwrap_or(0)
    }

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }
}

fn write_bytes(buf: &mut [u8], off: usize, src: &[u8]) {
    if let Some(end) = off.checked_add(src.len())
        && let Some(dst) = buf.get_mut(off..end)
    {
        dst.copy_from_slice(src);
    }
}

fn fix_checksum(buf: &mut [u8], csum_off: usize) {
    let mut sum: u8 = 0;
    for (i, &b) in buf.iter().enumerate() {
        if i != csum_off {
            sum = sum.wrapping_add(b);
        }
    }
    if let Some(slot) = buf.get_mut(csum_off) {
        *slot = 0u8.wrapping_sub(sum);
    }
}

fn build_rsdp_v2() -> Vec<u8> {
    let mut buf = vec![0u8; 36];
    write_bytes(&mut buf, 0, &RSDP_SIGNATURE);
    write_bytes(&mut buf, 9, b"FERRUX");
    if let Some(b) = buf.get_mut(15) {
        *b = 2;
    }
    write_bytes(&mut buf, 16, &0x7FFE_0000u32.to_le_bytes());
    write_bytes(&mut buf, 20, &36u32.to_le_bytes());
    write_bytes(&mut buf, 24, &0x0001_0000_0000u64.to_le_bytes());
    if let Some(base) = buf.get_mut(..20) {
        fix_checksum(base, 8);
    }
    fix_checksum(&mut buf, 32);
    buf
}

fn build_sdt(sig: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let len = 36usize.saturating_add(payload.len());
    let mut buf = vec![0u8; len];
    write_bytes(&mut buf, 0, sig);
    write_bytes(&mut buf, 4, &(len as u32).to_le_bytes());
    write_bytes(&mut buf, 10, b"FERRUX");
    write_bytes(&mut buf, 36, payload);
    fix_checksum(&mut buf, 9);
    buf
}

fn build_minimal_fdt() -> Vec<u8> {
    let mut struct_blk = Vec::new();
    struct_blk.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    struct_blk.extend_from_slice(&[0u8; 4]);
    struct_blk.extend_from_slice(&FDT_END_NODE.to_be_bytes());
    struct_blk.extend_from_slice(&FDT_END.to_be_bytes());

    let off_rsv = FDT_HEADER_LEN as u32;
    let off_struct = off_rsv.saturating_add(16);
    let size_struct = struct_blk.len() as u32;
    let off_strings = off_struct.saturating_add(size_struct);
    let total = off_strings;

    let mut dtb = Vec::new();
    dtb.extend_from_slice(&FDT_MAGIC.to_be_bytes());
    dtb.extend_from_slice(&total.to_be_bytes());
    dtb.extend_from_slice(&off_struct.to_be_bytes());
    dtb.extend_from_slice(&off_strings.to_be_bytes());
    dtb.extend_from_slice(&off_rsv.to_be_bytes());
    dtb.extend_from_slice(&17u32.to_be_bytes());
    dtb.extend_from_slice(&16u32.to_be_bytes());
    dtb.extend_from_slice(&0u32.to_be_bytes());
    dtb.extend_from_slice(&0u32.to_be_bytes());
    dtb.extend_from_slice(&size_struct.to_be_bytes());
    dtb.extend_from_slice(&[0u8; 16]);
    dtb.extend_from_slice(&struct_blk);
    dtb
}

fn mutate(rng: &mut XorShift64, seed: &[u8], case: usize) -> Vec<u8> {
    if (case & 7) == 7 {
        let len = rng.next_usize(192);
        let mut raw = Vec::with_capacity(len);
        for _ in 0..len {
            raw.push(rng.next_byte());
        }
        return raw;
    }
    let mut v = seed.to_vec();
    match case & 3 {
        0 => {
            let flips = rng.next_usize(8).saturating_add(1);
            for _ in 0..flips {
                if v.is_empty() {
                    break;
                }
                let off = rng.next_usize(v.len());
                if let Some(slot) = v.get_mut(off) {
                    *slot ^= rng.next_byte();
                }
            }
        }
        1 => {
            let cut = rng.next_usize(v.len().saturating_add(1));
            v.truncate(cut);
        }
        2 => {
            // Mutate payload/header bytes while repairing SDT checksum when applicable.
            if v.len() > 10 {
                let off = rng.next_usize(v.len());
                if let Some(slot) = v.get_mut(off) {
                    *slot = rng.next_byte();
                }
                fix_checksum(&mut v, 9);
            }
        }
        _ => {
            let extra = rng.next_usize(48).saturating_add(1);
            for _ in 0..extra {
                v.push(rng.next_byte());
            }
        }
    }
    v
}

#[test]
fn adversarial_acpi_tables_wmi_and_fdt_never_panic() {
    let rsdp_seed = build_rsdp_v2();
    let rsdt_seed = build_sdt(b"RSDT", &[0x00, 0x10, 0xFE, 0x7F, 0x00, 0x20, 0xFE, 0x7F]);
    let xsdt_seed = build_sdt(b"XSDT", &[0x00, 0x10, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00]);
    let mut madt_payload = Vec::new();
    madt_payload.extend_from_slice(&0xFEE0_0000u32.to_le_bytes());
    madt_payload.extend_from_slice(&1u32.to_le_bytes());
    madt_payload.extend_from_slice(&[MADT_TYPE_LOCAL_APIC, 8, 0, 0]);
    madt_payload.extend_from_slice(&MADT_LAPIC_FLAG_ENABLED.to_le_bytes());
    madt_payload.extend_from_slice(&[MADT_TYPE_IO_APIC, 12, 0, 0, 0, 0, 0xC0, 0xFE, 0, 0, 0, 0]);
    let madt_seed = build_sdt(b"APIC", &madt_payload);
    let fadt_seed = build_sdt(b"FACP", &[0u8; 112]);
    let fdt_seed = build_minimal_fdt();

    let mut wdg_seed = [0u8; WDG_ENTRY_LEN];
    let _ = WdgEntry {
        guid: [0x42; 16],
        object_id: [0xA0, 0x00],
        instance_count: 2,
        flags: ACPI_WMI_EVENT,
    }
    .encode(&mut wdg_seed);

    let mut rng = XorShift64::new(0xAC91_0000_0000_4B07);
    let mut wmi_reg = WmiRegistry::<8, 8>::new();

    for case in 0..CASES {
        // RSDP (also repair v1/v2 checksums on half of mutations to reach deeper length checks)
        let mut rsdp = mutate(&mut rng, &rsdp_seed, case);
        if (case & 3) == 2 && rsdp.len() >= 20 {
            if let Some(base) = rsdp.get_mut(..20) {
                fix_checksum(base, 8);
            }
            if rsdp.len() >= 36 {
                fix_checksum(&mut rsdp, 32);
            }
        }
        let _ = Rsdp::parse(&rsdp);

        // RSDT / SDT
        let rsdt = mutate(&mut rng, &rsdt_seed, case);
        let _ = SdtHeader::parse(&rsdt);
        let _ = SdtTable::parse(&rsdt);
        if let Ok(parsed) = Rsdt::parse(&rsdt) {
            let mut count = 0usize;
            for _ in parsed.entries() {
                count = count.saturating_add(1);
            }
            assert_eq!(count, parsed.entry_count());
        }

        // XSDT
        let xsdt = mutate(&mut rng, &xsdt_seed, case);
        if let Ok(parsed) = Xsdt::parse(&xsdt) {
            let mut count = 0usize;
            for _ in parsed.entries() {
                count = count.saturating_add(1);
            }
            assert_eq!(count, parsed.entry_count());
        }

        // MADT + raw ICS entry iterator
        let madt = mutate(&mut rng, &madt_seed, case);
        let _ = MadtSummary::parse(&madt);
        for item in MadtEntryIter::new(&madt).take(128) {
            if let Ok(raw) = item {
                let _ = MadtEntry::parse(raw);
            } else {
                break;
            }
        }

        // FADT
        let fadt = mutate(&mut rng, &fadt_seed, case);
        let _ = FadtSummary::parse(&fadt);

        // WMI WDG entry + registry
        let wdg = mutate(&mut rng, &wdg_seed, case);
        if let Ok(entry) = WdgEntry::decode(&wdg) {
            if wmi_reg.register(entry).is_err() {
                wmi_reg = WmiRegistry::<8, 8>::new();
                let _ = wmi_reg.register(entry);
            }
            if let Some(nid) = entry.notify_id() {
                let _ = wmi_reg.dispatch_event(nid, 0);
                let _ = wmi_reg.pop_event();
            }
        }

        // FDT
        let fdt = mutate(&mut rng, &fdt_seed, case);
        if let Ok(parsed_fdt) = Fdt::parse(&fdt) {
            let _ = parsed_fdt.summarize();
        }
    }
}
