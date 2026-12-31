use ferrux_pe::{
    COFF_HEADER_LEN, CoffHeader, DOS_E_LFANEW_OFFSET, DOS_HEADER_MIN_LEN, DOS_SIGNATURE,
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    IMAGE_FILE_MACHINE_RISCV64, PE_SIGNATURE, PeHeader, SECTION_HEADER_LEN, SectionHeader,
};
use ferrux_types::Errno;

fn build_sample_image(coff: CoffHeader, section: SectionHeader) -> [u8; 256] {
    let mut img = [0u8; 256];
    let e_lfanew: u32 = 0x40;
    if let Some(mz) = img.get_mut(0..2) {
        mz.copy_from_slice(&DOS_SIGNATURE);
    }
    if let Some(lfanew) = img.get_mut(DOS_E_LFANEW_OFFSET..DOS_E_LFANEW_OFFSET + 4) {
        lfanew.copy_from_slice(&e_lfanew.to_le_bytes());
    }
    let pe_off = e_lfanew as usize;
    if let Some(sig) = img.get_mut(pe_off..pe_off + 4) {
        sig.copy_from_slice(&PE_SIGNATURE);
    }
    let coff_off = pe_off + 4;
    if let Some(dst) = img.get_mut(coff_off..coff_off.saturating_add(COFF_HEADER_LEN)) {
        dst.copy_from_slice(&coff.encode_le());
    }
    let sec_off = coff_off
        .saturating_add(COFF_HEADER_LEN)
        .saturating_add(coff.size_of_optional_header as usize);
    if let Some(dst) = img.get_mut(sec_off..sec_off.saturating_add(SECTION_HEADER_LEN)) {
        dst.copy_from_slice(&section.encode_le());
    }
    img
}

#[test]
fn mz_pe_and_section_roundtrip() {
    assert_eq!(IMAGE_FILE_MACHINE_I386, 0x014C);
    assert_eq!(IMAGE_FILE_MACHINE_RISCV64, 0x5064);
    assert_eq!(IMAGE_FILE_MACHINE_AMD64, 0x8664);
    assert_eq!(IMAGE_FILE_MACHINE_ARM64, 0xAA64);

    let coff = CoffHeader {
        machine: IMAGE_FILE_MACHINE_AMD64,
        num_sections: 1,
        time_date_stamp: 0x1234_5678,
        pointer_to_symbol_table: 0,
        num_symbols: 0,
        size_of_optional_header: 16,
        characteristics: 0x0022,
    };
    let section = SectionHeader {
        name: *b".text\0\0\0",
        virtual_size: 32,
        virtual_address: 0x1000,
        size_of_raw_data: 32,
        pointer_to_raw_data: 160,
        characteristics: 0x6000_0020,
    };

    let img = build_sample_image(coff, section);
    let parsed = PeHeader::parse(&img);
    assert!(parsed.is_ok());
    let Ok(pe) = parsed else {
        return;
    };
    assert_eq!(pe.e_lfanew, 0x40);
    assert_eq!(pe.coff, coff);
    assert_eq!(pe.parse_section(&img, 0), Ok(section));
    assert_eq!(pe.parse_section(&img, 1), Err(Errno::Einval));
}

#[test]
fn invalid_signatures_truncation_and_bounds_rejected() {
    assert_eq!(
        PeHeader::parse(&[0u8; DOS_HEADER_MIN_LEN - 1]),
        Err(Errno::Einval)
    );

    let coff = CoffHeader {
        machine: IMAGE_FILE_MACHINE_ARM64,
        num_sections: 1,
        size_of_optional_header: 0,
        ..CoffHeader::default()
    };
    let section = SectionHeader {
        name: *b".data\0\0\0",
        size_of_raw_data: 16,
        pointer_to_raw_data: 160,
        ..SectionHeader::default()
    };
    let img = build_sample_image(coff, section);

    // Bad MZ magic
    let mut bad_mz = img;
    if let Some(b) = bad_mz.first_mut() {
        *b = b'X';
    }
    assert_eq!(PeHeader::parse(&bad_mz), Err(Errno::Einval));

    // Bad PE magic
    let mut bad_pe = img;
    if let Some(b) = bad_pe.get_mut(0x40) {
        *b = b'X';
    }
    assert_eq!(PeHeader::parse(&bad_pe), Err(Errno::Einval));

    // Overflowing e_lfanew
    let mut bad_lfanew = img;
    if let Some(dst) = bad_lfanew.get_mut(DOS_E_LFANEW_OFFSET..DOS_E_LFANEW_OFFSET + 4) {
        dst.copy_from_slice(&u32::MAX.to_le_bytes());
    }
    assert_eq!(PeHeader::parse(&bad_lfanew), Err(Errno::Einval));

    // Out-of-bounds section raw data
    let oob = SectionHeader {
        pointer_to_raw_data: u32::MAX,
        size_of_raw_data: 1,
        ..section
    };
    assert_eq!(oob.validate_raw_bounds(img.len()), Err(Errno::Einval));
    assert_eq!(CoffHeader::decode_le(&[0u8; 19]), Err(Errno::Einval));
    assert_eq!(SectionHeader::decode_le(&[0u8; 39]), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let c1 = CoffHeader {
        machine: IMAGE_FILE_MACHINE_AMD64,
        num_sections: 2,
        ..CoffHeader::default()
    };
    let c2 = c1;
    let c3 = CoffHeader {
        machine: IMAGE_FILE_MACHINE_ARM64,
        ..c1
    };
    assert_eq!(c1.hash_state(), c2.hash_state());
    assert_ne!(c1.hash_state(), c3.hash_state());

    let s1 = SectionHeader {
        name: *b".text\0\0\0",
        ..SectionHeader::default()
    };
    let s2 = SectionHeader {
        name: *b".data\0\0\0",
        ..s1
    };
    assert_ne!(s1.hash_state(), s2.hash_state());

    let p1 = PeHeader {
        e_lfanew: 0x40,
        coff: c1,
    };
    let p2 = PeHeader {
        e_lfanew: 0x80,
        coff: c1,
    };
    assert_ne!(p1.hash_state(), p2.hash_state());
}
