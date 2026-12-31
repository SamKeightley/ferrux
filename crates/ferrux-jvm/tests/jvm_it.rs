#![forbid(unsafe_code)]

use ferrux_jvm::{ClassFileHeader, ConstantPoolTag, JVM_CLASS_HEADER_LEN, JVM_CLASS_MAGIC};
use ferrux_types::Errno;

#[test]
fn header_roundtrip_and_validation() -> Result<(), Errno> {
    let hdr = ClassFileHeader {
        magic: JVM_CLASS_MAGIC,
        minor_version: 0,
        major_version: 65, // Java 21
        constant_pool_count: 16,
    };
    let mut raw = [0u8; JVM_CLASS_HEADER_LEN];
    assert_eq!(hdr.encode(&mut raw)?, JVM_CLASS_HEADER_LEN);
    assert_eq!(ClassFileHeader::decode(&raw)?, hdr);

    let bad_magic = ClassFileHeader {
        magic: 0xDEAD_BEEF,
        ..hdr
    };
    assert_eq!(bad_magic.encode(&mut raw), Err(Errno::Einval));

    let low_ver = ClassFileHeader {
        major_version: 44,
        ..hdr
    };
    assert_eq!(low_ver.encode(&mut raw), Err(Errno::Einval));

    let high_ver = ClassFileHeader {
        major_version: 71,
        ..hdr
    };
    assert_eq!(high_ver.encode(&mut raw), Err(Errno::Einval));

    let zero_pool = ClassFileHeader {
        constant_pool_count: 0,
        ..hdr
    };
    assert_eq!(zero_pool.encode(&mut raw), Err(Errno::Einval));

    assert_eq!(hdr.encode(&mut [0u8; 4]), Err(Errno::Enospc));
    assert_eq!(ClassFileHeader::decode(&[0u8; 4]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn constant_pool_tags_and_slot_counts() -> Result<(), Errno> {
    let cases = [
        (1, ConstantPoolTag::Utf8, 1),
        (3, ConstantPoolTag::Integer, 1),
        (4, ConstantPoolTag::Float, 1),
        (5, ConstantPoolTag::Long, 2),
        (6, ConstantPoolTag::Double, 2),
        (7, ConstantPoolTag::Class, 1),
        (8, ConstantPoolTag::String, 1),
        (9, ConstantPoolTag::Fieldref, 1),
        (10, ConstantPoolTag::Methodref, 1),
        (11, ConstantPoolTag::InterfaceMethodref, 1),
        (12, ConstantPoolTag::NameAndType, 1),
        (15, ConstantPoolTag::MethodHandle, 1),
        (16, ConstantPoolTag::MethodType, 1),
        (17, ConstantPoolTag::Dynamic, 1),
        (18, ConstantPoolTag::InvokeDynamic, 1),
        (19, ConstantPoolTag::Module, 1),
        (20, ConstantPoolTag::Package, 1),
    ];
    for (byte, expected, slots) in cases {
        let tag = ConstantPoolTag::from_u8(byte)?;
        assert_eq!(tag, expected);
        assert_eq!(tag.as_u8(), byte);
        assert_eq!(tag.slot_count(), slots);
    }

    for invalid in [0u8, 2, 13, 14, 21, 255] {
        assert_eq!(ConstantPoolTag::from_u8(invalid), Err(Errno::Einval));
    }
    Ok(())
}

#[test]
fn deterministic_hash_state() {
    let h1 = ClassFileHeader {
        magic: JVM_CLASS_MAGIC,
        minor_version: 0,
        major_version: 61,
        constant_pool_count: 10,
    };
    let h2 = h1;
    let h3 = ClassFileHeader {
        major_version: 65,
        ..h1
    };
    assert_eq!(h1.hash_state(), h2.hash_state());
    assert_ne!(h1.hash_state(), h3.hash_state());
    assert_ne!(
        ConstantPoolTag::Long.hash_state(),
        ConstantPoolTag::Double.hash_state()
    );
}