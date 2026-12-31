use ferrux_iio::{IioChanSpec, IioChanType, IioSample, hash_state};
use ferrux_types::Errno;

#[test]
fn le_and_be_unsigned_extraction() {
    // 12-bit unsigned value shifted by 4 in 16-bit LE word: 0xABC0 >> 4 = 0x0ABC.
    let le_spec = IioChanSpec {
        chan_type: IioChanType::Voltage,
        scan_index: 0,
        bits: 12,
        shift: 4,
        signed: false,
        big_endian: false,
    };
    assert_eq!(le_spec.storage_bytes(), Ok(2));
    assert_eq!(
        le_spec.extract(&[0xC0, 0xAB]),
        Ok(IioSample::Unsigned(0x0ABC))
    );

    // Same 12-bit value in BE byte order: [0xAB, 0xC0] -> 0xABC0 >> 4 = 0x0ABC.
    let be_spec = IioChanSpec {
        big_endian: true,
        chan_type: IioChanType::Pressure,
        ..le_spec
    };
    assert_eq!(
        be_spec.extract(&[0xAB, 0xC0]),
        Ok(IioSample::Unsigned(0x0ABC))
    );

    // Full 64-bit unsigned extraction.
    let u64_spec = IioChanSpec {
        chan_type: IioChanType::Light,
        scan_index: 1,
        bits: 64,
        shift: 0,
        signed: false,
        big_endian: false,
    };
    assert_eq!(
        u64_spec.extract(&u64::MAX.to_le_bytes()),
        Ok(IioSample::Unsigned(u64::MAX))
    );
}

#[test]
fn le_and_be_signed_sign_extension() {
    // 12-bit signed -1 (0x0FFF) shifted left by 4 -> 0xFFF0 in BE.
    let be_signed = IioChanSpec {
        chan_type: IioChanType::Accel,
        scan_index: 2,
        bits: 12,
        shift: 4,
        signed: true,
        big_endian: true,
    };
    assert_eq!(be_signed.extract(&[0xFF, 0xF0]), Ok(IioSample::Signed(-1)));

    // 12-bit signed minimum -2048 (0x0800) in LE without shift.
    let le_signed = IioChanSpec {
        chan_type: IioChanType::Temp,
        scan_index: 3,
        bits: 12,
        shift: 0,
        signed: true,
        big_endian: false,
    };
    assert_eq!(
        le_signed.extract(&[0x00, 0x08]),
        Ok(IioSample::Signed(-2048))
    );

    // 12-bit signed positive max +2047 (0x07FF).
    assert_eq!(
        le_signed.extract(&[0xFF, 0x07]),
        Ok(IioSample::Signed(2047))
    );

    // Full 64-bit signed negative.
    let i64_spec = IioChanSpec {
        chan_type: IioChanType::AnglVel,
        scan_index: 4,
        bits: 64,
        shift: 0,
        signed: true,
        big_endian: true,
    };
    assert_eq!(
        i64_spec.extract(&(-123_456_789i64).to_be_bytes()),
        Ok(IioSample::Signed(-123_456_789))
    );
}

#[test]
fn shift_bit_width_and_truncation_validation() {
    let zero_bits = IioChanSpec {
        chan_type: IioChanType::Current,
        scan_index: 0,
        bits: 0,
        shift: 0,
        signed: false,
        big_endian: false,
    };
    assert_eq!(zero_bits.validate(), Err(Errno::Einval));
    assert_eq!(zero_bits.extract(&[0; 8]), Err(Errno::Einval));

    let overflow_bits = IioChanSpec {
        chan_type: IioChanType::Magn,
        scan_index: 1,
        bits: 33,
        shift: 32,
        signed: false,
        big_endian: false,
    };
    assert_eq!(overflow_bits.validate(), Err(Errno::Einval));
    assert_eq!(overflow_bits.extract(&[0; 8]), Err(Errno::Einval));

    // Needs 3 bytes for shift=8, bits=12 (total 20 bits -> ceil(20/8)=3).
    let truncated = IioChanSpec {
        chan_type: IioChanType::Humidity,
        scan_index: 2,
        bits: 12,
        shift: 8,
        signed: false,
        big_endian: false,
    };
    assert_eq!(truncated.storage_bytes(), Ok(3));
    assert_eq!(truncated.extract(&[0x11, 0x22]), Err(Errno::Einval));
}

#[test]
fn deterministic_hash_state_is_stable_and_sensitive() {
    let s1 = IioChanSpec {
        chan_type: IioChanType::Temp,
        scan_index: 0,
        bits: 16,
        shift: 0,
        signed: true,
        big_endian: false,
    };
    let s2 = IioChanSpec {
        big_endian: true,
        ..s1
    };
    assert_eq!(s1.hash_state(), s1.hash_state());
    assert_ne!(s1.hash_state(), s2.hash_state());
    assert_eq!(hash_state(&s1, &[1, 2]), hash_state(&s1, &[1, 2]));
    assert_ne!(hash_state(&s1, &[1, 2]), hash_state(&s1, &[1, 3]));
}
