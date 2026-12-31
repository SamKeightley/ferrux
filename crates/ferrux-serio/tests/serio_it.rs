use ferrux_serio::{SERIO_ANY, SerioEntry, SerioFlag, SerioId, SerioPort, SerioType};
use ferrux_types::Errno;

#[test]
fn fifo_wraparound_flags_and_errors() -> Result<(), Errno> {
    let id = SerioId::new(SerioType::I8042Xl, 0x00, 0x00, 0x00);
    let mut port: SerioPort<4> = SerioPort::new(id);

    assert_eq!(port.pending(), 0);
    assert_eq!(port.pop_byte(), Err(Errno::Eagain));

    // Invalid flag bit rejected without affecting queue or dropped count.
    assert_eq!(port.push_byte(0xAA, 1 << 4), Err(Errno::Einval));
    assert_eq!(port.pending(), 0);
    assert_eq!(port.dropped(), 0);

    port.push_byte(0x1E, 0)?;
    port.push_byte(0x9E, SerioFlag::PARITY)?;
    port.push_byte(0xFA, SerioFlag::FRAME | SerioFlag::TIMEOUT)?;
    port.push_byte(0xFE, SerioFlag::OOB_DATA)?;
    assert_eq!(port.pending(), 4);

    // Overflow increments dropped count and returns ENOSPC.
    assert_eq!(port.push_byte(0x00, 0), Err(Errno::Enospc));
    assert_eq!(port.dropped(), 1);

    assert_eq!(
        port.pop_byte()?,
        SerioEntry {
            data: 0x1E,
            flags: 0
        }
    );
    assert_eq!(
        port.pop_byte()?,
        SerioEntry {
            data: 0x9E,
            flags: SerioFlag::PARITY
        }
    );

    // Push two more to exercise wraparound.
    port.push_byte(0x30, 0)?;
    port.push_byte(0xB0, SerioFlag::TIMEOUT)?;
    assert_eq!(port.pending(), 4);

    assert_eq!(port.pop_byte()?.data, 0xFA);
    assert_eq!(port.pop_byte()?.data, 0xFE);
    assert_eq!(port.pop_byte()?.data, 0x30);
    assert_eq!(
        port.pop_byte()?,
        SerioEntry {
            data: 0xB0,
            flags: SerioFlag::TIMEOUT
        }
    );
    assert_eq!(port.pop_byte(), Err(Errno::Eagain));

    // Clear resets pending count without resetting dropped.
    port.push_byte(0x11, 0)?;
    port.clear();
    assert_eq!(port.pending(), 0);
    assert_eq!(port.dropped(), 1);
    Ok(())
}

#[test]
fn serio_id_matching() {
    let dev = SerioId::new(SerioType::Rs232, 0x15, 0x01, 0x02);
    let exact = SerioId::new(SerioType::Rs232, 0x15, 0x01, 0x02);
    let wildcard = SerioId::new(SerioType::Rs232, 0x15, SERIO_ANY, SERIO_ANY);
    let wrong_type = SerioId::new(SerioType::I8042, 0x15, SERIO_ANY, SERIO_ANY);
    let wrong_proto = SerioId::new(SerioType::Rs232, 0x16, SERIO_ANY, SERIO_ANY);

    assert!(exact.matches(&dev));
    assert!(wildcard.matches(&dev));
    assert!(!wrong_type.matches(&dev));
    assert!(!wrong_proto.matches(&dev));
}

#[test]
fn hash_state_is_deterministic() -> Result<(), Errno> {
    fn run() -> Result<u64, Errno> {
        let mut port: SerioPort<8> =
            SerioPort::new(SerioId::new(SerioType::I8042, 0x00, 0x01, 0x00));
        port.push_byte(0xAA, SerioFlag::OOB_DATA)?;
        port.push_byte(0x55, 0)?;
        Ok(port.hash_state())
    }
    let h1 = run()?;
    let h2 = run()?;
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    Ok(())
}
