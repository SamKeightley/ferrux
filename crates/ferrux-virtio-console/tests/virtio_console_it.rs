#![forbid(unsafe_code)]

use ferrux_types::Errno;
use ferrux_virtio_console::{
    CONTROL_HDR_LEN, ConsolePortTable, VIRTIO_CONSOLE_CONSOLE_PORT, VIRTIO_CONSOLE_DEVICE_READY,
    VIRTIO_CONSOLE_PORT_ADD, VIRTIO_CONSOLE_PORT_NAME, VIRTIO_CONSOLE_PORT_OPEN,
    VIRTIO_CONSOLE_PORT_READY, VIRTIO_CONSOLE_PORT_REMOVE, VIRTIO_CONSOLE_RESIZE,
    VirtioConsoleControl,
};

#[test]
fn control_header_roundtrip_and_bounds() -> Result<(), Errno> {
    let msg = VirtioConsoleControl {
        id: 7,
        event: VIRTIO_CONSOLE_PORT_OPEN,
        value: 1,
    };
    let mut raw = [0u8; CONTROL_HDR_LEN];
    assert_eq!(msg.encode(&mut raw)?, CONTROL_HDR_LEN);
    assert_eq!(VirtioConsoleControl::decode(&raw)?, msg);

    assert_eq!(VirtioConsoleControl::decode(&[0u8; 4]), Err(Errno::Einval));
    assert_eq!(msg.encode(&mut [0u8; 4]), Err(Errno::Enospc));
    Ok(())
}

#[test]
fn port_lifecycle_resize_and_capacity_limits() -> Result<(), Errno> {
    let mut tbl = ConsolePortTable::<2>::new();
    assert!(!tbl.device_ready());
    assert!(tbl.is_empty());

    tbl.apply_control(VirtioConsoleControl {
        id: 0,
        event: VIRTIO_CONSOLE_DEVICE_READY,
        value: 1,
    })?;
    assert!(tbl.device_ready());

    tbl.apply_control(VirtioConsoleControl {
        id: 0,
        event: VIRTIO_CONSOLE_PORT_ADD,
        value: 0,
    })?;
    assert_eq!(tbl.add_port(0), Err(Errno::Eexist));
    tbl.apply_control(VirtioConsoleControl {
        id: 1,
        event: VIRTIO_CONSOLE_PORT_ADD,
        value: 0,
    })?;
    assert_eq!(tbl.add_port(2), Err(Errno::Enospc));

    tbl.apply_control(VirtioConsoleControl {
        id: 0,
        event: VIRTIO_CONSOLE_PORT_READY,
        value: 1,
    })?;
    tbl.apply_control(VirtioConsoleControl {
        id: 0,
        event: VIRTIO_CONSOLE_CONSOLE_PORT,
        value: 1,
    })?;
    tbl.apply_control(VirtioConsoleControl {
        id: 0,
        event: VIRTIO_CONSOLE_PORT_OPEN,
        value: 1,
    })?;
    tbl.apply_control(VirtioConsoleControl {
        id: 0,
        event: VIRTIO_CONSOLE_PORT_NAME,
        value: 0,
    })?;
    tbl.apply_control(VirtioConsoleControl {
        id: 0,
        event: VIRTIO_CONSOLE_RESIZE,
        value: 0,
    })?;

    tbl.resize_port(0, 40, 120)?;
    assert_eq!(tbl.resize_port(0, 0, 80), Err(Errno::Einval));
    assert_eq!(tbl.resize_port(0, 24, 0), Err(Errno::Einval));
    assert_eq!(tbl.resize_port(99, 24, 80), Err(Errno::Enoent));

    let p0 = tbl.port(0).ok_or(Errno::Enoent)?;
    assert!(p0.ready);
    assert!(p0.open);
    assert!(p0.is_console);
    assert_eq!((p0.rows, p0.cols), (40, 120));

    // Unknown event rejected.
    assert_eq!(
        tbl.apply_control(VirtioConsoleControl {
            id: 0,
            event: 99,
            value: 0,
        }),
        Err(Errno::Einval)
    );

    // Removing port 0 compacts port 1 and frees a slot.
    tbl.apply_control(VirtioConsoleControl {
        id: 0,
        event: VIRTIO_CONSOLE_PORT_REMOVE,
        value: 0,
    })?;
    assert_eq!(tbl.len(), 1);
    assert!(tbl.port(0).is_none());
    assert!(tbl.port(1).is_some());
    assert_eq!(tbl.remove_port(0), Err(Errno::Enoent));

    tbl.add_port(2)?;
    assert_eq!(tbl.len(), 2);
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let run = |cols: u16| -> Result<u64, Errno> {
        let mut tbl = ConsolePortTable::<4>::new();
        tbl.set_device_ready(true);
        tbl.add_port(1)?;
        tbl.resize_port(1, 24, cols)?;
        Ok(tbl.hash_state())
    };

    assert_eq!(run(80)?, run(80)?);
    assert_ne!(run(80)?, run(132)?);
    Ok(())
}
