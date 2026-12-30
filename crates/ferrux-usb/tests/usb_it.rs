use ferrux_types::Errno;
use ferrux_usb::{
    USB_DESC_CONFIG, USB_DESC_DEVICE, UsbConfigDesc, UsbDeviceDesc, UsbDeviceFsm, UsbDeviceState,
    UsbEndpointDesc, UsbInterfaceDesc, UsbSetupPacket,
};

#[test]
fn descriptor_and_setup_packet_roundtrips() {
    let dev = UsbDeviceDesc {
        bcd_usb: 0x0200,
        device_class: 0x00,
        device_sub_class: 0x00,
        device_protocol: 0x00,
        max_packet_size0: 64,
        id_vendor: 0x1d6b,
        id_product: 0x0002,
        bcd_device: 0x0601,
        i_manufacturer: 1,
        i_product: 2,
        i_serial_number: 3,
        num_configurations: 1,
    };
    let dev_bytes = dev.encode();
    assert_eq!(dev_bytes.len(), 18);
    assert_eq!(UsbDeviceDesc::decode(&dev_bytes), Ok(dev));

    let cfg = UsbConfigDesc {
        total_length: 34,
        num_interfaces: 1,
        configuration_value: 1,
        i_configuration: 0,
        bm_attributes: 0x80,
        max_power: 50,
    };
    let cfg_bytes = cfg.encode();
    assert_eq!(cfg_bytes.len(), 9);
    assert_eq!(UsbConfigDesc::decode(&cfg_bytes), Ok(cfg));

    let iface = UsbInterfaceDesc {
        interface_number: 0,
        alternate_setting: 0,
        num_endpoints: 2,
        interface_class: 0x08,
        interface_sub_class: 0x06,
        interface_protocol: 0x50,
        i_interface: 4,
    };
    let iface_bytes = iface.encode();
    assert_eq!(iface_bytes.len(), 9);
    assert_eq!(UsbInterfaceDesc::decode(&iface_bytes), Ok(iface));

    let ep = UsbEndpointDesc {
        endpoint_address: 0x81,
        bm_attributes: 0x02,
        max_packet_size: 512,
        interval: 0,
    };
    let ep_bytes = ep.encode();
    assert_eq!(ep_bytes.len(), 7);
    assert_eq!(UsbEndpointDesc::decode(&ep_bytes), Ok(ep));

    let setup = UsbSetupPacket {
        bm_request_type: 0x80,
        b_request: 0x06,
        w_value: 0x0100,
        w_index: 0x0000,
        w_length: 18,
    };
    let setup_bytes = setup.encode();
    assert_eq!(setup_bytes.len(), 8);
    assert_eq!(UsbSetupPacket::decode(&setup_bytes), Ok(setup));
}

#[test]
fn truncated_and_wrong_type_descriptors_rejected() {
    assert_eq!(UsbDeviceDesc::decode(&[18, USB_DESC_DEVICE]), Err(Errno::Einval));
    assert_eq!(UsbConfigDesc::decode(&[9, USB_DESC_CONFIG, 0]), Err(Errno::Einval));
    assert_eq!(UsbInterfaceDesc::decode(&[]), Err(Errno::Einval));
    assert_eq!(UsbEndpointDesc::decode(&[7, 0x05, 0x81]), Err(Errno::Einval));
    assert_eq!(UsbSetupPacket::decode(&[0x80, 0x06, 0x00]), Err(Errno::Einval));

    // Wrong descriptor type.
    let mut bad_dev = [0u8; 18];
    bad_dev[0] = 18;
    bad_dev[1] = USB_DESC_CONFIG;
    assert_eq!(UsbDeviceDesc::decode(&bad_dev), Err(Errno::Einval));

    // Wrong bLength field.
    let mut bad_len = [0u8; 18];
    bad_len[0] = 17;
    bad_len[1] = USB_DESC_DEVICE;
    assert_eq!(UsbDeviceDesc::decode(&bad_len), Err(Errno::Einval));
}

#[test]
fn device_state_machine_enforces_valid_transitions() {
    let mut fsm = UsbDeviceFsm::new();
    assert_eq!(fsm.state(), UsbDeviceState::Attached);

    // Invalid jumps from Attached.
    assert_eq!(fsm.reset(), Err(Errno::Einval));
    assert_eq!(fsm.set_address(1), Err(Errno::Einval));
    assert_eq!(fsm.set_configuration(1), Err(Errno::Einval));
    assert_eq!(fsm.suspend(), Err(Errno::Einval));
    assert_eq!(fsm.resume(), Err(Errno::Einval));

    // Happy-path enumeration.
    assert_eq!(fsm.power_on(), Ok(UsbDeviceState::Powered));
    assert_eq!(fsm.set_address(1), Err(Errno::Einval));
    assert_eq!(fsm.reset(), Ok(UsbDeviceState::Default));
    assert_eq!(fsm.set_address(0), Err(Errno::Einval));
    assert_eq!(fsm.set_address(128), Err(Errno::Einval));
    assert_eq!(fsm.set_address(5), Ok(UsbDeviceState::Addressed));
    assert_eq!(fsm.address(), 5);

    assert_eq!(fsm.set_configuration(1), Ok(UsbDeviceState::Configured));
    assert_eq!(fsm.configuration(), 1);

    // Suspend & resume preserve Configured state.
    assert_eq!(fsm.suspend(), Ok(UsbDeviceState::Suspended));
    assert_eq!(fsm.set_configuration(2), Err(Errno::Einval));
    assert_eq!(fsm.resume(), Ok(UsbDeviceState::Configured));

    // Unconfigure returns to Addressed; detach returns to Attached.
    assert_eq!(fsm.set_configuration(0), Ok(UsbDeviceState::Addressed));
    assert_eq!(fsm.detach(), UsbDeviceState::Attached);
    assert_eq!(fsm.address(), 0);
}

#[test]
fn deterministic_hash_state_tracks_fsm_transitions() {
    let mut a = UsbDeviceFsm::new();
    let mut b = UsbDeviceFsm::new();
    assert_eq!(a.hash_state(), b.hash_state());

    a.power_on().unwrap();
    a.reset().unwrap();
    a.set_address(7).unwrap();
    assert_ne!(a.hash_state(), b.hash_state());

    b.power_on().unwrap();
    b.reset().unwrap();
    b.set_address(7).unwrap();
    assert_eq!(a.hash_state(), b.hash_state());
}
