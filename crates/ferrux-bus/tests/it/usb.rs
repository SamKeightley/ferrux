use ferrux_bus::usb::{
    USB_DESC_CONFIG, USB_DESC_DEVICE, USB_REQ_GET_DESCRIPTOR, UsbConfigDesc, UsbDescItem,
    UsbDeviceDesc, UsbDeviceFsm, UsbDeviceState, UsbDirection, UsbEndpointDesc, UsbInterfaceDesc,
    UsbRecipient, UsbRequestType, UsbSetupPacket, UsbTransferType, iter_descriptors,
    validate_config_bundle,
};
use ferrux_types::Errno;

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
    assert_eq!(dev.validate_ep0(), Ok(()));

    let bad_ep0 = UsbDeviceDesc {
        max_packet_size0: 48,
        ..dev
    };
    assert_eq!(bad_ep0.validate_ep0(), Err(Errno::Einval));

    let cfg = UsbConfigDesc {
        total_length: 25,
        num_interfaces: 1,
        configuration_value: 1,
        i_configuration: 0,
        bm_attributes: 0xE0, // self-powered + remote wakeup
        max_power: 50,
    };
    let cfg_bytes = cfg.encode();
    assert_eq!(cfg_bytes.len(), 9);
    assert_eq!(UsbConfigDesc::decode(&cfg_bytes), Ok(cfg));
    assert!(cfg.is_self_powered());
    assert!(cfg.remote_wakeup());
    assert_eq!(cfg.max_power_ma(), 100);

    let iface = UsbInterfaceDesc {
        interface_number: 0,
        alternate_setting: 0,
        num_endpoints: 1,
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
        max_packet_size: 512 | (1 << 11),
        interval: 0,
    };
    let ep_bytes = ep.encode();
    assert_eq!(ep_bytes.len(), 7);
    assert_eq!(UsbEndpointDesc::decode(&ep_bytes), Ok(ep));
    assert_eq!(ep.direction(), UsbDirection::DeviceToHost);
    assert_eq!(ep.endpoint_number(), 1);
    assert_eq!(ep.transfer_type(), UsbTransferType::Bulk);
    assert_eq!(ep.max_packet_size_bytes(), 512);
    assert_eq!(ep.additional_transactions(), 1);
    assert_eq!(ep.validate(), Ok(()));

    let bad_ep = UsbEndpointDesc {
        endpoint_address: 0x11, // reserved bit set
        ..ep
    };
    assert_eq!(bad_ep.validate(), Err(Errno::Einval));

    let setup = UsbSetupPacket {
        bm_request_type: 0x80,
        b_request: USB_REQ_GET_DESCRIPTOR,
        w_value: 0x0100,
        w_index: 0x0000,
        w_length: 18,
    };
    let setup_bytes = setup.encode();
    assert_eq!(setup_bytes.len(), 8);
    assert_eq!(UsbSetupPacket::decode(&setup_bytes), Ok(setup));
    assert_eq!(setup.direction(), UsbDirection::DeviceToHost);
    assert_eq!(setup.request_type(), UsbRequestType::Standard);
    assert_eq!(setup.recipient(), UsbRecipient::Device);
}

#[test]
fn bounded_config_bundle_walker_and_error_guards() {
    let cfg = UsbConfigDesc {
        total_length: 25,
        num_interfaces: 1,
        configuration_value: 1,
        i_configuration: 0,
        bm_attributes: 0x80,
        max_power: 100,
    };
    let iface = UsbInterfaceDesc {
        interface_number: 0,
        alternate_setting: 0,
        num_endpoints: 1,
        interface_class: 0x03,
        interface_sub_class: 0x01,
        interface_protocol: 0x01,
        i_interface: 0,
    };
    let ep = UsbEndpointDesc {
        endpoint_address: 0x81,
        bm_attributes: 0x03,
        max_packet_size: 8,
        interval: 10,
    };

    let mut bundle = Vec::new();
    bundle.extend_from_slice(&cfg.encode());
    bundle.extend_from_slice(&iface.encode());
    bundle.extend_from_slice(&ep.encode());
    assert_eq!(bundle.len(), 25);

    assert_eq!(validate_config_bundle(&bundle), Ok((cfg, 3)));
    let items: Vec<UsbDescItem<'_>> = iter_descriptors(&bundle).collect();
    assert_eq!(
        items,
        vec![
            UsbDescItem::Config(cfg),
            UsbDescItem::Interface(iface),
            UsbDescItem::Endpoint(ep),
        ]
    );

    // Zero-length descriptor must fail cleanly instead of looping forever.
    let mut bad_zero = bundle.clone();
    bad_zero.extend_from_slice(&[0, 0x24]);
    let mut iter = iter_descriptors(&bad_zero);
    let _ = iter.by_ref().count();
    assert!(iter.had_error());

    // Truncated bundle fails validation.
    if let Some(short) = bundle.get(..24) {
        assert_eq!(validate_config_bundle(short), Err(Errno::Einval));
    }
}

#[test]
fn truncated_and_wrong_type_descriptors_rejected() {
    assert_eq!(
        UsbDeviceDesc::decode(&[18, USB_DESC_DEVICE]),
        Err(Errno::Einval)
    );
    assert_eq!(
        UsbConfigDesc::decode(&[9, USB_DESC_CONFIG, 0]),
        Err(Errno::Einval)
    );
    assert_eq!(UsbInterfaceDesc::decode(&[]), Err(Errno::Einval));
    assert_eq!(
        UsbEndpointDesc::decode(&[7, 0x05, 0x81]),
        Err(Errno::Einval)
    );
    assert_eq!(
        UsbSetupPacket::decode(&[0x80, 0x06, 0x00]),
        Err(Errno::Einval)
    );

    // Wrong descriptor type.
    let mut bad_dev = [0u8; 18];
    if let Some(b) = bad_dev.get_mut(0) {
        *b = 18;
    }
    if let Some(b) = bad_dev.get_mut(1) {
        *b = USB_DESC_CONFIG;
    }
    assert_eq!(UsbDeviceDesc::decode(&bad_dev), Err(Errno::Einval));

    // Wrong bLength field.
    let mut bad_len = [0u8; 18];
    if let Some(b) = bad_len.get_mut(0) {
        *b = 17;
    }
    if let Some(b) = bad_len.get_mut(1) {
        *b = USB_DESC_DEVICE;
    }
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
fn deterministic_hash_state_tracks_fsm_transitions() -> Result<(), Errno> {
    let mut a = UsbDeviceFsm::new();
    let mut b = UsbDeviceFsm::new();
    assert_eq!(a.hash_state(), b.hash_state());

    let _ = a.power_on()?;
    let _ = a.reset()?;
    let _ = a.set_address(7)?;
    assert_ne!(a.hash_state(), b.hash_state());

    let _ = b.power_on()?;
    let _ = b.reset()?;
    let _ = b.set_address(7)?;
    assert_eq!(a.hash_state(), b.hash_state());
    Ok(())
}
