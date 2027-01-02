use ferrux_media_input::hid::{
    HID_MAX_COLLECTION_DEPTH, HidItemType, HidTag, decode_short_item, iter_short_items,
    parse_report_descriptor,
};
use ferrux_types::Errno;

/// Standard USB HID boot-protocol keyboard report descriptor.
const KEYBOARD_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x06, // Usage (Keyboard)
    0xA1, 0x01, // Collection (Application)
    0x05, 0x07, //   Usage Page (Keyboard/Keypad)
    0x19, 0xE0, //   Usage Minimum (224)
    0x29, 0xE7, //   Usage Maximum (231)
    0x15, 0x00, //   Logical Minimum (0)
    0x25, 0x01, //   Logical Maximum (1)
    0x75, 0x01, //   Report Size (1)
    0x95, 0x08, //   Report Count (8)
    0x81, 0x02, //   Input (Data, Var, Abs) -> 8 modifier bits
    0x95, 0x01, //   Report Count (1)
    0x75, 0x08, //   Report Size (8)
    0x81, 0x01, //   Input (Const) -> 8 reserved bits
    0x95, 0x05, //   Report Count (5)
    0x75, 0x01, //   Report Size (1)
    0x05, 0x08, //   Usage Page (LEDs)
    0x81, 0x02, //   Input (Data, Var, Abs) -> 5 bits (LED demo)
    0x91, 0x02, //   Output (Data, Var, Abs) -> 5 LED bits
    0xC0, // End Collection
];

/// Standard USB HID boot-protocol 3-button mouse report descriptor.
const MOUSE_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x02, // Usage (Mouse)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x01, //   Usage (Pointer)
    0xA1, 0x00, //   Collection (Physical)
    0x85, 0x01, //     Report ID (1)
    0x05, 0x09, //     Usage Page (Button)
    0x95, 0x03, //     Report Count (3)
    0x75, 0x01, //     Report Size (1)
    0x81, 0x02, //     Input (Data, Var, Abs) -> 3 bits
    0x95, 0x01, //     Report Count (1)
    0x75, 0x05, //     Report Size (5)
    0x81, 0x01, //     Input (Const) -> 5 bits padding
    0x05, 0x01, //     Usage Page (Generic Desktop)
    0x15, 0x81, //     Logical Minimum (-127)
    0x25, 0x7F, //     Logical Maximum (127)
    0x75, 0x08, //     Report Size (8)
    0x95, 0x02, //     Report Count (2)
    0x81, 0x06, //     Input (Data, Var, Rel) -> 16 bits X/Y
    0xC0, //   End Collection
    0xC0, // End Collection
];

#[test]
fn parses_valid_keyboard_and_mouse_descriptors() -> Result<(), Errno> {
    let kb = parse_report_descriptor(KEYBOARD_DESCRIPTOR)?;
    assert_eq!(kb.collection_count, 1);
    assert_eq!(kb.max_collection_depth, 1);
    assert_eq!(kb.input_count, 3);
    assert_eq!(kb.output_count, 1);
    assert_eq!(kb.feature_count, 0);
    assert_eq!(kb.input_bits, 21);
    assert_eq!(kb.input_byte_len(), 3);
    assert_eq!(kb.output_bits, 5);
    assert_eq!(kb.output_byte_len(), 1);
    assert_eq!(kb.feature_byte_len(), 0);
    assert!(!kb.has_report_id);

    let mouse = parse_report_descriptor(MOUSE_DESCRIPTOR)?;
    assert_eq!(mouse.collection_count, 2);
    assert_eq!(mouse.max_collection_depth, 2);
    assert_eq!(mouse.input_count, 3);
    assert_eq!(mouse.input_bits, 24);
    assert_eq!(mouse.input_byte_len(), 3);
    assert_eq!(mouse.last_logical_min, -127);
    assert_eq!(mouse.last_logical_max, 127);
    assert!(mouse.has_report_id);

    // Streaming iterator yields the exact same item count with no error.
    let mut iter = iter_short_items(MOUSE_DESCRIPTOR);
    assert_eq!(iter.by_ref().count(), mouse.item_count);
    assert!(!iter.had_error());

    // Deterministic hash_state differs across distinct descriptors.
    assert_eq!(
        kb.hash_state(),
        parse_report_descriptor(KEYBOARD_DESCRIPTOR)?.hash_state()
    );
    assert_eq!(
        mouse.hash_state(),
        parse_report_descriptor(MOUSE_DESCRIPTOR)?.hash_state()
    );
    assert_ne!(kb.hash_state(), mouse.hash_state());
    Ok(())
}

#[test]
fn global_push_pop_and_report_flags() -> Result<(), Errno> {
    let desc: &[u8] = &[
        0x75, 0x08, // Report Size (8)
        0x95, 0x02, // Report Count (2)
        0xA4, // Push
        0x75, 0x01, // Report Size (1)
        0x95, 0x04, // Report Count (4)
        0x81, 0x02, // Input (4 bits)
        0xB4, // Pop -> restores Size=8, Count=2
        0x81, 0x06, // Input (16 bits, Data/Var/Rel)
    ];
    let summary = parse_report_descriptor(desc)?;
    assert_eq!(summary.input_bits, 20);
    assert_eq!(summary.last_report_size, 8);
    assert_eq!(summary.last_report_count, 2);

    // Pop on empty global stack rejected.
    assert_eq!(parse_report_descriptor(&[0xB4]), Err(Errno::Einval));

    // Report flags decode Input (Data, Var, Rel = 0x06).
    let (item, _) = decode_short_item(&[0x81, 0x06])?;
    let flags = item.report_flags();
    assert!(!flags.is_constant());
    assert!(flags.is_variable());
    assert!(flags.is_relative());
    Ok(())
}

#[test]
fn decodes_1_2_4_byte_payloads_and_signed_values() -> Result<(), Errno> {
    // 1-byte negative LogicalMin (-127 = 0x81)
    let (item1, len1) = decode_short_item(&[0x15, 0x81])?;
    assert_eq!(len1, 2);
    assert_eq!(item1.item_type, HidItemType::Global);
    assert_eq!(item1.tag, HidTag::LogicalMin);
    assert_eq!(item1.data_len, 1);
    assert_eq!(item1.data, 0x81);
    assert_eq!(item1.data_signed(), -127);

    // 2-byte UsagePage (0xFF00)
    let (item2, len2) = decode_short_item(&[0x06, 0x00, 0xFF])?;
    assert_eq!(len2, 3);
    assert_eq!(item2.tag, HidTag::UsagePage);
    assert_eq!(item2.data_len, 2);
    assert_eq!(item2.data, 0xFF00);

    // 4-byte LogicalMax (size_code == 3 -> 4 bytes)
    let (item4, len4) = decode_short_item(&[0x27, 0x01, 0x02, 0x03, 0x04])?;
    assert_eq!(len4, 5);
    assert_eq!(item4.tag, HidTag::LogicalMax);
    assert_eq!(item4.data_len, 4);
    assert_eq!(item4.data, 0x0403_0201);
    Ok(())
}

#[test]
fn rejects_truncated_long_and_unbalanced_collections() {
    // Empty descriptor.
    assert_eq!(parse_report_descriptor(&[]), Err(Errno::Einval));
    // Truncated 1-byte, 2-byte, and 4-byte short items.
    assert_eq!(decode_short_item(&[0x05]), Err(Errno::Einval));
    assert_eq!(decode_short_item(&[0x06, 0x01]), Err(Errno::Einval));
    assert_eq!(
        decode_short_item(&[0x07, 0x01, 0x02, 0x03]),
        Err(Errno::Einval)
    );
    // Long item prefix rejected.
    assert_eq!(decode_short_item(&[0xFE, 0x00, 0x00]), Err(Errno::Einval));
    // Unmatched EndCollection.
    assert_eq!(parse_report_descriptor(&[0xC0]), Err(Errno::Einval));
    // Unclosed Collection.
    assert_eq!(parse_report_descriptor(&[0xA1, 0x01]), Err(Errno::Einval));

    // Exceeding HID_MAX_COLLECTION_DEPTH rejected.
    let mut deep = [0u8; (HID_MAX_COLLECTION_DEPTH + 1) * 3];
    for i in 0..=HID_MAX_COLLECTION_DEPTH {
        if let Some(p) = deep.get_mut(i.saturating_mul(2)) {
            *p = 0xA1;
        }
        if let Some(p) = deep.get_mut(i.saturating_mul(2).saturating_add(1)) {
            *p = 0x00;
        }
    }
    let open_len = (HID_MAX_COLLECTION_DEPTH + 1).saturating_mul(2);
    assert_eq!(
        parse_report_descriptor(deep.get(..open_len).unwrap_or(&[])),
        Err(Errno::Einval)
    );
}

#[test]
fn rejects_report_size_count_caps_zero_report_id_and_reserved_tags() -> Result<(), Errno> {
    // ReportSize <= 256 allowed; 257 rejected.
    assert!(parse_report_descriptor(&[0x76, 0x00, 0x01, 0x81, 0x02]).is_ok());
    assert_eq!(
        parse_report_descriptor(&[0x76, 0x01, 0x01, 0x81, 0x02]),
        Err(Errno::Einval)
    );

    // ReportCount <= 12288 (0x3000) allowed; 12289 (0x3001) rejected.
    assert!(parse_report_descriptor(&[0x96, 0x00, 0x30, 0x81, 0x02]).is_ok());
    assert_eq!(
        parse_report_descriptor(&[0x96, 0x01, 0x30, 0x81, 0x02]),
        Err(Errno::Einval)
    );

    // ReportId == 0 rejected; ReportId == 1 allowed.
    assert_eq!(
        parse_report_descriptor(&[0x85, 0x00, 0x81, 0x02]),
        Err(Errno::Einval)
    );
    let ok_rid = parse_report_descriptor(&[0x85, 0x01, 0x81, 0x02])?;
    assert!(ok_rid.has_report_id);

    // Reserved tags 0xFC..=0xFF all rejected.
    for prefix in 0xFCu8..=0xFFu8 {
        assert_eq!(
            decode_short_item(&[prefix, 0x00, 0x00, 0x00, 0x00]),
            Err(Errno::Einval)
        );
    }
    Ok(())
}
