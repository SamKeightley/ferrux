#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation USB 2.0 descriptor framing, bounded
//! configuration-tree parsing, setup-packet codecs, endpoint validation,
//! and standard device state machine.

use ferrux_types::{DeterministicHasher, Errno};

// Standard USB descriptor type codes (USB 2.0 spec Table 9-5).
pub const USB_DESC_DEVICE: u8 = 0x01;
pub const USB_DESC_CONFIG: u8 = 0x02;
pub const USB_DESC_STRING: u8 = 0x03;
pub const USB_DESC_INTERFACE: u8 = 0x04;
pub const USB_DESC_ENDPOINT: u8 = 0x05;

// Standard USB request codes (USB 2.0 spec Table 9-4).
pub const USB_REQ_GET_STATUS: u8 = 0x00;
pub const USB_REQ_CLEAR_FEATURE: u8 = 0x01;
pub const USB_REQ_SET_FEATURE: u8 = 0x03;
pub const USB_REQ_SET_ADDRESS: u8 = 0x05;
pub const USB_REQ_GET_DESCRIPTOR: u8 = 0x06;
pub const USB_REQ_SET_DESCRIPTOR: u8 = 0x07;
pub const USB_REQ_GET_CONFIGURATION: u8 = 0x08;
pub const USB_REQ_SET_CONFIGURATION: u8 = 0x09;
pub const USB_REQ_GET_INTERFACE: u8 = 0x0A;
pub const USB_REQ_SET_INTERFACE: u8 = 0x0B;
pub const USB_REQ_SYNCH_FRAME: u8 = 0x0C;

// Exact wire sizes in bytes.
pub const USB_DEVICE_DESC_LEN: usize = 18;
pub const USB_CONFIG_DESC_LEN: usize = 9;
pub const USB_INTERFACE_DESC_LEN: usize = 9;
pub const USB_ENDPOINT_DESC_LEN: usize = 7;
pub const USB_SETUP_PACKET_LEN: usize = 8;

/// Maximum valid 7-bit USB device address.
pub const USB_MAX_ADDRESS: u8 = 127;
/// Maximum valid 4-bit USB endpoint number (`0..=15`).
pub const USB_MAX_ENDPOINT_NUM: u8 = 15;
/// Bitmask for endpoint/setup direction bit (`IN = 1`, `OUT = 0`).
pub const USB_DIR_IN: u8 = 0x80;

fn read_u8(buf: &[u8], idx: usize) -> Result<u8, Errno> {
    buf.get(idx).copied().ok_or(Errno::Einval)
}

fn read_u16_le(buf: &[u8], idx: usize) -> Result<u16, Errno> {
    let end = idx.checked_add(2).ok_or(Errno::Einval)?;
    let slice = buf.get(idx..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

fn check_header(buf: &[u8], expected_len: usize, expected_type: u8) -> Result<(), Errno> {
    if buf.len() < expected_len {
        return Err(Errno::Einval);
    }
    let b_length = usize::from(read_u8(buf, 0)?);
    let b_desc_type = read_u8(buf, 1)?;
    if b_length != expected_len || b_desc_type != expected_type {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// Transfer direction encoded in `bmRequestType` bit 7 or `bEndpointAddress` bit 7.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum UsbDirection {
    HostToDevice,
    DeviceToHost,
}

/// Request type encoded in `bmRequestType` bits `[6:5]`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum UsbRequestType {
    Standard,
    Class,
    Vendor,
    Reserved,
}

/// Request recipient encoded in `bmRequestType` bits `[4:0]`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum UsbRecipient {
    Device,
    Interface,
    Endpoint,
    Other,
    Reserved(u8),
}

/// Endpoint transfer type encoded in `bmAttributes` bits `[1:0]`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum UsbTransferType {
    Control,
    Isochronous,
    Bulk,
    Interrupt,
}

/// USB 2.0 Device Descriptor (18 bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct UsbDeviceDesc {
    pub bcd_usb: u16,
    pub device_class: u8,
    pub device_sub_class: u8,
    pub device_protocol: u8,
    pub max_packet_size0: u8,
    pub id_vendor: u16,
    pub id_product: u16,
    pub bcd_device: u16,
    pub i_manufacturer: u8,
    pub i_product: u8,
    pub i_serial_number: u8,
    pub num_configurations: u8,
}

impl UsbDeviceDesc {
    /// Encodes the descriptor into an 18-byte little-endian wire buffer.
    #[must_use]
    pub const fn encode(&self) -> [u8; USB_DEVICE_DESC_LEN] {
        let usb = self.bcd_usb.to_le_bytes();
        let vid = self.id_vendor.to_le_bytes();
        let pid = self.id_product.to_le_bytes();
        let dev = self.bcd_device.to_le_bytes();
        [
            18,
            USB_DESC_DEVICE,
            usb[0],
            usb[1],
            self.device_class,
            self.device_sub_class,
            self.device_protocol,
            self.max_packet_size0,
            vid[0],
            vid[1],
            pid[0],
            pid[1],
            dev[0],
            dev[1],
            self.i_manufacturer,
            self.i_product,
            self.i_serial_number,
            self.num_configurations,
        ]
    }

    /// Decodes an 18-byte little-endian USB device descriptor, rejecting
    /// truncated inputs or wrong length/type fields with `Errno::Einval`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        check_header(buf, USB_DEVICE_DESC_LEN, USB_DESC_DEVICE)?;
        Ok(Self {
            bcd_usb: read_u16_le(buf, 2)?,
            device_class: read_u8(buf, 4)?,
            device_sub_class: read_u8(buf, 5)?,
            device_protocol: read_u8(buf, 6)?,
            max_packet_size0: read_u8(buf, 7)?,
            id_vendor: read_u16_le(buf, 8)?,
            id_product: read_u16_le(buf, 10)?,
            bcd_device: read_u16_le(buf, 12)?,
            i_manufacturer: read_u8(buf, 14)?,
            i_product: read_u8(buf, 15)?,
            i_serial_number: read_u8(buf, 16)?,
            num_configurations: read_u8(buf, 17)?,
        })
    }

    /// Validates `max_packet_size0` against USB 2.0 allowed values (`8`, `16`, `32`, `64`).
    pub const fn validate_ep0(&self) -> Result<(), Errno> {
        if matches!(self.max_packet_size0, 8 | 16 | 32 | 64) {
            Ok(())
        } else {
            Err(Errno::Einval)
        }
    }
}

/// USB 2.0 Configuration Descriptor (9 bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct UsbConfigDesc {
    pub total_length: u16,
    pub num_interfaces: u8,
    pub configuration_value: u8,
    pub i_configuration: u8,
    pub bm_attributes: u8,
    pub max_power: u8,
}

impl UsbConfigDesc {
    /// Encodes the descriptor into a 9-byte little-endian wire buffer.
    #[must_use]
    pub const fn encode(&self) -> [u8; USB_CONFIG_DESC_LEN] {
        let len = self.total_length.to_le_bytes();
        [
            9,
            USB_DESC_CONFIG,
            len[0],
            len[1],
            self.num_interfaces,
            self.configuration_value,
            self.i_configuration,
            self.bm_attributes,
            self.max_power,
        ]
    }

    /// Decodes a 9-byte little-endian USB configuration descriptor.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        check_header(buf, USB_CONFIG_DESC_LEN, USB_DESC_CONFIG)?;
        Ok(Self {
            total_length: read_u16_le(buf, 2)?,
            num_interfaces: read_u8(buf, 4)?,
            configuration_value: read_u8(buf, 5)?,
            i_configuration: read_u8(buf, 6)?,
            bm_attributes: read_u8(buf, 7)?,
            max_power: read_u8(buf, 8)?,
        })
    }

    /// Returns `true` if bit 6 (`Self-powered`) is set in `bm_attributes`.
    #[must_use]
    pub const fn is_self_powered(&self) -> bool {
        (self.bm_attributes & (1 << 6)) != 0
    }

    /// Returns `true` if bit 5 (`Remote Wakeup`) is set in `bm_attributes`.
    #[must_use]
    pub const fn remote_wakeup(&self) -> bool {
        (self.bm_attributes & (1 << 5)) != 0
    }

    /// Returns the maximum bus power consumption in milliamperes (`bMaxPower * 2`).
    #[must_use]
    pub const fn max_power_ma(&self) -> u16 {
        (self.max_power as u16).saturating_mul(2)
    }
}

/// USB 2.0 Interface Descriptor (9 bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct UsbInterfaceDesc {
    pub interface_number: u8,
    pub alternate_setting: u8,
    pub num_endpoints: u8,
    pub interface_class: u8,
    pub interface_sub_class: u8,
    pub interface_protocol: u8,
    pub i_interface: u8,
}

impl UsbInterfaceDesc {
    /// Encodes the descriptor into a 9-byte little-endian wire buffer.
    #[must_use]
    pub const fn encode(&self) -> [u8; USB_INTERFACE_DESC_LEN] {
        [
            9,
            USB_DESC_INTERFACE,
            self.interface_number,
            self.alternate_setting,
            self.num_endpoints,
            self.interface_class,
            self.interface_sub_class,
            self.interface_protocol,
            self.i_interface,
        ]
    }

    /// Decodes a 9-byte little-endian USB interface descriptor.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        check_header(buf, USB_INTERFACE_DESC_LEN, USB_DESC_INTERFACE)?;
        Ok(Self {
            interface_number: read_u8(buf, 2)?,
            alternate_setting: read_u8(buf, 3)?,
            num_endpoints: read_u8(buf, 4)?,
            interface_class: read_u8(buf, 5)?,
            interface_sub_class: read_u8(buf, 6)?,
            interface_protocol: read_u8(buf, 7)?,
            i_interface: read_u8(buf, 8)?,
        })
    }
}

/// USB 2.0 Endpoint Descriptor (7 bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct UsbEndpointDesc {
    pub endpoint_address: u8,
    pub bm_attributes: u8,
    pub max_packet_size: u16,
    pub interval: u8,
}

impl UsbEndpointDesc {
    /// Encodes the descriptor into a 7-byte little-endian wire buffer.
    #[must_use]
    pub const fn encode(&self) -> [u8; USB_ENDPOINT_DESC_LEN] {
        let mps = self.max_packet_size.to_le_bytes();
        [
            7,
            USB_DESC_ENDPOINT,
            self.endpoint_address,
            self.bm_attributes,
            mps[0],
            mps[1],
            self.interval,
        ]
    }

    /// Decodes a 7-byte little-endian USB endpoint descriptor.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        check_header(buf, USB_ENDPOINT_DESC_LEN, USB_DESC_ENDPOINT)?;
        Ok(Self {
            endpoint_address: read_u8(buf, 2)?,
            bm_attributes: read_u8(buf, 3)?,
            max_packet_size: read_u16_le(buf, 4)?,
            interval: read_u8(buf, 6)?,
        })
    }

    /// Returns the endpoint direction (`bEndpointAddress` bit 7).
    #[must_use]
    pub const fn direction(&self) -> UsbDirection {
        if (self.endpoint_address & USB_DIR_IN) != 0 {
            UsbDirection::DeviceToHost
        } else {
            UsbDirection::HostToDevice
        }
    }

    /// Returns the 4-bit endpoint number (`bEndpointAddress[3:0]`).
    #[must_use]
    pub const fn endpoint_number(&self) -> u8 {
        self.endpoint_address & USB_MAX_ENDPOINT_NUM
    }

    /// Returns the endpoint transfer type (`bmAttributes[1:0]`).
    #[must_use]
    pub const fn transfer_type(&self) -> UsbTransferType {
        match self.bm_attributes & 0x03 {
            0 => UsbTransferType::Control,
            1 => UsbTransferType::Isochronous,
            2 => UsbTransferType::Bulk,
            _ => UsbTransferType::Interrupt,
        }
    }

    /// Returns the maximum packet size in bytes (`wMaxPacketSize[10:0]`).
    #[must_use]
    pub const fn max_packet_size_bytes(&self) -> u16 {
        self.max_packet_size & 0x07FF
    }

    /// Returns the number of additional transactions per microframe (`wMaxPacketSize[12:11]`).
    #[must_use]
    pub const fn additional_transactions(&self) -> u8 {
        ((self.max_packet_size >> 11) & 0x03) as u8
    }

    /// Validates that `max_packet_size_bytes() > 0` and reserved bits in
    /// `bEndpointAddress` (`[6:4]`) are zero.
    pub const fn validate(&self) -> Result<(), Errno> {
        if (self.endpoint_address & 0x70) != 0 || self.max_packet_size_bytes() == 0 {
            return Err(Errno::Einval);
        }
        if self.additional_transactions() > 2 {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Decoded item yielded by [`UsbDescIter`] while walking a bounded USB descriptor buffer.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum UsbDescItem<'a> {
    Device(UsbDeviceDesc),
    Config(UsbConfigDesc),
    Interface(UsbInterfaceDesc),
    Endpoint(UsbEndpointDesc),
    Other { desc_type: u8, bytes: &'a [u8] },
}

/// Zero-allocation bounded iterator over concatenated USB descriptors.
#[derive(Debug, Copy, Clone)]
pub struct UsbDescIter<'a> {
    buf: &'a [u8],
    offset: usize,
    failed: bool,
}

impl UsbDescIter<'_> {
    /// Returns `true` if traversal stopped because a malformed or truncated descriptor was seen.
    #[must_use]
    pub const fn had_error(&self) -> bool {
        self.failed
    }
}

/// Creates a bounded iterator over concatenated USB descriptors in `buf`.
#[must_use]
pub const fn iter_descriptors(buf: &[u8]) -> UsbDescIter<'_> {
    UsbDescIter {
        buf,
        offset: 0,
        failed: false,
    }
}

impl<'a> Iterator for UsbDescIter<'a> {
    type Item = UsbDescItem<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.offset >= self.buf.len() {
            return None;
        }
        let rest = self.buf.get(self.offset..)?;
        let raw_len = *rest.first()?;
        let desc_len = usize::from(raw_len);
        if desc_len < 2 || desc_len > rest.len() {
            self.failed = true;
            return None;
        }
        let desc_type = *rest.get(1)?;
        let slice = rest.get(..desc_len)?;

        let item = match desc_type {
            USB_DESC_DEVICE => match UsbDeviceDesc::decode(slice) {
                Ok(d) => UsbDescItem::Device(d),
                Err(_) => {
                    self.failed = true;
                    return None;
                }
            },
            USB_DESC_CONFIG => match UsbConfigDesc::decode(slice) {
                Ok(c) => UsbDescItem::Config(c),
                Err(_) => {
                    self.failed = true;
                    return None;
                }
            },
            USB_DESC_INTERFACE => match UsbInterfaceDesc::decode(slice) {
                Ok(i) => UsbDescItem::Interface(i),
                Err(_) => {
                    self.failed = true;
                    return None;
                }
            },
            USB_DESC_ENDPOINT => match UsbEndpointDesc::decode(slice) {
                Ok(e) => UsbDescItem::Endpoint(e),
                Err(_) => {
                    self.failed = true;
                    return None;
                }
            },
            other => UsbDescItem::Other {
                desc_type: other,
                bytes: slice,
            },
        };

        self.offset = self.offset.checked_add(desc_len)?;
        Some(item)
    }
}

/// Validates a complete configuration descriptor bundle: `buf` must begin with a
/// valid [`UsbConfigDesc`] whose `wTotalLength` fits within `buf`, and every
/// nested descriptor must be well-formed without truncation or zero length.
///
/// Returns `(config_desc, total_descriptor_count)`.
pub fn validate_config_bundle(buf: &[u8]) -> Result<(UsbConfigDesc, usize), Errno> {
    let cfg = UsbConfigDesc::decode(buf)?;
    let total_len = usize::from(cfg.total_length);
    if total_len < USB_CONFIG_DESC_LEN || total_len > buf.len() {
        return Err(Errno::Einval);
    }
    let bounded = buf.get(..total_len).ok_or(Errno::Einval)?;
    let mut iter = iter_descriptors(bounded);
    let mut count = 0usize;
    while iter.next().is_some() {
        count = count.saturating_add(1);
    }
    if iter.had_error() {
        return Err(Errno::Einval);
    }
    Ok((cfg, count))
}

/// USB 2.0 Control Transfer Setup Packet (8 bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct UsbSetupPacket {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
}

impl UsbSetupPacket {
    /// Encodes the setup packet into an 8-byte little-endian wire buffer.
    #[must_use]
    pub const fn encode(&self) -> [u8; USB_SETUP_PACKET_LEN] {
        let val = self.w_value.to_le_bytes();
        let idx = self.w_index.to_le_bytes();
        let len = self.w_length.to_le_bytes();
        [
            self.bm_request_type,
            self.b_request,
            val[0],
            val[1],
            idx[0],
            idx[1],
            len[0],
            len[1],
        ]
    }

    /// Decodes an 8-byte little-endian USB setup packet, rejecting truncated
    /// buffers with `Errno::Einval`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < USB_SETUP_PACKET_LEN {
            return Err(Errno::Einval);
        }
        Ok(Self {
            bm_request_type: read_u8(buf, 0)?,
            b_request: read_u8(buf, 1)?,
            w_value: read_u16_le(buf, 2)?,
            w_index: read_u16_le(buf, 4)?,
            w_length: read_u16_le(buf, 6)?,
        })
    }

    /// Returns the data-stage direction (`bmRequestType` bit 7).
    #[must_use]
    pub const fn direction(&self) -> UsbDirection {
        if (self.bm_request_type & USB_DIR_IN) != 0 {
            UsbDirection::DeviceToHost
        } else {
            UsbDirection::HostToDevice
        }
    }

    /// Returns the request type (`bmRequestType[6:5]`).
    #[must_use]
    pub const fn request_type(&self) -> UsbRequestType {
        match (self.bm_request_type >> 5) & 0x03 {
            0 => UsbRequestType::Standard,
            1 => UsbRequestType::Class,
            2 => UsbRequestType::Vendor,
            _ => UsbRequestType::Reserved,
        }
    }

    /// Returns the request recipient (`bmRequestType[4:0]`).
    #[must_use]
    pub const fn recipient(&self) -> UsbRecipient {
        match self.bm_request_type & 0x1F {
            0 => UsbRecipient::Device,
            1 => UsbRecipient::Interface,
            2 => UsbRecipient::Endpoint,
            3 => UsbRecipient::Other,
            other => UsbRecipient::Reserved(other),
        }
    }
}

/// Standard USB 2.0 device lifecycle states (USB 2.0 spec Section 9.1).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum UsbDeviceState {
    Attached,
    Powered,
    Default,
    Addressed,
    Configured,
    Suspended,
}

impl UsbDeviceState {
    const fn tag(self) -> u32 {
        match self {
            Self::Attached => 0,
            Self::Powered => 1,
            Self::Default => 2,
            Self::Addressed => 3,
            Self::Configured => 4,
            Self::Suspended => 5,
        }
    }
}

/// Deterministic USB 2.0 device state machine enforcing valid transitions.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct UsbDeviceFsm {
    state: UsbDeviceState,
    address: u8,
    configuration: u8,
    resume_state: Option<UsbDeviceState>,
    transition_count: u64,
}

impl Default for UsbDeviceFsm {
    fn default() -> Self {
        Self::new()
    }
}

impl UsbDeviceFsm {
    /// Creates a newly attached (unpowered) USB device state machine.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: UsbDeviceState::Attached,
            address: 0,
            configuration: 0,
            resume_state: None,
            transition_count: 0,
        }
    }

    #[must_use]
    pub const fn state(&self) -> UsbDeviceState {
        self.state
    }

    #[must_use]
    pub const fn address(&self) -> u8 {
        self.address
    }

    #[must_use]
    pub const fn configuration(&self) -> u8 {
        self.configuration
    }

    #[must_use]
    pub const fn transition_count(&self) -> u64 {
        self.transition_count
    }

    /// Powers on an `Attached` device, moving it to `Powered`.
    pub fn power_on(&mut self) -> Result<UsbDeviceState, Errno> {
        if self.state != UsbDeviceState::Attached {
            return Err(Errno::Einval);
        }
        self.state = UsbDeviceState::Powered;
        self.transition_count = self.transition_count.saturating_add(1);
        Ok(self.state)
    }

    /// Applies a USB bus reset, returning any powered/active/suspended device
    /// to the `Default` state with address 0 and configuration 0.
    pub fn reset(&mut self) -> Result<UsbDeviceState, Errno> {
        if self.state == UsbDeviceState::Attached {
            return Err(Errno::Einval);
        }
        self.state = UsbDeviceState::Default;
        self.address = 0;
        self.configuration = 0;
        self.resume_state = None;
        self.transition_count = self.transition_count.saturating_add(1);
        Ok(self.state)
    }

    /// Handles `SET_ADDRESS` in `Default` or `Addressed` state.
    pub fn set_address(&mut self, addr: u8) -> Result<UsbDeviceState, Errno> {
        if addr > USB_MAX_ADDRESS {
            return Err(Errno::Einval);
        }
        match self.state {
            UsbDeviceState::Default => {
                if addr == 0 {
                    return Err(Errno::Einval);
                }
                self.address = addr;
                self.state = UsbDeviceState::Addressed;
            }
            UsbDeviceState::Addressed => {
                self.address = addr;
                self.state = if addr == 0 {
                    UsbDeviceState::Default
                } else {
                    UsbDeviceState::Addressed
                };
            }
            _ => return Err(Errno::Einval),
        }
        self.transition_count = self.transition_count.saturating_add(1);
        Ok(self.state)
    }

    /// Handles `SET_CONFIGURATION` in `Addressed` or `Configured` state.
    pub fn set_configuration(&mut self, cfg: u8) -> Result<UsbDeviceState, Errno> {
        match self.state {
            UsbDeviceState::Addressed | UsbDeviceState::Configured => {
                self.configuration = cfg;
                self.state = if cfg == 0 {
                    UsbDeviceState::Addressed
                } else {
                    UsbDeviceState::Configured
                };
            }
            _ => return Err(Errno::Einval),
        }
        self.transition_count = self.transition_count.saturating_add(1);
        Ok(self.state)
    }

    /// Enters `Suspended` state from any powered or active state.
    pub fn suspend(&mut self) -> Result<UsbDeviceState, Errno> {
        if matches!(
            self.state,
            UsbDeviceState::Attached | UsbDeviceState::Suspended
        ) {
            return Err(Errno::Einval);
        }
        self.resume_state = Some(self.state);
        self.state = UsbDeviceState::Suspended;
        self.transition_count = self.transition_count.saturating_add(1);
        Ok(self.state)
    }

    /// Resumes a `Suspended` device back to its prior state.
    pub fn resume(&mut self) -> Result<UsbDeviceState, Errno> {
        if self.state != UsbDeviceState::Suspended {
            return Err(Errno::Einval);
        }
        let prev = self.resume_state.take().ok_or(Errno::Einval)?;
        self.state = prev;
        self.transition_count = self.transition_count.saturating_add(1);
        Ok(self.state)
    }

    /// Detaches the device, resetting it to `Attached`.
    pub fn detach(&mut self) -> UsbDeviceState {
        self.state = UsbDeviceState::Attached;
        self.address = 0;
        self.configuration = 0;
        self.resume_state = None;
        self.transition_count = self.transition_count.saturating_add(1);
        self.state
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the device FSM state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.state.tag());
        h.write_u32(u32::from(self.address));
        h.write_u32(u32::from(self.configuration));
        match self.resume_state {
            None => h.write_u32(0),
            Some(s) => {
                h.write_u32(1);
                h.write_u32(s.tag());
            }
        }
        h.write_u64(self.transition_count);
        h.finish()
    }
}
