//! Deterministic, fixed-capacity Linux kernel keyring subsystem for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap model of:
//! - Key types: [`KeyType::User`] (`"user"`) and [`KeyType::Keyring`] (`"keyring"`)
//! - Unique monotonic [`KeySerial`] identifiers
//! - Linux-compatible [`KeyPerm`] bitmask (possessor/user/group/other for
//!   view/read/write/search/link/setattr)
//! - Optional expiration timestamp ([`LogicalTick`])
//! - Operations: `add_key`, `request_key`, `read`, `update`, `revoke`, `invalidate`,
//!   `link`, and `unlink` returning explicit [`KeyError`] codes
//! - Deterministic [`KeyringTable::hash_state`] helper for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

use ferrux_types::{DeterministicHasher, Gid, LogicalTick, Uid};

/// Maximum length in bytes of a key description.
pub const MAX_DESC_LEN: usize = 64;
/// Maximum length in bytes of a `user` key payload.
pub const MAX_PAYLOAD_LEN: usize = 256;
/// Maximum number of child key links stored inside a single `keyring`.
pub const MAX_LINKS_PER_KEYRING: usize = 16;
/// Default fixed capacity for [`KeyringTable`].
pub const DEFAULT_KEYRING_CAPACITY: usize = 64;
/// Maximum recursion depth when searching nested keyrings in `request_key`.
pub const MAX_SEARCH_DEPTH: usize = 8;

/// Possessor permission bits (`include/uapi/linux/keyctl.h` / `include/linux/key.h`).
pub const KEY_POS_VIEW: u32 = 0x0100_0000;
pub const KEY_POS_READ: u32 = 0x0200_0000;
pub const KEY_POS_WRITE: u32 = 0x0400_0000;
pub const KEY_POS_SEARCH: u32 = 0x0800_0000;
pub const KEY_POS_LINK: u32 = 0x1000_0000;
pub const KEY_POS_SETATTR: u32 = 0x2000_0000;
pub const KEY_POS_ALL: u32 = 0x3f00_0000;

/// Owner (user) permission bits.
pub const KEY_USR_VIEW: u32 = 0x0001_0000;
pub const KEY_USR_READ: u32 = 0x0002_0000;
pub const KEY_USR_WRITE: u32 = 0x0004_0000;
pub const KEY_USR_SEARCH: u32 = 0x0008_0000;
pub const KEY_USR_LINK: u32 = 0x0010_0000;
pub const KEY_USR_SETATTR: u32 = 0x0020_0000;
pub const KEY_USR_ALL: u32 = 0x003f_0000;

/// Group permission bits.
pub const KEY_GRP_VIEW: u32 = 0x0000_0100;
pub const KEY_GRP_READ: u32 = 0x0000_0200;
pub const KEY_GRP_WRITE: u32 = 0x0000_0400;
pub const KEY_GRP_SEARCH: u32 = 0x0000_0800;
pub const KEY_GRP_LINK: u32 = 0x0000_1000;
pub const KEY_GRP_SETATTR: u32 = 0x0000_2000;
pub const KEY_GRP_ALL: u32 = 0x0000_3f00;

/// Other permission bits.
pub const KEY_OTH_VIEW: u32 = 0x0000_0001;
pub const KEY_OTH_READ: u32 = 0x0000_0002;
pub const KEY_OTH_WRITE: u32 = 0x0000_0004;
pub const KEY_OTH_SEARCH: u32 = 0x0000_0008;
pub const KEY_OTH_LINK: u32 = 0x0000_0010;
pub const KEY_OTH_SETATTR: u32 = 0x0000_0020;
pub const KEY_OTH_ALL: u32 = 0x0000_003f;

const KEY_PERM_VALID_MASK: u32 = KEY_POS_ALL | KEY_USR_ALL | KEY_GRP_ALL | KEY_OTH_ALL;

/// Explicit Linux keyring error codes.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum KeyError {
    /// Permission denied (`EACCES`).
    Eacces = 13,
    /// Invalid argument (`EINVAL`).
    Einval = 22,
    /// No space left in fixed-capacity keyring or table (`ENOSPC`).
    Enospc = 28,
    /// Linking keyrings would create a cycle (`EDEADLK`).
    Edeadlk = 35,
    /// Required key not available (`ENOKEY`).
    Enokey = 126,
    /// Key has expired (`EKEYEXPIRED`).
    Ekeyexpired = 127,
    /// Key has been revoked (`EKEYREVOKED`).
    Ekeyrevoked = 128,
}

impl KeyError {
    /// Returns the negative Linux ABI syscall return value (`-errno`).
    #[must_use]
    pub const fn to_kernel_ret(self) -> isize {
        match self {
            Self::Eacces => -13,
            Self::Einval => -22,
            Self::Enospc => -28,
            Self::Edeadlk => -35,
            Self::Enokey => -126,
            Self::Ekeyexpired => -127,
            Self::Ekeyrevoked => -128,
        }
    }
}

/// Supported Linux kernel key types.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyType {
    /// Arbitrary user-supplied payload (`"user"`).
    User = 1,
    /// Container of links to other keys (`"keyring"`).
    Keyring = 2,
}

impl KeyType {
    /// Parses a Linux key type name (`"user"` or `"keyring"`).
    pub fn from_name(name: &str) -> Result<Self, KeyError> {
        match name {
            "user" => Ok(Self::User),
            "keyring" => Ok(Self::Keyring),
            _ => Err(KeyError::Einval),
        }
    }

    /// Returns the canonical Linux key type name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Keyring => "keyring",
        }
    }
}

/// Unique non-zero serial identifier assigned to each key.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeySerial(pub u32);

impl KeySerial {
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Individual access right within a [`KeyPerm`] class.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum PermRight {
    View,
    Read,
    Write,
    Search,
    Link,
    SetAttr,
}

impl PermRight {
    const fn bit_in_lane(self) -> u32 {
        match self {
            Self::View => 0x01,
            Self::Read => 0x02,
            Self::Write => 0x04,
            Self::Search => 0x08,
            Self::Link => 0x10,
            Self::SetAttr => 0x20,
        }
    }
}

/// Caller credentials evaluated against a key's owner, group, and [`KeyPerm`] bitmask.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct KeyCreds {
    pub uid: Uid,
    pub gid: Gid,
}

/// Linux keyring permission bitmask (`possessor | user | group | other`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct KeyPerm(u32);

impl KeyPerm {
    /// Decodes a raw `key_perm_t` bitmask, rejecting unknown bits with [`KeyError::Einval`].
    pub const fn from_raw(raw: u32) -> Result<Self, KeyError> {
        if (raw & !KEY_PERM_VALID_MASK) != 0 {
            return Err(KeyError::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Evaluates whether `creds` (with optional possession) holds `right` on a key owned by
    /// `(owner_uid, owner_gid)`.
    ///
    /// Follows Linux `key_task_permission`: possessor bits grant access if `possessed` is true;
    /// otherwise the single most-specific matching class (`user`, then `group`, then `other`)
    /// is checked.
    #[must_use]
    pub fn allows(
        self,
        right: PermRight,
        owner_uid: Uid,
        owner_gid: Gid,
        creds: KeyCreds,
        possessed: bool,
    ) -> bool {
        let bit = right.bit_in_lane();
        if possessed && ((self.0 >> 24) & bit) != 0 {
            return true;
        }
        let lane = if creds.uid == owner_uid {
            self.0 >> 16
        } else if creds.gid == owner_gid {
            self.0 >> 8
        } else {
            self.0
        };
        (lane & bit) != 0
    }
}

fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = black_box(0u8);
    }
    black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

#[derive(Debug)]
struct KeyEntry {
    serial: KeySerial,
    key_type: KeyType,
    uid: Uid,
    gid: Gid,
    perm: KeyPerm,
    revoked: bool,
    expires_at: Option<LogicalTick>,
    desc: [u8; MAX_DESC_LEN],
    desc_len: usize,
    payload: [u8; MAX_PAYLOAD_LEN],
    payload_len: usize,
    links: [Option<KeySerial>; MAX_LINKS_PER_KEYRING],
    link_count: usize,
}

impl Drop for KeyEntry {
    fn drop(&mut self) {
        self.zeroize_payload();
    }
}

impl KeyEntry {
    fn zeroize_payload(&mut self) {
        zeroize_bytes(&mut self.payload);
        self.payload_len = 0;
    }

    fn desc_bytes(&self) -> &[u8] {
        self.desc.get(..self.desc_len).unwrap_or(&[])
    }

    fn payload_bytes(&self) -> &[u8] {
        self.payload.get(..self.payload_len).unwrap_or(&[])
    }

    fn is_expired(&self, now: LogicalTick) -> bool {
        match self.expires_at {
            Some(exp) => now.0 >= exp.0,
            None => false,
        }
    }

    fn check_alive(&self, now: LogicalTick) -> Result<(), KeyError> {
        if self.revoked {
            return Err(KeyError::Ekeyrevoked);
        }
        if self.is_expired(now) {
            return Err(KeyError::Ekeyexpired);
        }
        Ok(())
    }

    fn check_perm(
        &self,
        right: PermRight,
        creds: KeyCreds,
        possessed: bool,
    ) -> Result<(), KeyError> {
        if self
            .perm
            .allows(right, self.uid, self.gid, creds, possessed)
        {
            Ok(())
        } else {
            Err(KeyError::Eacces)
        }
    }

    fn has_link(&self, target: KeySerial) -> bool {
        self.links.contains(&Some(target))
    }

    fn add_link(&mut self, target: KeySerial) -> Result<(), KeyError> {
        if self.has_link(target) {
            return Ok(());
        }
        for slot in &mut self.links {
            if slot.is_none() {
                *slot = Some(target);
                self.link_count = self.link_count.saturating_add(1);
                return Ok(());
            }
        }
        Err(KeyError::Enospc)
    }

    fn remove_link(&mut self, target: KeySerial) -> bool {
        for slot in &mut self.links {
            if *slot == Some(target) {
                *slot = None;
                self.link_count = self.link_count.saturating_sub(1);
                return true;
            }
        }
        false
    }
}

fn copy_into_fixed<const M: usize>(dst: &mut [u8; M], src: &[u8]) -> Result<usize, KeyError> {
    if src.len() > M {
        return Err(KeyError::Enospc);
    }
    dst.fill(0);
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d = *s;
    }
    Ok(src.len())
}

fn copy_slice(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d = *s;
    }
}

/// Deterministic, fixed-capacity kernel keyring table.
#[derive(Debug)]
pub struct KeyringTable<const N: usize = DEFAULT_KEYRING_CAPACITY> {
    slots: [Option<KeyEntry>; N],
    len: usize,
    next_serial: u32,
    now_tick: LogicalTick,
}

impl<const N: usize> Default for KeyringTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> KeyringTable<N> {
    /// Creates an empty keyring table starting at logical tick `0` and serial `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            len: 0,
            next_serial: 1,
            now_tick: LogicalTick(0),
        }
    }

    /// Returns the number of live keys in the table.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no keys are stored in the table.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed maximum capacity of this table.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns the current logical tick used for expiry evaluation.
    #[must_use]
    pub const fn now(&self) -> LogicalTick {
        self.now_tick
    }

    /// Sets the current logical tick explicitly.
    pub fn set_tick(&mut self, tick: LogicalTick) {
        self.now_tick = tick;
    }

    /// Advances the current logical tick by `delta_ns` (saturating at `u64::MAX`).
    pub fn advance_tick(&mut self, delta_ns: u64) {
        self.now_tick = LogicalTick(self.now_tick.0.saturating_add(delta_ns));
    }

    fn find_slot_index(&self, serial: KeySerial) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some(entry) if entry.serial == serial))
    }

    fn get_entry(&self, serial: KeySerial) -> Result<&KeyEntry, KeyError> {
        let idx = self.find_slot_index(serial).ok_or(KeyError::Enokey)?;
        self.slots
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(KeyError::Enokey)
    }

    fn get_entry_mut(&mut self, serial: KeySerial) -> Result<&mut KeyEntry, KeyError> {
        let idx = self.find_slot_index(serial).ok_or(KeyError::Enokey)?;
        self.slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(KeyError::Enokey)
    }

    fn find_free_slot(&self) -> Result<usize, KeyError> {
        self.slots
            .iter()
            .position(Option::is_none)
            .ok_or(KeyError::Enospc)
    }

    fn alloc_serial(&mut self) -> Result<KeySerial, KeyError> {
        let serial = self.next_serial;
        let next = serial.checked_add(1).ok_or(KeyError::Enospc)?;
        self.next_serial = next;
        Ok(KeySerial(serial))
    }

    /// Creates a new key (`add_key(2)`) and optionally links it into `keyring`.
    ///
    /// Fails atomically with `ENOSPC` if the table or target keyring is full, `EINVAL` for
    /// empty descriptions / payload on a keyring / non-keyring target, `ENOKEY` if the target
    /// keyring does not exist, `EKEYREVOKED` / `EKEYEXPIRED` if the target keyring is inactive,
    /// or `EACCES` if `creds` lacks `Write` permission on the target keyring.
    #[allow(clippy::too_many_arguments)]
    pub fn add_key(
        &mut self,
        key_type: KeyType,
        description: &str,
        payload: &[u8],
        keyring: Option<KeySerial>,
        perm: KeyPerm,
        creds: KeyCreds,
        expires_at: Option<LogicalTick>,
    ) -> Result<KeySerial, KeyError> {
        if description.is_empty() || description.len() > MAX_DESC_LEN {
            return Err(KeyError::Einval);
        }
        if key_type == KeyType::Keyring && !payload.is_empty() {
            return Err(KeyError::Einval);
        }
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(KeyError::Enospc);
        }

        // Validate target keyring before mutating table state.
        if let Some(kr_serial) = keyring {
            let kr = self.get_entry(kr_serial)?;
            if kr.key_type != KeyType::Keyring {
                return Err(KeyError::Einval);
            }
            kr.check_alive(self.now_tick)?;
            kr.check_perm(PermRight::Write, creds, false)?;
            if kr.link_count >= MAX_LINKS_PER_KEYRING {
                return Err(KeyError::Enospc);
            }
        }

        let free_idx = self.find_free_slot()?;
        let mut desc = [0u8; MAX_DESC_LEN];
        let desc_len = copy_into_fixed(&mut desc, description.as_bytes())?;
        let mut payload_buf = [0u8; MAX_PAYLOAD_LEN];
        let payload_len = copy_into_fixed(&mut payload_buf, payload)?;

        let serial = self.alloc_serial()?;
        let entry = KeyEntry {
            serial,
            key_type,
            uid: creds.uid,
            gid: creds.gid,
            perm,
            revoked: false,
            expires_at,
            desc,
            desc_len,
            payload: payload_buf,
            payload_len,
            links: [None; MAX_LINKS_PER_KEYRING],
            link_count: 0,
        };

        if let Some(slot) = self.slots.get_mut(free_idx) {
            *slot = Some(entry);
            self.len = self.len.saturating_add(1);
        } else {
            return Err(KeyError::Enospc);
        }

        if let Some(kr_serial) = keyring {
            let kr = self.get_entry_mut(kr_serial)?;
            kr.add_link(serial)?;
        }

        Ok(serial)
    }

    /// Searches `keyring` recursively (up to [`MAX_SEARCH_DEPTH`]) for a key matching
    /// `key_type` and `description` (`request_key(2)`), without assuming possession.
    pub fn request_key(
        &self,
        key_type: KeyType,
        description: &str,
        keyring: KeySerial,
        creds: KeyCreds,
    ) -> Result<KeySerial, KeyError> {
        self.request_key_with_possession(key_type, description, keyring, creds, false)
    }

    /// Searches `keyring` recursively (up to [`MAX_SEARCH_DEPTH`]) for a key matching
    /// `key_type` and `description` with an explicit `possessed` indicator.
    pub fn request_key_with_possession(
        &self,
        key_type: KeyType,
        description: &str,
        keyring: KeySerial,
        creds: KeyCreds,
        possessed: bool,
    ) -> Result<KeySerial, KeyError> {
        if description.is_empty() || description.len() > MAX_DESC_LEN {
            return Err(KeyError::Einval);
        }
        self.search_keyring(
            key_type,
            description.as_bytes(),
            keyring,
            creds,
            possessed,
            0,
        )
    }

    fn search_keyring(
        &self,
        key_type: KeyType,
        desc: &[u8],
        kr_serial: KeySerial,
        creds: KeyCreds,
        possessed: bool,
        depth: usize,
    ) -> Result<KeySerial, KeyError> {
        if depth > MAX_SEARCH_DEPTH {
            return Err(KeyError::Enokey);
        }
        let kr = self.get_entry(kr_serial)?;
        if kr.key_type != KeyType::Keyring {
            return Err(KeyError::Einval);
        }
        kr.check_alive(self.now_tick)?;
        kr.check_perm(PermRight::Search, creds, possessed)?;

        for child in kr.links.iter().flatten() {
            let Ok(entry) = self.get_entry(*child) else {
                continue;
            };
            if entry.key_type == key_type && entry.desc_bytes() == desc {
                entry.check_alive(self.now_tick)?;
                entry.check_perm(PermRight::Search, creds, possessed)?;
                return Ok(entry.serial);
            }
        }

        for child in kr.links.iter().flatten() {
            let Ok(entry) = self.get_entry(*child) else {
                continue;
            };
            if entry.key_type == KeyType::Keyring
                && entry.check_alive(self.now_tick).is_ok()
                && entry
                    .check_perm(PermRight::Search, creds, possessed)
                    .is_ok()
            {
                let next_depth = depth.saturating_add(1);
                match self.search_keyring(key_type, desc, *child, creds, possessed, next_depth) {
                    Ok(found) => return Ok(found),
                    Err(KeyError::Enokey) => continue,
                    Err(other) => return Err(other),
                }
            }
        }

        Err(KeyError::Enokey)
    }

    /// Reads a key's payload (for `user` keys) or linked serials in little-endian `u32` format
    /// (for `keyring` keys), returning the full payload byte length.
    pub fn read(
        &self,
        serial: KeySerial,
        out: &mut [u8],
        creds: KeyCreds,
        possessed: bool,
    ) -> Result<usize, KeyError> {
        let entry = self.get_entry(serial)?;
        entry.check_alive(self.now_tick)?;
        entry.check_perm(PermRight::Read, creds, possessed)?;

        match entry.key_type {
            KeyType::User => {
                let src = entry.payload_bytes();
                copy_slice(out, src);
                Ok(src.len())
            }
            KeyType::Keyring => {
                let total_bytes = entry.link_count.saturating_mul(4);
                let mut offset: usize = 0;
                for link in entry.links.iter().flatten() {
                    let bytes = link.raw().to_le_bytes();
                    if let Some(dst) = out.get_mut(offset..offset.saturating_add(4)) {
                        copy_slice(dst, &bytes);
                    }
                    offset = offset.saturating_add(4);
                }
                Ok(total_bytes)
            }
        }
    }

    /// Replaces the payload of a `user` key, zeroizing prior payload bytes first.
    pub fn update(
        &mut self,
        serial: KeySerial,
        payload: &[u8],
        creds: KeyCreds,
        possessed: bool,
    ) -> Result<(), KeyError> {
        let now = self.now_tick;
        let entry = self.get_entry_mut(serial)?;
        if entry.key_type != KeyType::User {
            return Err(KeyError::Einval);
        }
        entry.check_alive(now)?;
        entry.check_perm(PermRight::Write, creds, possessed)?;
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(KeyError::Enospc);
        }
        entry.zeroize_payload();
        let len = copy_into_fixed(&mut entry.payload, payload)?;
        entry.payload_len = len;
        Ok(())
    }

    /// Marks a key as revoked and zeroizes its payload. Requires `Write` or `SetAttr` permission.
    pub fn revoke(
        &mut self,
        serial: KeySerial,
        creds: KeyCreds,
        possessed: bool,
    ) -> Result<(), KeyError> {
        let entry = self.get_entry_mut(serial)?;
        let allowed = entry
            .perm
            .allows(PermRight::Write, entry.uid, entry.gid, creds, possessed)
            || entry
                .perm
                .allows(PermRight::SetAttr, entry.uid, entry.gid, creds, possessed);
        if !allowed {
            return Err(KeyError::Eacces);
        }
        entry.zeroize_payload();
        entry.revoked = true;
        Ok(())
    }

    /// Invalidates, zeroizes, and removes a key from the table and from all keyrings linking to it.
    /// Requires `Search` permission.
    pub fn invalidate(
        &mut self,
        serial: KeySerial,
        creds: KeyCreds,
        possessed: bool,
    ) -> Result<(), KeyError> {
        let idx = self.find_slot_index(serial).ok_or(KeyError::Enokey)?;
        if let Some(entry) = self.slots.get(idx).and_then(Option::as_ref) {
            entry.check_perm(PermRight::Search, creds, possessed)?;
        } else {
            return Err(KeyError::Enokey);
        }

        if let Some(slot) = self.slots.get_mut(idx) {
            if let Some(entry) = slot.as_mut() {
                entry.zeroize_payload();
            }
            *slot = None;
            self.len = self.len.saturating_sub(1);
        }
        for entry in self.slots.iter_mut().flatten() {
            if entry.key_type == KeyType::Keyring {
                entry.remove_link(serial);
            }
        }
        Ok(())
    }

    /// Returns `true` if `target` is reachable from `start` by traversing keyring links.
    fn keyring_reaches(&self, start: KeySerial, target: KeySerial) -> bool {
        if start == target {
            return true;
        }
        let mut visited = [false; N];
        let mut stack = [KeySerial(0); N];
        let mut top = 0usize;

        if let Some(start_idx) = self.find_slot_index(start) {
            if let Some(v) = visited.get_mut(start_idx) {
                *v = true;
            }
            if let Some(s) = stack.get_mut(top) {
                *s = start;
                top = top.saturating_add(1);
            }
        } else {
            return false;
        }

        while top > 0 {
            top = top.saturating_sub(1);
            let Some(&cur) = stack.get(top) else {
                break;
            };
            let Ok(entry) = self.get_entry(cur) else {
                continue;
            };
            if entry.key_type != KeyType::Keyring {
                continue;
            }
            for &child in entry.links.iter().flatten() {
                if child == target {
                    return true;
                }
                if let Some(child_idx) = self.find_slot_index(child)
                    && let Some(vis) = visited.get_mut(child_idx)
                    && !*vis
                {
                    *vis = true;
                    if let Some(s) = stack.get_mut(top) {
                        *s = child;
                        top = top.saturating_add(1);
                    }
                }
            }
        }
        false
    }

    /// Links `key` into `keyring`. Requires `Link` permission on `key` and `Write` on `keyring`.
    ///
    /// Rejects self-links and multi-hop keyring cycles with [`KeyError::Edeadlk`].
    pub fn link(
        &mut self,
        key: KeySerial,
        keyring: KeySerial,
        creds: KeyCreds,
        possessed: bool,
    ) -> Result<(), KeyError> {
        if key == keyring {
            return Err(KeyError::Edeadlk);
        }
        let now = self.now_tick;
        let is_target_keyring = {
            let target = self.get_entry(key)?;
            target.check_alive(now)?;
            target.check_perm(PermRight::Link, creds, possessed)?;
            target.key_type == KeyType::Keyring
        };
        {
            let kr = self.get_entry(keyring)?;
            if kr.key_type != KeyType::Keyring {
                return Err(KeyError::Einval);
            }
            kr.check_alive(now)?;
            kr.check_perm(PermRight::Write, creds, possessed)?;
        }
        if is_target_keyring && self.keyring_reaches(key, keyring) {
            return Err(KeyError::Edeadlk);
        }
        let kr = self.get_entry_mut(keyring)?;
        kr.add_link(key)
    }

    /// Unlinks `key` from `keyring`. Requires `Write` permission on `keyring`.
    pub fn unlink(
        &mut self,
        key: KeySerial,
        keyring: KeySerial,
        creds: KeyCreds,
        possessed: bool,
    ) -> Result<(), KeyError> {
        let now = self.now_tick;
        let kr = self.get_entry_mut(keyring)?;
        if kr.key_type != KeyType::Keyring {
            return Err(KeyError::Einval);
        }
        kr.check_alive(now)?;
        kr.check_perm(PermRight::Write, creds, possessed)?;
        if kr.remove_link(key) {
            Ok(())
        } else {
            Err(KeyError::Enokey)
        }
    }

    /// Computes a deterministic FNV-1a 64-bit hash of the entire keyring table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(self.now_tick.0);
        h.write_u32(self.next_serial);
        h.write_u64(self.len as u64);
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot {
                h.write_u64(idx as u64);
                h.write_u32(entry.serial.raw());
                h.write_bytes(&[entry.key_type as u8, u8::from(entry.revoked)]);
                h.write_u32(entry.uid.0);
                h.write_u32(entry.gid.0);
                h.write_u32(entry.perm.bits());
                match entry.expires_at {
                    Some(exp) => {
                        h.write_bytes(&[1]);
                        h.write_u64(exp.0);
                    }
                    None => h.write_bytes(&[0]),
                }
                h.write_u64(entry.desc_len as u64);
                h.write_bytes(entry.desc_bytes());
                h.write_u64(entry.payload_len as u64);
                h.write_bytes(entry.payload_bytes());
                h.write_u64(entry.link_count as u64);
                for link in entry.links.iter().flatten() {
                    h.write_u32(link.raw());
                }
            }
        }
        h.finish()
    }
}
