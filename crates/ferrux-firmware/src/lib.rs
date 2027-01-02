// SPDX-License-Identifier: GPL-2.0-only
//! Consolidated firmware subsystem primitives for Ferrux (`efivar`, `kexec`, `smbios`, `tpm`).

#![no_std]
#![forbid(unsafe_code)]

pub mod efivar;
pub mod kexec;
pub mod smbios;
pub mod tpm;
