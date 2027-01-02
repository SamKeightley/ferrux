#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Ring-B AArch64 hardware layout builders and deterministic mock backend.
//!
//! All types in this crate are pure `#![no_std]`, `#![forbid(unsafe_code)]`, and zero-allocation
//! value builders for ARMv8-A (4 KiB translation granule) paging descriptors, system registers,
//! GICv3 distributor/redistributor MMIO layouts, PL011 UART MMIO layouts, and a deterministic
//! mock [`ferrux_hal_tcb::PageTableContract`] backend for host/simulation verification.

mod backend;
mod gicv3;
mod mmu;
pub mod pl011;
mod sysreg;

pub use backend::{Aarch64MockBackend, MappingEntry};
pub use gicv3::{GicdLayout, GicrLayout, Gicv3State, gicd, gicr};
pub use mmu::{
    AccessPermission, DESC_AF, DESC_AP_MASK, DESC_AP_SHIFT, DESC_ATTR_IDX_MASK,
    DESC_ATTR_IDX_SHIFT, DESC_CONTIGUOUS, DESC_DBM, DESC_NG, DESC_PXN, DESC_SH_MASK, DESC_SH_SHIFT,
    DESC_TABLE_OR_PAGE, DESC_UXN, DESC_VALID, MAX_PA_48, MAX_TTBR0_VA_48, OA_MASK_4K,
    PAGE_DESC_KNOWN_MASK, PAGE_MASK_4K, PAGE_SHIFT_4K, PAGE_SIZE_4K, PageDescriptor,
    PageTableLevel, Shareability, TABLE_DESC_KNOWN_MASK, TableDescriptor, VA_LEVEL_INDEX_MASK,
};
pub use pl011::{Pl011Layout, Pl011Mock};
pub use sysreg::{
    Asid, ESR_DA_DFSC_MASK, ESR_DA_WNR, ESR_EC_BRK_AARCH64, ESR_EC_DATA_ABORT_LOWER_EL,
    ESR_EC_DATA_ABORT_SAME_EL, ESR_EC_INST_ABORT_LOWER_EL, ESR_EC_INST_ABORT_SAME_EL, ESR_EC_MASK,
    ESR_EC_PC_ALIGNMENT, ESR_EC_SHIFT, ESR_EC_SP_ALIGNMENT, ESR_EC_SVC_AARCH64, ESR_EC_UNKNOWN,
    ESR_EC_WFI_WFE, ESR_IL_BIT, ESR_ISS_MASK, ESR_ISS2_MASK, ESR_ISS2_SHIFT, EsrEl1, GranuleSize,
    IpsSize, MairEl1, SPSR_A, SPSR_C, SPSR_D, SPSR_DAIF_MASK, SPSR_F, SPSR_I, SPSR_IL,
    SPSR_M_AARCH32, SPSR_MODE_EL0T, SPSR_MODE_EL1H, SPSR_MODE_EL1T, SPSR_MODE_MASK, SPSR_N,
    SPSR_NZCV_MASK, SPSR_SS, SPSR_V, SPSR_Z, SpsrEl1, TCR_A1, TCR_AS_16BIT, TCR_EPD0, TCR_EPD1,
    TCR_IPS_MASK, TCR_IPS_SHIFT, TCR_IRGN0_SHIFT, TCR_IRGN1_SHIFT, TCR_ORGN0_SHIFT,
    TCR_ORGN1_SHIFT, TCR_SH0_SHIFT, TCR_SH1_SHIFT, TCR_T0SZ_MASK, TCR_T1SZ_MASK, TCR_T1SZ_SHIFT,
    TCR_TBI0, TCR_TBI1, TCR_TG0_MASK, TCR_TG0_SHIFT, TCR_TG1_MASK, TCR_TG1_SHIFT, TTBR_ASID_MASK,
    TTBR_ASID_SHIFT, TTBR_BADDR_MASK, TTBR_CNP, TcrEl1, Ttbr0El1, VBAR_ALIGN_MASK,
    VBAR_VECTOR_COUNT, VBAR_VECTOR_STRIDE, VbarEl1, mair_attr,
};
