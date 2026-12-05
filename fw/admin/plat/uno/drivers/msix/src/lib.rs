// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! MSI-X message generation.
//!
//! The host programs the MSI-X tables; the admin core turns on the state
//! machine once (power-on) and each function's message generation when
//! its controller becomes ready. Completion queues select their vector
//! themselves (queue controller).

#![no_std]
#![allow(unsafe_code)]

use tock_registers::interfaces::ReadWriteable;
use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::msix::MSIX_BASE;
use tsra_fw_uno_reg_soc::msix::MSIX_FN_TABLE_IFC_SELECT;
use tsra_fw_uno_reg_soc::msix::SMC16;
use tsra_fw_uno_reg_soc::msix::regs::MsixRegs;

// SAFETY: fixed MMIO address of the MSI-X block, always mapped.
const MSIX: StaticRef<MsixRegs> = unsafe { StaticRef::new(MSIX_BASE as *const MsixRegs) };

/// Function index of the PF (VF n is n).
pub const PF: usize = 64;

/// Table interface of the PF.
const PF_TABLE_IFC: u32 = 4;

/// Table interface of VF 0 (VF n is this plus n).
const VF_TABLE_IFC: u32 = 0x20;

/// Enables the MSI-X state machine (power-on boot).
pub fn enable() {
    MSIX.smc16.modify(SMC16::MSIX_SM_EN::SET);
}

/// Enables message generation for function `idx` (VF n = n, PF = 64).
pub fn enable_fn(idx: usize) {
    if idx >= PF {
        MSIX.smc16
            .modify(SMC16::MSIX_RST::SET + SMC16::MSIX_SM_EN::SET + SMC16::PF_MSG_EN::SET);
        MSIX.rising_edge_pf.set(1);
        MSIX.r#fn[PF].table_ifc_select.set(PF_TABLE_IFC);
        return;
    }
    let bit = 1u32 << (idx % 32);
    MSIX.smc16
        .modify(SMC16::MSIX_RST::SET + SMC16::MSIX_SM_EN::SET);
    if idx < 32 {
        MSIX.smc0.set(MSIX.smc0.get() | bit);
        MSIX.rising_edge_vf0.set(MSIX.rising_edge_vf0.get() | bit);
    } else {
        MSIX.smc1.set(MSIX.smc1.get() | bit);
        MSIX.rising_edge_vf1.set(MSIX.rising_edge_vf1.get() | bit);
    }
    MSIX.r#fn[idx]
        .table_ifc_select
        .modify(MSIX_FN_TABLE_IFC_SELECT::TBL_IFC_SLCT.val(VF_TABLE_IFC + idx as u32));
}
