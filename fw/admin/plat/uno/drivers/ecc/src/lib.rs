// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ECC error reporting of the TCMs and the shared SRAM.
//!
//! The admin core watches uncorrectable errors in the shared ITCM (its own
//! registers control it), in the HSM's DTCM and in the shared SRAM. Each
//! raises a vectored interrupt handled by the fault crate.

#![no_std]
#![allow(unsafe_code)]

use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::dual_cp_m7::DUAL_CP_M7_BASE;
use tsra_fw_uno_reg_soc::dual_cp_m7::regs::DualCpM7Regs;
use tsra_fw_uno_reg_soc::gsram_ecc::ERRDSTS;
use tsra_fw_uno_reg_soc::gsram_ecc::GSRAM_ECC_BASE;
use tsra_fw_uno_reg_soc::gsram_ecc::regs::GsramEccRegs;

// SAFETY: fixed MMIO address of the dual-CP control block, always mapped.
const CP: StaticRef<DualCpM7Regs> =
    unsafe { StaticRef::new(DUAL_CP_M7_BASE as *const DualCpM7Regs) };
// SAFETY: fixed MMIO address of the GSRAM ECC controller, always mapped.
const GSRAM: StaticRef<GsramEccRegs> =
    unsafe { StaticRef::new(GSRAM_ECC_BASE as *const GsramEccRegs) };

/// Double-bit error interrupt enable of a TCM error-enable field.
const DOUBLE_BIT: u32 = 0x2;

/// Enables the double-bit error interrupts: HSM DTCM, shared ITCM and
/// shared SRAM (on the first error).
pub fn init() {
    // HSM DTCM (D1TCM of the HSM core).
    CP.cp1_ctl_ecc.set(DOUBLE_BIT << 16);
    GSRAM.errdthr.set(0);
    GSRAM.memintset.set(DOUBLE_BIT);
    // Shared ITCM: clear any old error first.
    CP.cp0_sts_tcm_err.set(DOUBLE_BIT);
    CP.cp0_ctl_itcm_uncorr.set(0);
    CP.cp0_ctl_ecc.set(DOUBLE_BIT);
}

/// The logged location of a shared-SRAM double-bit error, after which the
/// interrupt is disabled.
pub fn gsram_error_log() -> (u32, u32) {
    let log = GSRAM.errdlog0.get();
    let status = GSRAM.errdsts.get();
    GSRAM.errdsts.write(ERRDSTS::LOG_VALID::SET);
    GSRAM.memintclr.set(DOUBLE_BIT);
    (log, status)
}
