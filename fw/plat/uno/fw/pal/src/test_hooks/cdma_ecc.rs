// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CDMA key-vault ECC test hooks (`bulk_crypto` + `tsra_test_hooks_cdma_ecc_err`).
//!
//! - `CdmaSingleBit` arms a correctable ECC error on the next BCP key-vault
//!   access. The bulk-crypto fast path counts it and, past its threshold,
//!   asks the HSM to reload the key vault (see `crate::cdma_ecc`).
//! - `CdmaEccErrIntrCount` reports how many reloads the HSM has done since
//!   boot.

use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::bcp::BCP_BASE;
use tsra_fw_uno_reg_soc::bcp::ERROR_INJECTION;
use tsra_fw_uno_reg_soc::bcp::regs::BcpRegs;

/// Key-vault reloads done since boot.
pub(super) fn reload_count() -> u32 {
    crate::cdma_ecc::reload_count()
}

/// Arm a correctable ECC error on the next BCP key-vault access.
#[allow(unsafe_code)]
pub(super) fn inject_correctable() {
    // SAFETY: BCP_BASE is the aligned, permanently mapped BCP register block.
    let regs = unsafe { StaticRef::new(BCP_BASE as *const BcpRegs) };
    regs.error_injection
        .write(ERROR_INJECTION::ERR_INJECT_CORR_ECC::SET);
}
