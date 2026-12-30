// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! GDMA error injection for test-hook builds. Never enable in production.
//!
//! Every injection takes effect on the next GDMA transfer. Admin owns GDMA
//! error reporting: it enables the error interrupts, logs the cause, and for
//! data-path errors resets the GDMA and reports a crash for the SP to recover.

#![allow(unsafe_code)]

use core::sync::atomic::AtomicBool;
use core::sync::atomic::Ordering;

use tock_registers::interfaces::ReadWriteable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::gdma::regs::GdmaRegs;
use tsra_fw_uno_reg_soc::gdma::DP_ERR_CTL;
use tsra_fw_uno_reg_soc::gdma::DS_ERR_EN;
use tsra_fw_uno_reg_soc::gdma::ERR_INJ;
use tsra_fw_uno_reg_soc::gdma::GDMA_BASE;

use crate::MemInterface;

/// GDMA error to inject.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum GdmaErrorInjection {
    /// Length mismatch in the next host-bound SQ entry (`dst_len` forced
    /// to zero).
    /// Admin treats it as non-fatal.
    DataStructure,
    /// AXI slave error on the next data write.
    DataAccess,
    /// AXI slave error on the next Delivery Queue read.
    DeliveryQueue,
    /// Parity error on the next data or completion write.
    CompletionQueue,
}

/// Zero the destination length of the next submitted SQ entry, once.
static FORCE_ZERO_DST_LEN: AtomicBool = AtomicBool::new(false);

/// Arm `kind` for the next GDMA transfer.
pub fn inject_error(kind: GdmaErrorInjection) {
    // SAFETY: GDMA_BASE is the aligned, permanently mapped GDMA register block.
    let regs = unsafe { StaticRef::new(GDMA_BASE as *const GdmaRegs) };
    match kind {
        GdmaErrorInjection::DataStructure => {
            regs.ds_err_en.modify(DS_ERR_EN::LEN_MISMATCH_EN::SET);
            FORCE_ZERO_DST_LEN.store(true, Ordering::Release);
        }
        GdmaErrorInjection::DataAccess => {
            regs.err_inj.write(ERR_INJ::FRC_DP_AXIS_ERR_W::SET);
        }
        GdmaErrorInjection::DeliveryQueue => {
            regs.dp_err_ctl.modify(DP_ERR_CTL::DQ_AXIS_ERR_R_EN::SET);
            regs.err_inj.write(ERR_INJ::FRC_DP_AXIS_ERR_R::SET);
        }
        GdmaErrorInjection::CompletionQueue => {
            regs.dp_err_ctl.modify(DP_ERR_CTL::CQ_AXIS_ERR_W_EN::SET);
            regs.err_inj.write(ERR_INJ::FRC_DP_PERR_W::SET);
        }
    }
}

/// The SQ entry's destination length: zero for the first host-bound
/// transfer after a [`GdmaErrorInjection::DataStructure`] injection,
/// `dst_len` otherwise.
///
/// Only a host destination takes the injection, so a device-local copy
/// (self-test, request intake, internal scratch) submitted before the
/// command's reply cannot consume it.
#[inline(always)]
pub(crate) fn sq_dst_len(dst_len: u32, dst_ifc: MemInterface) -> u32 {
    if matches!(dst_ifc, MemInterface::Host { .. })
        && FORCE_ZERO_DST_LEN.swap(false, Ordering::AcqRel)
    {
        0
    } else {
        dst_len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_dst_len_applies_once_to_a_host_destination() {
        let host = MemInterface::Host { ctrl_id: 1 };
        FORCE_ZERO_DST_LEN.store(true, Ordering::Release);

        assert_eq!(sq_dst_len(64, MemInterface::Device), 64);
        assert_eq!(sq_dst_len(64, host), 0);
        assert_eq!(sq_dst_len(64, host), 64);
    }
}
