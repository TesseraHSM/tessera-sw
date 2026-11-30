// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use tsra_fw_uno_reg_soc::gdma::regs::GdmaRegs;
use tsra_fw_uno_reg_soc::gdma::*;

#[test]
fn error_injection_register_offsets_match_reference() {
    assert_eq!(GDMA_BASE, 0xA000_0000);
    assert_eq!(core::mem::offset_of!(GdmaRegs, irq_enable), 0x484);
    assert_eq!(core::mem::offset_of!(GdmaRegs, ds_err_en), 0x490);
    assert_eq!(core::mem::offset_of!(GdmaRegs, dp_err_ctl), 0x4A4);
    assert_eq!(core::mem::offset_of!(GdmaRegs, err_inj), 0x4DC);
}

#[test]
fn error_injection_bits_match_reference() {
    assert_eq!(DS_ERR_EN::LEN_MISMATCH_EN::SET.value, 1 << 8);
    assert_eq!(DP_ERR_CTL::DQ_AXIS_ERR_R_EN::SET.value, 1 << 2);
    assert_eq!(DP_ERR_CTL::CQ_AXIS_ERR_W_EN::SET.value, 1 << 3);
    assert_eq!(ERR_INJ::FRC_DP_AXIS_ERR_W::SET.value, 1 << 11);
    assert_eq!(ERR_INJ::FRC_DP_AXIS_ERR_R::SET.value, 1 << 12);
    assert_eq!(ERR_INJ::FRC_DP_PERR_W::SET.value, 1 << 13);
}

#[test]
fn error_controls_preserve_admin_bits() {
    assert_eq!(
        DS_ERR_EN::LEN_MISMATCH_EN::SET.modify(0xA50F_0E0F),
        0xA50F_0F0F
    );
    assert_eq!(
        DP_ERR_CTL::CQ_AXIS_ERR_W_EN::SET.modify(0xA50F_0F07),
        0xA50F_0F0F
    );
}
