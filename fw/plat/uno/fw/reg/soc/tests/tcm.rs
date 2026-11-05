// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use tsra_fw_uno_reg_soc::dual_cp_m7::regs::DualCpM7Regs;
use tsra_fw_uno_reg_soc::dual_cp_m7::*;

#[test]
fn tcm_register_offsets_match_reference() {
    assert_eq!(DUAL_CP_M7_BASE, 0xB020_0000);
    assert_eq!(core::mem::offset_of!(DualCpM7Regs, cp0_ctl_ecc), 0x120);
    assert_eq!(core::mem::offset_of!(DualCpM7Regs, cp1_ctl_ecc), 0x220);
    assert_eq!(core::mem::offset_of!(DualCpM7Regs, cp1_sts_tcm_err), 0x224);
    assert_eq!(
        core::mem::offset_of!(DualCpM7Regs, cp1_ctl_itcm_uncorrectable),
        0x22C
    );
}

#[test]
fn double_bit_ecc_controls_preserve_other_banks() {
    let cp0 = CP0_CTL_ECC::D1TCM_ERR_EN.val(0x2);
    assert_eq!(cp0.value, 0x0002_0000);
    assert_eq!(cp0.modify(0xA50F_0F0F), 0xA502_0F0F);

    let cp1 = CP1_CTL_ECC::ITCM_ERR_EN.val(0x2);
    assert_eq!(cp1.value, 0x2);
    assert_eq!(cp1.modify(0xA50F_0F0F), 0xA50F_0F02);
}

#[test]
fn itcm_pending_clear_targets_only_double_bit_status() {
    let clear = CP1_STS_TCM_ERR::ITCM_ERR.val(0x2);
    assert_eq!(clear.value, 0x2);
    assert_eq!(CP1_CTL_ITCM_UNCORRECTABLE::ERROR_COUNT.val(0).value, 0);
}
