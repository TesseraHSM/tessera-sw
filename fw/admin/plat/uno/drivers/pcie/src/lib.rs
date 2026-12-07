// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe endpoint controller of the admin core.
//!
//! PERST# is blocked from the controller: firmware sees its edges as
//! interrupts and resets the controller itself (a "button" reset). The
//! PHYs are configured once at power-on; the MAC (link capabilities,
//! equalization presets, BAR address translation, FLR interrupts, DOE)
//! after every PERST# deassertion, since the reset clears it.
//!
//! Register values and sequences replicate the validated bring-up of the
//! previous firmware, word for word.

#![no_std]
#![allow(unsafe_code)]

use tock_registers::interfaces::ReadWriteable;
use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::comphy;
use tsra_fw_uno_reg_soc::comphy::COMPHY_BASE;
use tsra_fw_uno_reg_soc::comphy::regs::ComphyRegs;
use tsra_fw_uno_reg_soc::pcie_assist::CORE_INT_ENABLE;
use tsra_fw_uno_reg_soc::pcie_assist::CORE_INT_STATUS;
use tsra_fw_uno_reg_soc::pcie_assist::GLOBAL0;
use tsra_fw_uno_reg_soc::pcie_assist::GLOBAL1;
use tsra_fw_uno_reg_soc::pcie_assist::MISC_STATUS2;
use tsra_fw_uno_reg_soc::pcie_assist::PCIE_ASSIST_BASE;
use tsra_fw_uno_reg_soc::pcie_assist::regs::PcieAssistRegs;
use tsra_fw_uno_reg_soc::pcie_dbi::ACK_F_ASPM_CTRL;
use tsra_fw_uno_reg_soc::pcie_dbi::CLOCK_GATING_CTRL;
use tsra_fw_uno_reg_soc::pcie_dbi::DEVICE_CAP;
use tsra_fw_uno_reg_soc::pcie_dbi::GEN2_CTRL;
use tsra_fw_uno_reg_soc::pcie_dbi::GEN3_RELATED;
use tsra_fw_uno_reg_soc::pcie_dbi::IATU_IB_CTRL2;
use tsra_fw_uno_reg_soc::pcie_dbi::L1SUB_CAP;
use tsra_fw_uno_reg_soc::pcie_dbi::LINK_CAP;
use tsra_fw_uno_reg_soc::pcie_dbi::LINK_CTRL_STS;
use tsra_fw_uno_reg_soc::pcie_dbi::MSIX_CAP_ID_NEXT_CTRL;
use tsra_fw_uno_reg_soc::pcie_dbi::PCIE_DBI_BASE;
use tsra_fw_uno_reg_soc::pcie_dbi::PL32G_CONTROL;
use tsra_fw_uno_reg_soc::pcie_dbi::regs::PcieDbiRegs;
use tsra_fw_uno_reg_soc::pcie_tdisp::PCIE_TDISP_BASE;
use tsra_fw_uno_reg_soc::pcie_tdisp::regs::PcieTdispRegs;
use tsra_fw_uno_reg_soc::pcie_top::CTRL0_P0;
use tsra_fw_uno_reg_soc::pcie_top::CTRL0_P1;
use tsra_fw_uno_reg_soc::pcie_top::INT_STS;
use tsra_fw_uno_reg_soc::pcie_top::PCIE_TOP_BASE;
use tsra_fw_uno_reg_soc::pcie_top::RESET_CONTROL;
use tsra_fw_uno_reg_soc::pcie_top::regs::PcieTopRegs;

// SAFETY: fixed MMIO address of the PCIe top glue, always mapped.
const TOP: StaticRef<PcieTopRegs> = unsafe { StaticRef::new(PCIE_TOP_BASE as *const PcieTopRegs) };
// SAFETY: fixed MMIO address of the PCIe assist block, always mapped.
const ASSIST: StaticRef<PcieAssistRegs> =
    unsafe { StaticRef::new(PCIE_ASSIST_BASE as *const PcieAssistRegs) };
// SAFETY: fixed MMIO address of the controller's DBI, always mapped.
const DBI: StaticRef<PcieDbiRegs> = unsafe { StaticRef::new(PCIE_DBI_BASE as *const PcieDbiRegs) };
// SAFETY: fixed MMIO address of the TDISP block, always mapped.
const TDISP: StaticRef<PcieTdispRegs> =
    unsafe { StaticRef::new(PCIE_TDISP_BASE as *const PcieTdispRegs) };
// SAFETY: fixed MMIO address of PHY0, always mapped.
const PHY0: StaticRef<ComphyRegs> = unsafe { StaticRef::new(COMPHY_BASE as *const ComphyRegs) };
// SAFETY: fixed MMIO address of PHY1 (same layout, next block), always
// mapped.
const PHY1: StaticRef<ComphyRegs> =
    unsafe { StaticRef::new((COMPHY_BASE + 0x4_0000) as *const ComphyRegs) };

/// Function index of the PF (VF n is n).
pub const PF: usize = 64;

/// Waits about `us` microseconds (450 MHz core).
fn stall(us: u32) {
    cortex_m::asm::delay(us * 450);
}

// ---------------------------------------------------------------------------
// Power-on bring-up
// ---------------------------------------------------------------------------

/// Power-on setup: firmware-handled PERST#, PERST# edge interrupts, PHYs.
/// Must precede any DOE register access.
pub fn por_init() {
    // No AXI error remap during resets.
    TOP.misc_ctrl2.set(0x0000_0001);
    // PERST# blocked from the controller; firmware handles it.
    TOP.misc_ctrl1.set(0x0100_0000);
    // PERST# falling and rising edge interrupts.
    TOP.int_en.set(0x0005_0000);

    TOP.ctrl0_p0.modify(
        CTRL0_P0::PHY_MODE.val(3) + CTRL0_P0::REFCLK_SEL::SET + CTRL0_P0::REF_FREF_SEL.val(5),
    );
    TOP.ctrl0_p1.modify(
        CTRL0_P1::PHY_MODE.val(3) + CTRL0_P1::REFCLK_SEL::SET + CTRL0_P1::REF_FREF_SEL.val(5),
    );
    TOP.reset_control.modify(RESET_CONTROL::COLD_RST::SET);
    stall(1);
    TOP.reset_control.modify(RESET_CONTROL::COLD_RST::CLEAR);
    stall(10);
    phy_config(&PHY0, true);
    phy_config(&PHY1, false);
    phy_start(&PHY0);
    phy_start(&PHY1);
}

/// Configures one x2 PHY for PCIe (endpoint, up to 32 GT/s). PHY0 is the
/// master of the x4 bundle.
fn phy_config(phy: &ComphyRegs, is_phy0: bool) {
    use comphy::*;
    let p0 = u32::from(is_phy0);
    phy.system.modify(SYSTEM::BROADCAST::CLEAR);
    phy.system.modify(SYSTEM::LANE_SEL.val(0));
    phy.glob_clk_src_hi.modify(
        GLOB_CLK_SRC_HI::MODE_PIPE4_IF::SET
            + GLOB_CLK_SRC_HI::LANE_START::CLEAR
            + GLOB_CLK_SRC_HI::LANE_MASTER::CLEAR
            + GLOB_CLK_SRC_HI::LANE_BREAK::CLEAR,
    );
    phy.system.modify(SYSTEM::LANE_SEL.val(1));
    phy.glob_clk_src_hi.modify(
        GLOB_CLK_SRC_HI::MODE_PIPE4_IF::SET
            + GLOB_CLK_SRC_HI::LANE_START.val(p0)
            + GLOB_CLK_SRC_HI::LANE_MASTER.val(p0)
            + GLOB_CLK_SRC_HI::LANE_BREAK.val(1 - p0),
    );
    phy.system.modify(SYSTEM::LANE_SEL.val(0));
    // The lane registers below reach both lanes.
    phy.system.modify(SYSTEM::BROADCAST::SET);
    phy.mcu_control_0.modify(
        MCU_CONTROL_0::MCU_EN_CMN::CLEAR
            + MCU_CONTROL_0::MCU_EN_LANE0::CLEAR
            + MCU_CONTROL_0::MCU_EN_LANE1::CLEAR,
    );
    phy.spd_cmn_reg1.modify(SPD_CMN_REG1::BEACON_DIVIDER.val(1));
    phy.pm_ctrl_tx_lane_reg2
        .modify(PM_CTRL_TX_LANE_REG2::CNT_INI.val(0xC7));
    // 400 MHz MCU clock.
    phy.mcu_config1.modify(MCU_CONFIG1::MCU_FREQ.val(0x190));
    phy.clkgen_cmn_reg1.modify(
        CLKGEN_CMN_REG1::EN_CMN::SET
            + CLKGEN_CMN_REG1::EN_LANE0::SET
            + CLKGEN_CMN_REG1::EN_LANE1::SET,
    );
    if is_phy0 {
        TOP.ctrl0_p0.modify(CTRL0_P0::PHY_MODE.val(3));
    } else {
        TOP.ctrl0_p1.modify(CTRL0_P1::PHY_MODE.val(3));
    }
    phy.pm_cmn_reg1.modify(PM_CMN_REG1::REFCLK_SEL::SET);
    phy.glob_dp_bal_cfg2
        .modify(GLOB_DP_BAL_CFG2::CFG_BAL_WEIGHT_47_42.val(0x30));
    phy.system.modify(SYSTEM::PHY_MODE.val(3));
    // 32 GT/s.
    phy.control_config8
        .modify(CONTROL_CONFIG8::PHY_GEN_MAX.val(4));
    phy.lane_eq_16g_cfg0
        .modify(LANE_EQ_16G_CFG0::CFG_PRESET_INDEX_SEL::SET);
    phy.glob_protocol_cfg0
        .modify(GLOB_PROTOCOL_CFG0::CFG_PIPE_MSG_BUS_PROTOCOL_SEL::SET);
    phy.train_if_config.modify(TRAIN_IF_CONFIG::PIPE4_EN::SET);
    // Endpoint.
    phy.lane_eq_cfg0.modify(LANE_EQ_CFG0::CFG_PHY_RC_EP::CLEAR);
    phy.glob_clk_src_lo
        .modify(GLOB_CLK_SRC_LO::CFG_CLK_SRC_MASK::SET);
    phy.rx_data_path_reg
        .modify(RX_DATA_PATH_REG::DET_BYPASS::SET);
    phy.tx_train_ctrl_lane
        .modify(TX_TRAIN_CTRL_LANE::LINK_TRAIN_MODE::SET);
    phy.pm_ctrl_tx_lane_reg1
        .modify(PM_CTRL_TX_LANE_REG1::ANA_IDLE_SYNC_EN::SET);
    phy.lane_cfg4.modify(LANE_CFG4::CFG_RX_EQ_CTRL::SET);
    phy.glob_dp_sal_cfg.modify(
        GLOB_DP_SAL_CFG::CFG_TXELECIDLE_ASSERT::CLEAR
            + GLOB_DP_SAL_CFG::CFG_GEN1_TXELECIDLE_DLY.val(0),
    );
    phy.system.modify(
        SYSTEM::SLAVE_ALIGN_REFCLK_FM_SIDE_A.val(1 - p0) + SYSTEM::ANA_CMN_PHY_X2_MASTER_EN.val(3),
    );
    phy.mcu_config.modify(MCU_CONFIG::MASTER_MCU_SEL.val(p0));
    phy.glob_clk_src_lo
        .modify(GLOB_CLK_SRC_LO::CFG_USE_ALIGN_CLK::SET);
    phy.system.modify(
        SYSTEM::PHY_ALIGN_OFF::CLEAR + SYSTEM::MASTER_PHY_EN.val(p0) + SYSTEM::PHY_CONFIG.val(0),
    );
    phy.trx_anareg_bot_25
        .modify(TRX_ANAREG_BOT_25::TX_TXCLK_ALIGN_EN::SET);
    phy.glob_clk_src_lo.modify(
        GLOB_CLK_SRC_LO::PLL_READY_DLY.val(7)
            + GLOB_CLK_SRC_LO::CFG_USE_LANE_ALIGN_RDY::SET
            + GLOB_CLK_SRC_LO::BUNDLE_PLL_RDY::SET,
    );
    phy.dtx_phy_align_reg0
        .modify(DTX_PHY_ALIGN_REG0::LANE_ALIGN_FAST_DONE_SEL.val(0));
    phy.dtx_phy_align_reg1.modify(
        DTX_PHY_ALIGN_REG1::ALIGN_ACCURATE_STEP.val(3) + DTX_PHY_ALIGN_REG1::ALIGN_ACCURATE_EN::SET,
    );
    // 12 nm process.
    phy.cmn_anareg_top_210
        .modify(CMN_ANAREG_TOP_210::VDDVCO_VTH_12NM_SEL::SET);
    phy.cmn_anareg_top_138
        .modify(CMN_ANAREG_TOP_138::VTH_RXIMPCAL.val(0));
    phy.cmn_anareg_top_129.set(0);
    // Gen3/Gen4 clock and data recovery.
    phy.autospeed425.set(0x0202_0202);
    phy.autospeed445
        .modify(AUTOSPEED445::RX_SELMUFI_G3.val(3) + AUTOSPEED445::RX_SELMUFF_G3.val(3));
    phy.autospeed444.modify(
        AUTOSPEED444::RX_REG0P9_SPEED_TRACK_DATA_G3.val(1)
            + AUTOSPEED444::RX_REG0P9_SPEED_TRACK_CLK_HALF_G3::SET,
    );
    phy.autospeed465.set(0x0404_0303);
    phy.trx_anareg_top_148
        .modify(TRX_ANAREG_TOP_148::TXDETRX_VTH.val(2));
    phy.pm_ctrl_tx_lane_reg1
        .modify(PM_CTRL_TX_LANE_REG1::TXDETRX_SAMPLING_POINT.val(1));
    // Keep PCLK running through a hot reset.
    phy.lane_system0
        .modify(LANE_SYSTEM0::RESET_CORE_FM_PIPE::SET);
    phy.glob_rst_clk_ctrl
        .modify(GLOB_RST_CLK_CTRL::MODE_CORE_CLK_CTRL::SET);
    phy.glob_rst_clk_ctrl
        .modify(GLOB_RST_CLK_CTRL::MODE_P3_OSC_PCLK_EN::SET);
    // No Gen4 transmitter training.
    phy.local_tx_preset_tb5.modify(
        LOCAL_TX_PRESET_TB5::TX_ADAPT_G1_EN::CLEAR
            + LOCAL_TX_PRESET_TB5::TX_ADAPT_GN1_EN::CLEAR
            + LOCAL_TX_PRESET_TB5::TX_ADAPT_G0_EN::CLEAR,
    );
    phy.autospeed159
        .modify(AUTOSPEED159::ICP_RING_PION_RATE1.val(0xE));
}

/// Releases a PHY's soft reset and starts its lane MCUs.
fn phy_start(phy: &ComphyRegs) {
    use comphy::*;
    phy.glob_rst_clk_ctrl
        .modify(GLOB_RST_CLK_CTRL::PIPE_SFT_RESET::CLEAR);
    phy.mcu_control_0.modify(
        MCU_CONTROL_0::MCU_EN_CMN::CLEAR
            + MCU_CONTROL_0::MCU_EN_LANE0::SET
            + MCU_CONTROL_0::MCU_EN_LANE1::SET,
    );
}

// ---------------------------------------------------------------------------
// PERST#
// ---------------------------------------------------------------------------

/// Whether PERST# is deasserted (high).
pub fn perst_high() -> bool {
    TOP.int_sts.is_set(INT_STS::PERST_N_RAW_STS)
}

/// Clears the PERST# assertion (falling edge) status.
pub fn ack_perst_down() {
    TOP.int_sts.write(INT_STS::PERST_N_FDET_AON_STS::SET);
}

/// Clears the PERST# deassertion (rising edge) status.
pub fn ack_perst_up() {
    TOP.int_sts.write(INT_STS::PERST_N_RDET_AON_STS::SET);
}

/// Whether PERST# holds at `high` (debounce of an edge).
pub fn perst_holds(high: bool) -> bool {
    stall(2);
    if perst_high() != high {
        stall(1);
        if perst_high() != high {
            return false;
        }
    }
    true
}

/// Resets the controller (in place of PERST#).
pub fn button_reset() {
    TOP.reset_control.modify(RESET_CONTROL::BUTTON_RST::SET);
    stall(10);
    TOP.reset_control.modify(RESET_CONTROL::BUTTON_RST::CLEAR);
    stall(1);
}

/// Whether PHY0's PCLK runs.
fn pclk_running() -> bool {
    PHY0.lane_status0
        .is_set(comphy::LANE_STATUS0::PM_TXDCLK_PCLK_EN)
}

/// Configures the MAC after a controller reset and starts link training.
/// `enable_doe` sets up the DOE mailbox before training starts. Returns
/// `false`, doing nothing, if the PHY clock does not run.
pub fn mac_init(enable_doe: impl FnOnce()) -> bool {
    let mut polls = 0;
    while !pclk_running() {
        if polls == 50_000 {
            return false;
        }
        polls += 1;
        stall(1);
    }
    // No RAS error mode, no clock gating, no AXI bridge ECC.
    DBI.rasdp_err_mode_en.set(0);
    DBI.clock_gating_ctrl
        .modify(CLOCK_GATING_CTRL::RADM_CLK_GATING_EN::CLEAR);
    DBI.rasdp_err_prot_ctrl.set(0x0006_0006);
    DBI.ack_f_aspm_ctrl.modify(ACK_F_ASPM_CTRL::ACK_FREQ.val(1));
    DBI.gen2_ctrl.modify(GEN2_CTRL::DIRECT_SPEED_CHANGE::CLEAR);
    DBI.gen2_ctrl.modify(GEN2_CTRL::NUM_OF_LANES.val(1));
    DBI.gen3_related
        .modify(GEN3_RELATED::GEN3_ZRXDC_NONCOMPL::CLEAR);
    // Equalization presets: Gen3 P8; Gen4 P5, upstream TX P5; Gen5 P5|P9,
    // upstream TX P9.
    DBI.gen3_related.set(0x0000_2400);
    DBI.gen3_eq_control.set(0x0001_0020);
    DBI.gen3_related.set(0x0100_2400);
    DBI.gen3_eq_control.set(0x0000_2020);
    DBI.pl16g_cap_off_20h.set(0x5050_5050);
    DBI.gen3_related.set(0x0200_2400);
    DBI.gen3_eq_control.set(0x0002_2020);
    DBI.pl32g_cap_off_20h.set(0x9090_9090);
    DBI.gen3_related.set(0x0000_2400);
    DBI.pl32g_control.modify(
        PL32G_CONTROL::EQ_BYPASS_HIGHEST_RATE_DISABLE::SET
            + PL32G_CONTROL::NO_EQ_NEEDED_DISABLE::SET,
    );
    ASSIST.global1.modify(GLOBAL1::APP_XFER_PENDING_EN::CLEAR);
    DBI.gen4_lane_margining_1.set(0x205F_3220);
    DBI.gen5_lane_margining_1.set(0x0D3F_3220);
    ASSIST
        .misc_status2
        .modify(MISC_STATUS2::APP_MARGINING_SW_READY::SET);

    // Inbound address translation: (BAR, VF BAR, target).
    const IATU: [(u32, bool, u32); 6] = [
        (0, true, 0xA140_0000),  // VF BAR0: VF controller registers
        (4, true, 0xA198_0000),  // VF BAR4: VF MSI-X
        (2, true, 0xA144_0000),  // VF BAR2: VF doorbells
        (4, false, 0xA190_0000), // PF BAR4: PF MSI-X
        (0, false, 0xA130_0000), // PF BAR0: PF controller registers
        (2, false, 0xA130_1000), // PF BAR2: PF doorbells
    ];
    for (region, (bar, vf, target)) in DBI.iatu_ib.iter().zip(IATU) {
        let mode = if vf {
            IATU_IB_CTRL2::VFBAR_MATCH_MODE_EN::SET
        } else {
            IATU_IB_CTRL2::MATCH_MODE::SET
        };
        region
            .ctrl2
            .modify(IATU_IB_CTRL2::BAR_NUM.val(bar) + mode + IATU_IB_CTRL2::REGION_EN::SET);
        region.lwr_target.set(target);
    }

    // No configuration request retry is left from an FLR that PERST#
    // superseded: only an FLR sets it.
    ASSIST.global0.modify(GLOBAL0::APP_PF_REQ_RETRY_EN::CLEAR);
    ASSIST.vf_retry_en1.set(0);
    ASSIST.vf_retry_en2.set(0);

    // FLR interrupts.
    ASSIST.core_int_status.set(0xFFFF_FFFF);
    ASSIST.flr_pf_active_int_status.set(1);
    ASSIST.flr_vf_int1.set(0xFFFF_FFFF);
    ASSIST.flr_vf_int2.set(0xFFFF_FFFF);
    ASSIST
        .core_int_enable
        .modify(CORE_INT_ENABLE::FLR_PF_ACTIVE_EN::SET + CORE_INT_ENABLE::FLR_VF_EN::SET);
    set_bits(&ASSIST.flr_pf_active_int_en, 1);
    ASSIST.flr_vf_int_en1.set(0xFFFF_FFFF);
    ASSIST.flr_vf_int_en2.set(0xFFFF_FFFF);

    // Capabilities: FLR; no ASPM or L1 substates; MSI-X ends the list.
    DBI.device_cap.modify(DEVICE_CAP::FLR_CAP::SET);
    DBI.link_cap.modify(LINK_CAP::ASPM_SUPPORT.val(0));
    DBI.msix_cap_id_next_ctrl
        .modify(MSIX_CAP_ID_NEXT_CTRL::NEXT_OFFSET.val(0));
    DBI.l1sub_cap
        .modify(L1SUB_CAP::L1_1_ASPM_SUPPORT::CLEAR + L1SUB_CAP::L1_2_ASPM_SUPPORT::CLEAR);

    enable_doe();
    ASSIST.global0.modify(GLOBAL0::APP_LTSSM_ENABLE::SET);
    true
}

/// Link speed (1..=5: 2.5..32 GT/s) and width, if the link is up.
pub fn link_status() -> Option<(u8, u8)> {
    if !pclk_running() || !ASSIST.global0.is_set(GLOBAL0::RDLH_LINK_UP) {
        return None;
    }
    let status = DBI.link_ctrl_sts.extract();
    Some((
        status.read(LINK_CTRL_STS::LINK_SPEED) as u8,
        status.read(LINK_CTRL_STS::NEGO_LINK_WIDTH) as u8,
    ))
}

// ---------------------------------------------------------------------------
// Function-level resets and TDISP
// ---------------------------------------------------------------------------

/// A TDISP error report.
#[derive(Clone, Copy, Default)]
pub struct TdispError {
    /// Functions moved to the error state: VF n = bit n, PF = bit 64.
    pub fns: u128,
    /// Interrupt status and the captured configuration request.
    pub regs: [u32; 5],
}

/// Events of the PCIe controller interrupt.
#[derive(Clone, Copy, Default)]
pub struct Events {
    /// The PF function-level reset started.
    pub flr: bool,
    /// VF function-level resets started (bit n = VF n).
    pub vflr: u64,
    /// A TDISP error report.
    pub tdisp: Option<TdispError>,
}

/// Takes the pending FLR, VF FLR and TDISP events. Config requests to an
/// FLR'd function are retried until its FLR completes.
pub fn take_events() -> Events {
    let mut events = Events::default();
    let status = ASSIST.core_int_status.extract();
    if status.is_set(CORE_INT_STATUS::FLR_PF_INT) {
        ASSIST.flr_pf_active_int_status.set(1);
        ASSIST.global0.modify(GLOBAL0::APP_PF_REQ_RETRY_EN::SET);
        events.flr = true;
    }
    if status.is_set(CORE_INT_STATUS::FLR_VF_INT) {
        let lo = ASSIST.flr_vf_int1.get();
        if lo != 0 {
            ASSIST.flr_vf_int1.set(lo);
            set_bits(&ASSIST.vf_retry_en1, lo);
        }
        let hi = ASSIST.flr_vf_int2.get();
        if hi != 0 {
            ASSIST.flr_vf_int2.set(hi);
            set_bits(&ASSIST.vf_retry_en2, hi);
        }
        events.vflr = u64::from(lo) | u64::from(hi) << 32;
    }
    if status.is_set(CORE_INT_STATUS::TDISP_INT) {
        let st = TDISP.int_st.get();
        if st & 1 != 0 {
            let e0 = TDISP.err_st0.get();
            if e0 != 0 {
                TDISP.err_st0.set(e0);
            }
            let e1 = TDISP.err_st1.get();
            if e1 != 0 {
                TDISP.err_st1.set(e1);
            }
            let e2 = TDISP.err_st2.get() & 1;
            if e2 != 0 {
                TDISP.err_st2.set(1);
            }
            events.tdisp = Some(TdispError {
                fns: u128::from(e0) | u128::from(e1) << 32 | u128::from(e2) << 64,
                regs: [
                    st,
                    TDISP.lbc_cii_hdr0.get(),
                    TDISP.lbc_cii_hdr1.get(),
                    TDISP.lbc_cii_hdr2.get(),
                    TDISP.lbc_cii_data.get(),
                ],
            });
        }
        TDISP.int_st.set(st);
    }
    events
}

fn set_bits(reg: &(impl Readable<T = u32> + Writeable<T = u32>), bits: u32) {
    reg.set(reg.get() | bits);
}

fn clear_bits(reg: &(impl Readable<T = u32> + Writeable<T = u32>), bits: u32) {
    reg.set(reg.get() & !bits);
}

/// Pulses `bits` of a level-controlled register.
fn pulse(reg: &(impl Readable<T = u32> + Writeable<T = u32>), bits: u32) {
    clear_bits(reg, bits);
    set_bits(reg, bits);
    clear_bits(reg, bits);
}

/// Signals the end of function `idx`'s FLR (VF n = n, PF = 64) to the
/// controller.
pub fn flr_done(idx: usize) {
    let bit = 1u32 << (idx % 32);
    if idx >= PF {
        set_bits(&ASSIST.flr_pf_done, 1);
    } else if idx < 32 {
        set_bits(&ASSIST.flr_vf_done1, bit);
    } else {
        set_bits(&ASSIST.flr_vf_done2, bit);
    }
}

/// Whether function `idx`'s FLR is still active in the controller.
pub fn flr_active(idx: usize) -> bool {
    let bit = 1u32 << (idx % 32);
    if idx >= PF {
        ASSIST.flr_pf_active.get() & 1 != 0
    } else if idx < 32 {
        ASSIST.flr_vf_active1.get() & bit != 0
    } else {
        ASSIST.flr_vf_active2.get() & bit != 0
    }
}

/// Finishes function `idx`'s FLR: clears the done flag and the latched
/// active state, and ends config request retries.
pub fn flr_finish(idx: usize) {
    let bit = 1u32 << (idx % 32);
    if idx >= PF {
        clear_bits(&ASSIST.flr_pf_done, 1);
        pulse(&TOP.flr_pf_active_clr, 1);
        ASSIST.global0.modify(GLOBAL0::APP_PF_REQ_RETRY_EN::CLEAR);
    } else if idx < 32 {
        clear_bits(&ASSIST.flr_vf_done1, bit);
        pulse(&TOP.flr_vf_active_clr_lo, bit);
        clear_bits(&ASSIST.vf_retry_en1, bit);
    } else {
        clear_bits(&ASSIST.flr_vf_done2, bit);
        pulse(&TOP.flr_vf_active_clr_hi, bit);
        clear_bits(&ASSIST.vf_retry_en2, bit);
    }
}
