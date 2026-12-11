// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Admin core (CP0) Peripheral Access Crate: the CP0 interrupt numbers and
//! vector table.
//!
//! The SoC numbers its interrupts identically on both CP cores; each core
//! uses its own subset. Event interrupts are polled from the NVIC pending
//! registers and never enabled, so their vectors stay empty. Only the crash
//! notification and the error interrupts have handlers (in
//! `tsra_fw_uno_admin_fault`).

#![no_std]

/// CP0 interrupts, named as in the SoC documentation.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Interrupt {
    /// GDMA error (vectored).
    GDMA_ERR = 64,
    /// GDMA completion queue 0 (admin channel; polled).
    GDMA_CQ0 = 65,
    /// GSRAM ECC error (vectored).
    GSRAM_ECC = 75,
    /// TCON wakeup timer 1: another core crashed (vectored).
    TCON_WAKEUP1 = 89,
    /// CP0 (shared) ITCM ECC error (vectored).
    CP0_ITCM_ECC = 92,
    /// HSM core DTCM ECC error (vectored).
    CP1_DTCM_ECC = 93,
    /// Queue controller common: controller enable / subsystem reset (polled).
    UCD = 96,
    /// Queue controller common: AXI parity error (vectored).
    UCD_CMN_ERR = 97,
    /// Inbound queue engine error (vectored).
    UCD_IB_ERR = 99,
    /// Inbound completion queue of channel 2: admin commands (polled).
    UCD_IBCQ2 = 102,
    /// Outbound queue engine error (vectored).
    UCD_OB_ERR = 106,
    /// Outbound completion queue of channel 2: admin completions (polled).
    UCD_OBCQ2 = 109,
    /// IPC doorbells of interrupt block 0 (polled).
    INTC_IPC = 128,
    /// PERST# asserted (polled).
    PCIE_PERST_DOWN = 165,
    /// PERST# deasserted (polled).
    PCIE_PERST_UP = 166,
    /// PCIe controller: FLR, VF FLR, TDISP (polled).
    PCIE = 167,
    /// IDE (polled).
    PCIE_IDE = 168,
    /// DOE mailbox (polled).
    PCIE_DOE = 172,
}

// SAFETY: Each variant is a valid CP0 NVIC interrupt number.
#[allow(unsafe_code)]
unsafe impl cortex_m::interrupt::InterruptNumber for Interrupt {
    fn number(self) -> u16 {
        self as u16
    }
}

/// Number of device interrupt vectors.
pub const NUM_VECTORS: usize = 177;

#[allow(unsafe_code)]
unsafe extern "C" {
    fn TCON_WAKEUP1();
    fn TCM_ECC();
    fn GSRAM_ECC();
    fn GDMA_ERR();
    fn UCD_ERR();
}

/// Interrupt vector table, indexed by interrupt number. Polled and unused
/// interrupts have no handler.
#[doc(hidden)]
#[allow(unsafe_code)]
#[unsafe(link_section = ".vector_table.interrupts")]
#[unsafe(no_mangle)]
pub static __INTERRUPTS: [Option<unsafe extern "C" fn()>; NUM_VECTORS] = {
    let mut table: [Option<unsafe extern "C" fn()>; NUM_VECTORS] = [None; NUM_VECTORS];
    table[Interrupt::GDMA_ERR as usize] = Some(GDMA_ERR);
    table[Interrupt::GSRAM_ECC as usize] = Some(GSRAM_ECC);
    table[Interrupt::TCON_WAKEUP1 as usize] = Some(TCON_WAKEUP1);
    table[Interrupt::CP0_ITCM_ECC as usize] = Some(TCM_ECC);
    table[Interrupt::CP1_DTCM_ECC as usize] = Some(TCM_ECC);
    table[Interrupt::UCD_CMN_ERR as usize] = Some(UCD_ERR);
    table[Interrupt::UCD_IB_ERR as usize] = Some(UCD_ERR);
    table[Interrupt::UCD_OB_ERR as usize] = Some(UCD_ERR);
    table
};
