// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe integrity and data encryption (IDE) interrupt servicing.
//!
//! The SP programs keys, streams and interrupt enables. The admin core
//! mirrors a host-initiated receive key-set swap onto the transmit side,
//! and reports a stream turning insecure.

#![no_std]
#![allow(unsafe_code)]

use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::pcie_ide::PCIE_IDE_BASE;
use tsra_fw_uno_reg_soc::pcie_ide::regs::PcieIdeRegs;

// SAFETY: fixed MMIO address of the IDE block, always mapped.
const IDE: StaticRef<PcieIdeRegs> = unsafe { StaticRef::new(PCIE_IDE_BASE as *const PcieIdeRegs) };

const RX_KBIT_TOGGLED: u32 = 1 << 8;
const INSECURE_STREAM: u32 = 1 << 12;
const KBITS: u32 = 0x7;

/// Services the pending IDE interrupt causes. Returns the interrupt
/// status if a stream became insecure.
pub fn service() -> Option<u32> {
    let status = IDE.io_irq_status.get();
    if status == 0 {
        return None;
    }
    if status & RX_KBIT_TOGGLED != 0 {
        let link = IDE.rx_lnk_kbit_toggled.get();
        let selective = IDE.rx_slt_kbit_toggled.get();
        if link != 0 {
            IDE.tx_lnk_kbit_cfg
                .set(IDE.rx_lnk_kbit_current.get() & KBITS);
        }
        if selective != 0 {
            IDE.tx_slt_kbit1_cfg
                .set(IDE.rx_slt_kbit_current.get() & KBITS);
        }
    }
    // Clear every cause seen (transmit-side toggles follow our own swap).
    IDE.io_irq_status.set(status);
    (status & INSECURE_STREAM != 0).then_some(status)
}
