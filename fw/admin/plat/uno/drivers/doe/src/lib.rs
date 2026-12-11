// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe data object exchange (DOE) mailbox hardware.
//!
//! The host writes a request into the mailbox's receive FIFO and sets Go;
//! firmware drains the FIFO into a buffer in shared SRAM, has the SP
//! process the request in place, then fills the transmit FIFO (512 words
//! at a time) from the same buffer.

#![no_std]
#![allow(unsafe_code)]

use tock_registers::interfaces::ReadWriteable;
use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::io_gsram::DOE_BUFFER_OFFSET;
use tsra_fw_uno_reg_soc::io_gsram::DOE_BUFFER_SIZE;
use tsra_fw_uno_reg_soc::io_gsram::IO_GSRAM_BASE;
use tsra_fw_uno_reg_soc::pcie_doe::CFG1;
use tsra_fw_uno_reg_soc::pcie_doe::CFG2;
use tsra_fw_uno_reg_soc::pcie_doe::CFG3;
use tsra_fw_uno_reg_soc::pcie_doe::PCIE_DOE_BASE;
use tsra_fw_uno_reg_soc::pcie_doe::regs::PcieDoeRegs;

// SAFETY: fixed MMIO address of the DOE block. Only accessed after the
// PCIe controller was set up (an earlier access hangs the boot ROM).
const DOE: StaticRef<PcieDoeRegs> = unsafe { StaticRef::new(PCIE_DOE_BASE as *const PcieDoeRegs) };

/// Address of the request/response buffer in shared SRAM.
pub const BUFFER: u32 = IO_GSRAM_BASE + DOE_BUFFER_OFFSET;

/// Words of the buffer.
pub const BUFFER_WORDS: u32 = DOE_BUFFER_SIZE / 4;

/// Words the transmit FIFO holds.
pub const TX_FIFO_WORDS: u32 = 512;

/// Interrupt status bits.
pub mod irq {
    /// Request data is waiting in the receive FIFO.
    pub const RX_READY: u32 = 1 << 1;
    /// The transmit FIFO can take more data.
    pub const TX_READY: u32 = 1 << 2;
    /// The host finished writing a request (DOE Go).
    pub const GO: u32 = 1 << 3;
    /// The host aborted the exchange (DOE Abort).
    pub const ABORT: u32 = 1 << 4;
    /// The host read the whole response.
    pub const TX_DONE: u32 = 1 << 7;
    /// The receive FIFO underflowed.
    pub const RX_UNDERFLOW: u32 = 1 << 8;
    /// The transmit FIFO overflowed.
    pub const TX_OVERFLOW: u32 = 1 << 9;
    /// A poisoned configuration write hit the mailbox.
    pub const POISONED: u32 = 1 << 10;
    /// Every interrupt status bit.
    pub const ALL: u32 = 0x7FF;
}

/// Mailbox status words written by firmware (whole-word writes; the
/// write-1-to-clear interrupt bit is never written).
pub mod status {
    /// No exchange: the host may write a request.
    pub const IDLE: u32 = 0;
    /// DOE Busy: the mailbox cannot take a request now.
    pub const BUSY: u32 = 1;
    /// DOE Error.
    pub const ERROR: u32 = 1 << 2;
    /// Data Object Ready: a response is waiting.
    pub const READY: u32 = 1 << 31;
}

/// Resets the mailbox and enables its interrupts.
pub fn enable_hw() {
    DOE.cfg3.modify(CFG3::DOE_FW_RST_N::SET);
    DOE.cfg3.modify(CFG3::DOE_FW_RST_N::CLEAR);
    DOE.cfg3.modify(CFG3::DOE_FW_RST_N::SET);
    DOE.capability.set(0);
    // Ready on TX done, busy on Go, error on abort, interrupts on FIFO
    // overflow/underflow, ready on abort, error on ELBI timeout, busy on
    // RX ready and on abort.
    DOE.cfg1.set(0x03A8_3300);
    DOE.cfg2.set(0);
    DOE.int_status.set(irq::ALL);
    DOE.int_en.set(
        irq::RX_READY
            | irq::TX_READY
            | irq::GO
            | irq::ABORT
            | irq::TX_DONE
            | irq::RX_UNDERFLOW
            | irq::TX_OVERFLOW
            | irq::POISONED,
    );
    DOE.status.set(status::IDLE);
}

/// Takes (and clears) the pending interrupt causes.
pub fn take_irqs() -> u32 {
    let pending = DOE.int_status.get() & irq::ALL;
    if pending != 0 {
        DOE.int_status.set(pending);
    }
    pending
}

/// Writes the mailbox status word.
pub fn set_status(value: u32) {
    DOE.status.set(value);
}

/// Words waiting in the receive FIFO.
pub fn rx_count() -> u32 {
    DOE.cfg2.read(CFG2::RX_FIFO_CNT)
}

/// Pops a word from the receive FIFO.
pub fn rx_pop() -> u32 {
    DOE.rx_fifo_rd_data.get()
}

/// Pushes a word into the transmit FIFO.
pub fn tx_push(word: u32) {
    DOE.tx_fifo_wr_data.set(word);
}

/// Marks the last pushed word as the end of the response.
pub fn set_last_dw() {
    DOE.cfg1.modify(CFG1::LAST_DW::SET);
}

/// Word `i` of the buffer.
pub fn buf_read(i: u32) -> u32 {
    // SAFETY: the DOE buffer is reserved in shared SRAM; `i` is bounded.
    unsafe { ((BUFFER + 4 * (i % BUFFER_WORDS)) as *const u32).read_volatile() }
}

/// Writes word `i` of the buffer.
pub fn buf_write(i: u32, value: u32) {
    // SAFETY: as in `buf_read`.
    unsafe { ((BUFFER + 4 * (i % BUFFER_WORDS)) as *mut u32).write_volatile(value) }
}

/// Zeroes the buffer.
pub fn buf_clear() {
    for i in 0..BUFFER_WORDS {
        buf_write(i, 0);
    }
}
