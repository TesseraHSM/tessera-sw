// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! GDMA of the admin core: global initialization, and channel 0, which
//! copies between shared SRAM and host memory for admin commands.
//!
//! The admin core resets and enables the whole GDMA at boot, before the
//! HSM programs its own channel. Each transfer is one delivery-queue entry
//! with an inline SGL data block on both sides; its completion-queue entry
//! carries the transfer's tag and success.

#![no_std]
#![allow(unsafe_code)]

use tock_registers::interfaces::ReadWriteable;
use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::gdma::CONTROL_STATUS;
use tsra_fw_uno_reg_soc::gdma::CQ_CHANNEL_HEAD;
use tsra_fw_uno_reg_soc::gdma::CQ_CTRL;
use tsra_fw_uno_reg_soc::gdma::GDMA_BASE;
use tsra_fw_uno_reg_soc::gdma::SQ_CHANNEL_HEAD;
use tsra_fw_uno_reg_soc::gdma::SQ_CHANNEL_TAIL;
use tsra_fw_uno_reg_soc::gdma::SQ_CTRL;
use tsra_fw_uno_reg_soc::gdma::regs::GdmaRegs;
use tsra_fw_uno_reg_soc::io_gsram::*;

// SAFETY: fixed MMIO address of the GDMA, always mapped.
const GDMA: StaticRef<GdmaRegs> = unsafe { StaticRef::new(GDMA_BASE as *const GdmaRegs) };

/// The admin channel.
const CH: usize = 0;

/// Entries of the admin channel's rings.
const DEPTH: u32 = ADMIN_GDMA_DQ_COUNT;

const fn gsram(offset: u32) -> u32 {
    IO_GSRAM_BASE + offset
}

/// Reset with AXI reads and writes enabled, engine off.
const CONTROL_RESET: u32 = 0xE;

/// Interrupt causes.
const CAUSE_DQ_ERR: u32 = 1 << 16;
const CAUSE_CQ_ERR: u32 = 1 << 17;
const CAUSE_DATA_ACCESS: u32 = 1 << 22;
const CAUSE_DATA_STRUCTURE: u32 = 1 << 23;

/// All data-structure error causes (write-1-to-clear).
const DS_ERRORS: u32 = 0x701FF;

fn wr(addr: u32, value: u32) {
    // SAFETY: GDMA rings and shadow words of the admin channel in shared
    // SRAM, owned by this driver.
    unsafe { (addr as *mut u32).write_volatile(value) }
}

fn rd(addr: u32) -> u32 {
    // SAFETY: as in `wr`.
    unsafe { (addr as *const u32).read_volatile() }
}

/// Stops the GDMA: reset held, interrupts off.
pub fn reset() {
    GDMA.control_status.set(CONTROL_RESET);
    GDMA.irq_enable.set(0);
    GDMA.int_en1.set(0);
}

/// Enables the GDMA and the admin channel, with error interrupts.
pub fn init() {
    reset();
    GDMA.int_en1.set(CAUSE_DATA_ACCESS | CAUSE_DATA_STRUCTURE);
    GDMA.control_status.modify(CONTROL_STATUS::GDMA_RST::CLEAR);
    // Delivery-queue parity, memory parity and register parity checks.
    GDMA.dp_err_ctrl
        .set(GDMA.dp_err_ctrl.get() | 1 << 1 | 1 << 6 | 1 << 7);
    GDMA.da_err_en
        .set(GDMA.da_err_en.get() | 1 | 1 << 4 | 1 << 5);
    GDMA.control_status.modify(CONTROL_STATUS::GDMA_EN::SET);

    let sq = &GDMA.sq[CH];
    sq.base_lo.set(gsram(ADMIN_GDMA_DQ_OFFSET));
    sq.base_hi.set(0);
    wr(gsram(ADMIN_GDMA_DQ_CI_SHADOW_OFFSET), 0);
    sq.head_shadow.set(gsram(ADMIN_GDMA_DQ_CI_SHADOW_OFFSET));
    GDMA.sq_ctrl[CH].write(SQ_CTRL::HEAD_SHADOW_EN::SET + SQ_CTRL::DEPTH.val(DEPTH));
    GDMA.sq_ctrl[CH].modify(SQ_CTRL::EN::SET);

    let cq = &GDMA.cq[CH];
    cq.base_lo.set(gsram(ADMIN_GDMA_CQ_OFFSET));
    cq.base_hi.set(0);
    wr(gsram(ADMIN_GDMA_CQ_PI_SHADOW_OFFSET), 0);
    cq.tail_shadow.set(gsram(ADMIN_GDMA_CQ_PI_SHADOW_OFFSET));
    cq.head.write(CQ_CHANNEL_HEAD::HEAD.val(0));
    GDMA.irq_enable.set(GDMA.irq_enable.get() | 1 << CH);
    GDMA.cq_ctrl[CH].write(CQ_CTRL::TAIL_SHADOW_EN::SET + CQ_CTRL::DEPTH.val(DEPTH));
    GDMA.cq_ctrl[CH].modify(CQ_CTRL::EN::SET);

    GDMA.da_err_en.set(GDMA.da_err_en.get() | 1 << 1 | 1 << 2);
    GDMA.int_en1.set(
        GDMA.int_en1.get() | CAUSE_DQ_ERR | CAUSE_CQ_ERR | CAUSE_DATA_ACCESS | CAUSE_DATA_STRUCTURE,
    );
}

/// Interface (memory location) of SoC memory.
pub const IFC_SOC: u32 = 0;

/// One copy of `len` bytes.
#[derive(Clone, Copy)]
pub struct Transfer {
    /// Returned with the copy's completion.
    pub tag: u16,
    /// Source address.
    pub src: u64,
    /// Interface (memory location) of the source.
    pub src_ifc: u32,
    /// Destination address.
    pub dst: u64,
    /// Interface (memory location) of the destination.
    pub dst_ifc: u32,
    /// Bytes to copy.
    pub len: u32,
}

/// Queues a copy. Returns `false` if the delivery queue is full.
pub fn submit(copy: &Transfer) -> bool {
    let sq = &GDMA.sq[CH];
    let pi = sq.tail.read(SQ_CHANNEL_TAIL::TAIL) % DEPTH;
    let next = (pi + 1) % DEPTH;
    if next == sq.head.read(SQ_CHANNEL_HEAD::HEAD) % DEPTH {
        return false;
    }
    // SGL on both sides; one inline data block each.
    let desc: [u32; 16] = [
        u32::from(copy.tag) << 16 | 1 << 12 | 1 << 11,
        copy.src_ifc | copy.dst_ifc << 8 | copy.src_ifc << 16 | copy.dst_ifc << 24,
        0,
        0,
        copy.len,
        copy.len,
        0,
        0,
        copy.src as u32,
        (copy.src >> 32) as u32,
        copy.len,
        0,
        copy.dst as u32,
        (copy.dst >> 32) as u32,
        copy.len,
        0,
    ];
    let entry = gsram(ADMIN_GDMA_DQ_OFFSET) + pi * ADMIN_GDMA_DQ_STRIDE;
    for (i, w) in desc.iter().enumerate() {
        wr(entry + 4 * i as u32, *w);
    }
    cortex_m::asm::dmb();
    sq.tail.write(SQ_CHANNEL_TAIL::TAIL.val(next));
    true
}

/// Takes the next completion, if any: the copy's tag and whether it
/// succeeded.
pub fn poll() -> Option<(u16, bool)> {
    let cq = &GDMA.cq[CH];
    let pi = rd(gsram(ADMIN_GDMA_CQ_PI_SHADOW_OFFSET)) % DEPTH;
    let ci = cq.head.read(CQ_CHANNEL_HEAD::HEAD) % DEPTH;
    if pi == ci {
        return None;
    }
    cortex_m::asm::dmb();
    let w0 = rd(gsram(ADMIN_GDMA_CQ_OFFSET) + ci * ADMIN_GDMA_CQ_STRIDE);
    cq.head.write(CQ_CHANNEL_HEAD::HEAD.val((ci + 1) % DEPTH));
    Some(((w0 >> 16) as u16, w0 & 1 != 0))
}

/// GDMA error causes.
#[derive(Clone, Copy)]
pub struct ErrorCause(u32);

impl ErrorCause {
    /// The cause bits.
    pub fn bits(self) -> u32 {
        self.0
    }

    /// Only a malformed descriptor: the transfer fails, the engine goes on.
    pub fn is_data_structure_only(self) -> bool {
        self.0 & CAUSE_DATA_STRUCTURE != 0
            && self.0 & (CAUSE_DQ_ERR | CAUSE_CQ_ERR | CAUSE_DATA_ACCESS) == 0
    }

    /// A data access error.
    pub fn is_data_access(self) -> bool {
        self.0 & CAUSE_DATA_ACCESS != 0
    }

    /// A delivery queue error.
    pub fn is_dq(self) -> bool {
        self.0 & CAUSE_DQ_ERR != 0
    }

    /// A completion queue error.
    pub fn is_cq(self) -> bool {
        self.0 & CAUSE_CQ_ERR != 0
    }
}

/// The pending error causes.
pub fn error_cause() -> ErrorCause {
    ErrorCause(GDMA.int_cause.get())
}

/// Clears the data-structure error causes.
pub fn clear_data_structure_errors() {
    GDMA.ds_err_cause.set(DS_ERRORS);
}
