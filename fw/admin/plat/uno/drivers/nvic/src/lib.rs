// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! NVIC access for the admin core.
//!
//! Event interrupts are never enabled: their pending bits are polled and
//! cleared by the platform's run loop. Only vectored interrupts are enabled.

#![no_std]

use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
pub use tsra_fw_uno_admin_pac::Interrupt;
use tsra_fw_uno_reg_cortex_m::nvic::NVIC_BASE;
use tsra_fw_uno_reg_cortex_m::nvic::regs::NvicRegs;

// SAFETY: NVIC_BASE is the architectural NVIC address, always mapped.
#[allow(unsafe_code)]
const NVIC: StaticRef<NvicRegs> = unsafe { StaticRef::new(NVIC_BASE as *const NvicRegs) };

/// Static NVIC helpers.
pub struct Nvic;

impl Nvic {
    #[inline(always)]
    fn reg_bit(irq: Interrupt) -> (usize, u32) {
        let n = irq as u32;
        ((n / 32) as usize, 1 << (n % 32))
    }

    /// Clears a stale pending state and enables `irq`.
    #[inline(always)]
    pub fn enable(irq: Interrupt) {
        let (reg, bit) = Self::reg_bit(irq);
        NVIC.icpr[reg].set(bit);
        NVIC.iser[reg].set(bit);
    }

    /// Disables `irq`.
    #[inline(always)]
    pub fn disable(irq: Interrupt) {
        let (reg, bit) = Self::reg_bit(irq);
        NVIC.icer[reg].set(bit);
    }

    /// Whether `irq` is pending.
    #[inline(always)]
    pub fn is_pending(irq: Interrupt) -> bool {
        let (reg, bit) = Self::reg_bit(irq);
        NVIC.ispr[reg].get() & bit != 0
    }

    /// Clears the pending state of `irq`. A level source that is still
    /// asserted pends again.
    #[inline(always)]
    pub fn unpend(irq: Interrupt) {
        let (reg, bit) = Self::reg_bit(irq);
        NVIC.icpr[reg].set(bit);
    }

    /// Pending bits of interrupts `32 * reg ..= 32 * reg + 31`.
    #[inline(always)]
    pub fn pending_word(reg: usize) -> u32 {
        NVIC.ispr[reg % 8].get()
    }

    /// Whether `irq` is pending in `word`, the pending bits read for its
    /// register.
    #[inline(always)]
    pub fn in_word(irq: Interrupt, word: u32) -> bool {
        word & Self::reg_bit(irq).1 != 0
    }
}
