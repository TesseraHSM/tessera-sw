// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Panic, exception and error-interrupt handlers of the admin core, and the
//! FIPS error state.
//!
//! On its own crash the admin core logs the cause, saves a crash dump in
//! its reserved DTCM slot (read by the SP), notifies the other cores over
//! TCON wakeup timer 1 and halts. The heartbeat stops with it, so the SP
//! collects the dumps and resets the device.
//!
//! When another core crashes it fires wakeup timer 1, which interrupts this
//! core ([`TCON_WAKEUP1`]): the admin core stops the host interface (resets
//! the GDMA and pauses fetching from host queues), saves a dump of what it
//! was doing and halts.
//!
//! The application links this crate with `use tsra_fw_uno_admin_fault as _;`.

#![no_std]
#![allow(unsafe_code)]

use core::arch::global_asm;
use core::fmt::Write;

use cortex_m_rt::ExceptionFrame;
use cortex_m_rt::exception;
use tock_registers::interfaces::Readable;
use tsra_fw_uno_admin_drivers_gdma as gdma;
use tsra_fw_uno_admin_drivers_log::LOG;
use tsra_fw_uno_admin_drivers_log::Level;
use tsra_fw_uno_admin_drivers_nvic::Interrupt;
use tsra_fw_uno_admin_drivers_nvic::Nvic;
use tsra_fw_uno_admin_drivers_sys as sys;
use tsra_fw_uno_admin_drivers_ucd as ucd;
use tsra_fw_uno_crashdump::admin_crashdump_save;
use tsra_fw_uno_crashdump::crash_format::CpuRegisterContext;
use tsra_fw_uno_crashdump::failure_code::FailureCode;
use tsra_fw_uno_drivers_tcon::Tcon;
use tsra_fw_uno_reg_cortex_m::scb::HFSR;
use tsra_fw_uno_reg_cortex_m::scb::SCB_BASE;
use tsra_fw_uno_reg_cortex_m::scb::regs::ScbRegs;

fn scb() -> &'static ScbRegs {
    // SAFETY: SCB_BASE is the architectural System Control Block, always
    // mapped; only read here.
    unsafe { &*(SCB_BASE as *const ScbRegs) }
}

fn halt() -> ! {
    loop {
        cortex_m::asm::nop();
    }
}

/// The calling code's `sp` and `pc`, for crashes with no exception frame.
#[inline(always)]
fn here() -> CpuRegisterContext {
    CpuRegisterContext {
        sp: cortex_m::register::msp::read(),
        pc: cortex_m::register::pc::read(),
        ..Default::default()
    }
}

/// The context of an exception frame; `sp` is the stack pointer before the
/// exception (soft-float: the basic 32-byte frame).
fn frame_context(ef: &ExceptionFrame) -> CpuRegisterContext {
    let mut ctx = CpuRegisterContext::from_exception_frame(ef);
    ctx.sp = ef as *const _ as u32 + core::mem::size_of::<ExceptionFrame>() as u32;
    ctx
}

/// Records this core's crash and notifies the other cores. Never returns.
fn crash(ctx: &CpuRegisterContext, code: FailureCode, info: Option<&str>) -> ! {
    // Our own notification must not interrupt us.
    Nvic::disable(Interrupt::TCON_WAKEUP1);
    Tcon::fire_wakeup_timer1();
    admin_crashdump_save(ctx, code, info);
    LOG.flush();
    halt()
}

/// Crashes on purpose, recorded as an explicit failure (test support and
/// unrecoverable conditions).
pub fn explicit_crash(info: &str) -> ! {
    LOG.write_now(Level::Error, "#### explicit crash", &[]);
    crash(&here(), FailureCode::ExplicitFailure, Some(info))
}

/// Crashes on request: 1 = hard fault, 2 = explicit failure, 3 = panic,
/// 4 = hang (heartbeat stops).
pub fn trigger_crash(kind: u32) -> ! {
    match kind {
        2 => explicit_crash("triggered"),
        3 => panic!("triggered"),
        4 => {
            LOG.write_now(Level::Error, "#### hang (triggered)", &[]);
            // SAFETY: masking interrupts only stops this core; it is meant
            // to hang.
            cortex_m::interrupt::disable();
            halt()
        }
        _ => cortex_m::asm::udf(),
    }
}

/// Enters the FIPS error state: raises the error interrupt of Mailbox0 to
/// the SP and halts. The SP then fires the crash notification (this core
/// saves an `OtherCore` dump) and resets the device.
pub fn enter_error_state(reason: &'static str) -> ! {
    LOG.write_now(Level::Error, reason, &[]);
    LOG.write_now(Level::Error, "#### FIPS error state", &[]);
    sys::raise_mailbox_error();
    halt()
}

/// A [`Write`] sink straight to the UART, for the panic message.
struct UartNow;

impl Write for UartNow {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        LOG.write_str_now(s);
        Ok(())
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    Nvic::disable(Interrupt::TCON_WAKEUP1);
    LOG.flush();
    let _ = writeln!(UartNow, "[0:ERROR] #### PANIC: {info}");
    crash(&here(), FailureCode::Panic, None)
}

/// # Safety
///
/// Called by the hardware only.
#[exception]
unsafe fn HardFault(ef: &ExceptionFrame) -> ! {
    let scb = scb();
    let cfsr = scb.cfsr.get();
    let hfsr = scb.hfsr.get();
    // Stacking failed (stack overflow into the guard): the frame is invalid.
    let stacking = scb.hfsr.is_set(HFSR::FORCED) && cfsr & (1 << 4 | 1 << 12) != 0;
    LOG.write_now(
        Level::Error,
        "#### HardFault cfsr hfsr mmfar bfar",
        &[cfsr, hfsr, scb.mmfar.get(), scb.bfar.get()],
    );
    if stacking {
        let ctx = CpuRegisterContext {
            sp: cortex_m::register::msp::read(),
            ..Default::default()
        };
        LOG.write_now(Level::Error, "stack overflow, msp", &[ctx.sp]);
        crash(&ctx, FailureCode::MemoryFault, None)
    }
    LOG.write_now(
        Level::Error,
        "pc lr sp",
        &[ef.pc(), ef.lr(), ef as *const _ as u32],
    );
    crash(&frame_context(ef), FailureCode::HardFault, None)
}

/// # Safety
///
/// Called by the hardware only.
#[exception]
unsafe fn DefaultHandler(irqn: i16) -> ! {
    LOG.write_now(Level::Error, "#### unexpected exception", &[irqn as u32]);
    let code = FailureCode::from(tsra_fw_uno_crashdump::failure_code::IRQn::from(irqn));
    crash(&here(), code, None)
}

// Another core crashed. An assembly trampoline passes the interrupted
// code's exception frame (on MSP or PSP, by EXC_RETURN bit 2).
global_asm!(
    ".global TCON_WAKEUP1
     .type TCON_WAKEUP1,%function
     .thumb_func
     .cfi_startproc
     TCON_WAKEUP1:",
    "mov r0, lr
     movs r1, #4
     tst r0, r1
     bne 0f
     mrs r0, MSP
     b admin_other_core_crashed
     0:
     mrs r0, PSP
     b admin_other_core_crashed",
    ".cfi_endproc
     .size TCON_WAKEUP1, . - TCON_WAKEUP1",
);

/// Stops the host interface and records this core's state after another
/// core crashed. Tail-called by the `TCON_WAKEUP1` trampoline with the
/// interrupted code's exception frame.
#[allow(dead_code)]
#[unsafe(no_mangle)]
extern "C" fn admin_other_core_crashed(ef: &ExceptionFrame) -> ! {
    Tcon::disable_wakeup_timer1();
    Nvic::disable(Interrupt::TCON_WAKEUP1);
    Nvic::unpend(Interrupt::TCON_WAKEUP1);
    // No more host commands or host DMA.
    sys::reset_gdma();
    ucd::pause_inbound_all();
    LOG.write_now(
        Level::Error,
        "#### another core crashed (pc lr r0 wakeup)",
        &[ef.pc(), ef.lr(), ef.r0(), sys::wakeup_ctrl()],
    );
    admin_crashdump_save(&frame_context(ef), FailureCode::OtherCore, None);
    LOG.flush();
    halt()
}

/// Double-bit ECC error in a TCM (the shared ITCM or the HSM's DTCM).
#[unsafe(no_mangle)]
extern "C" fn TCM_ECC() {
    Nvic::disable(Interrupt::CP0_ITCM_ECC);
    Nvic::disable(Interrupt::CP1_DTCM_ECC);
    LOG.write_now(Level::Error, "#### TCM double-bit ECC error", &[]);
    crash(&here(), FailureCode::DoubleBitErr, Some("TCM ECC"))
}

/// Double-bit ECC error in the shared SRAM.
#[unsafe(no_mangle)]
extern "C" fn GSRAM_ECC() {
    Nvic::disable(Interrupt::GSRAM_ECC);
    let (log0, log1) = tsra_fw_uno_admin_drivers_ecc::gsram_error_log();
    LOG.write_now(
        Level::Error,
        "#### GSRAM double-bit ECC error",
        &[log0, log1],
    );
    crash(&here(), FailureCode::DoubleBitErr, Some("GSRAM ECC"))
}

/// GDMA error. A malformed descriptor fails only its transfer (which
/// completes with an error); any other error stops the device.
#[unsafe(no_mangle)]
extern "C" fn GDMA_ERR() {
    let cause = gdma::error_cause();
    if cause.is_data_structure_only() {
        gdma::clear_data_structure_errors();
        LOG.log(Level::Warn, 0, "gdma: descriptor error", &[cause.bits()]);
        Nvic::unpend(Interrupt::GDMA_ERR);
        return;
    }
    Nvic::disable(Interrupt::GDMA_ERR);
    sys::reset_gdma();
    LOG.write_now(Level::Error, "#### GDMA error", &[cause.bits()]);
    let code = if cause.is_data_access() {
        FailureCode::GdmaDataAccessError
    } else if cause.is_dq() {
        FailureCode::GdmaDeliveryQueueError
    } else if cause.is_cq() {
        FailureCode::GdmaCompletionQueueError
    } else {
        FailureCode::GdmaDataStructureError
    };
    crash(&here(), code, Some("GDMA"))
}

/// Inbound or outbound queue engine error.
#[unsafe(no_mangle)]
extern "C" fn UCD_ERR() {
    Nvic::disable(Interrupt::UCD_IB_ERR);
    Nvic::disable(Interrupt::UCD_OB_ERR);
    let causes = ucd::mask_error_irqs();
    LOG.write_now(
        Level::Error,
        "#### queue engine error ib0 ib1 ob0 ob1",
        &causes,
    );
    crash(&here(), FailureCode::UcdIbQueueOverflowError, Some("UCD"))
}
