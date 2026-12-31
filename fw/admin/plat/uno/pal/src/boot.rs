// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hardware initialization and the boot handshake.
//!
//! The admin core owns the SoC-level host interface: it resets the GDMA
//! and the IO controllers, publishes every controller's capabilities, and
//! sets up the PCIe controller, before the boot handshake:
//!
//! 1. The SP sends *prepare release*: the admin core waits for the HSM to
//!    finish its init and tells it to boot normally, then answers the SP.
//! 2. The SP sends *release*: the admin core tells the HSM to start, waits
//!    for it to run, then answers the SP.
//!
//! The SP allows 500 ms for each answer. A failed release keeps the admin
//! core in the handshake: no service starts, and the SP reboots the device.
//!
//! A power-on or warm reset resets the IO controllers, which drops every
//! host queue. A firmware-update reset keeps them, and the controller
//! registers, so host queues survive an impactless firmware update.

use embassy_time::Duration;
use tsra_fw_admin_pal_traits::*;
use tsra_fw_uno_admin_drivers_ecc as ecc;
use tsra_fw_uno_admin_drivers_gdma as gdma;
use tsra_fw_uno_admin_drivers_log::LOG;
use tsra_fw_uno_admin_drivers_log::Level;
use tsra_fw_uno_admin_drivers_msix as msix;
use tsra_fw_uno_admin_drivers_nvic::Interrupt;
use tsra_fw_uno_admin_drivers_nvic::Nvic;
use tsra_fw_uno_admin_drivers_pcie as pcie;
use tsra_fw_uno_admin_drivers_sys as sys;
use tsra_fw_uno_admin_drivers_ucd as ucd;
use tsra_fw_uno_drivers_soc::SocResetType;
use tsra_fw_uno_drivers_tcon::Tcon;

use crate::UnoAdminPal;
use crate::io::poll_until;
use crate::msg;
use crate::msg::state;

/// HSM boot status: initialized, waiting for the handshake.
const HSM_DONE: u32 = 2;
/// HSM boot status: running.
const HSM_RUN: u32 = 3;

/// Longest wait for the HSM to finish its init.
const HSM_DONE_TIMEOUT: Duration = Duration::from_millis(2000);
/// Longest wait for the HSM to run after Start (its self-tests).
const HSM_RUN_TIMEOUT: Duration = Duration::from_millis(2000);
/// Longest wait for the HSM to acknowledge a state change.
const HSM_ACK_TIMEOUT_MS: u32 = 1000;

/// Vectored error-report interrupts.
const ERROR_IRQS: [Interrupt; 7] = [
    Interrupt::CP1_DTCM_ECC,
    Interrupt::GSRAM_ECC,
    Interrupt::CP0_ITCM_ECC,
    Interrupt::GDMA_ERR,
    Interrupt::UCD_CMN_ERR,
    Interrupt::UCD_IB_ERR,
    Interrupt::UCD_OB_ERR,
];

fn info(msg: &'static str, args: &[u32]) {
    LOG.log(Level::Info, 0, msg, args);
}

fn error(msg: &'static str, args: &[u32]) {
    LOG.log(Level::Error, 0, msg, args);
}

/// Disarms wakeup timer 1 and enables its interrupt, the crash
/// notification from the other cores.
///
/// The boot stage arms the timer as a held (level) interrupt to stop any
/// core still running before it resets them, and leaves it armed. The
/// interrupt is enabled only once the disarm has taken effect.
fn enable_crash_notification() {
    Tcon::disable_wakeup_timer1();
    // Read back so the write has reached the timer.
    let ctrl = sys::wakeup_ctrl();
    cortex_m::asm::dsb();
    for _ in 0..1000 {
        Nvic::unpend(Interrupt::TCON_WAKEUP1);
        sys::delay_us(10);
        if !Nvic::is_pending(Interrupt::TCON_WAKEUP1) {
            Nvic::enable(Interrupt::TCON_WAKEUP1);
            return;
        }
    }
    error(
        "admin: wakeup 1 stays asserted, crash notification off",
        &[ctrl, sys::wakeup_ctrl()],
    );
}

/// Validation builds: selects the HSM self-test the SP asked to fail.
///
/// The HSM reads the selection, `u32::MAX` for none, before its
/// pre-operational self-tests, which it runs once told to start. A request
/// for the admin core (core 1) selects its test ID if the matching HSM build
/// runs that test; health-test requests and other IDs select none. The
/// request is consumed, so the test fails once.
#[cfg(feature = "fips_validation_hooks")]
fn select_negative_self_test() {
    use tsra_fw_uno_reg_soc::io_gsram::NEGATIVE_SELF_TEST as REQ;
    /// Core ID of requests for the admin core.
    const ADMIN_CORE: u32 = 1;

    let request = sys::take_negative_self_test_request();
    let id = REQ::TEST_ID.read(request);
    let for_admin = REQ::CORE_ID.read(request) == ADMIN_CORE;
    let selected = if for_admin && REQ::NEG_KIND.read(request) == 0 && hsm_runs(id) {
        id
    } else {
        u32::MAX
    };
    sys::select_hsm_negative_self_test(selected);
    if request != 0 {
        info(
            "admin: negative self-test request, selected",
            &[request, selected],
        );
    }
}

/// Whether the matching HSM build runs self-test `id` (see the HSM's
/// `classify`). The bulk AES tests, IDs 0..=4, run there only without
/// `bulk_crypto`; IDs 6 and 7 name tests the reference firmware's admin
/// core ran, which this one does not.
#[cfg(feature = "fips_validation_hooks")]
const fn hsm_runs(id: u32) -> bool {
    match id {
        0..=4 => !cfg!(feature = "bulk_crypto"),
        5 | 8..=76 => true,
        _ => false,
    }
}

/// Brings up the hardware the admin core owns.
pub fn init(pal: &UnoAdminPal) {
    sys::init_stack_guard();
    tsra_fw_uno_drivers_systick::init();
    sys::heartbeat();

    let reset = match tsra_fw_uno_drivers_soc::reset_type() {
        SocResetType::WarmReset => ResetType::Warm,
        SocResetType::FwUpdateWarmReset => ResetType::FwUpdate,
        _ => ResetType::Por,
    };
    pal.reset.set(reset);
    let (por, fw_update) = (reset == ResetType::Por, reset == ResetType::FwUpdate);
    info("admin: init, reset type", &[reset as u32]);
    #[cfg(feature = "fips_validation_hooks")]
    select_negative_self_test();

    sys::init_sp_log_ring();

    // Crash notification from the other cores, and error interrupts.
    enable_crash_notification();
    gdma::reset();
    ecc::init();
    for irq in ERROR_IRQS {
        Nvic::enable(irq);
    }

    if !fw_update {
        sys::zeroize_key_vault();
    }
    sys::reset_gdma();
    if !fw_update {
        for core in 0..2 {
            if !ucd::io_init(core) {
                error(
                    "admin: IO controller still enabled after reset",
                    &[core as u32],
                );
            }
        }
    }

    pal.chan.init();
    for id in 0..ucd::CONTROLLERS {
        ucd::ctrl_init(id, por);
    }
    gdma::init();
    if por {
        msix::enable();
    }
    if !fw_update {
        ucd::ctrl_events_init();
    }
    if !(fw_update && ucd::chan_enabled()) && !ucd::chan_create() {
        error("admin: admin channel already enabled", &[]);
    }
    if por {
        pcie::por_init();
    }
    sys::heartbeat();
    info("admin: init done", &[]);
}

/// Sends a state change to the HSM and checks its acknowledgement.
async fn hsm_state(pal: &UnoAdminPal, new_state: u8) -> bool {
    match pal
        .chan
        .hsm_request(|tag| msg::state_change(tag, new_state), HSM_ACK_TIMEOUT_MS)
        .await
    {
        Ok(reply) if msg::status(reply[0]) == 0 => true,
        Ok(reply) => {
            error("boot: HSM refused state", &[u32::from(new_state), reply[0]]);
            false
        }
        Err(_) => {
            error("boot: HSM state change timed out", &[u32::from(new_state)]);
            false
        }
    }
}

/// Prepare release: the HSM initialized and told to boot normally.
async fn prepare(pal: &UnoAdminPal) -> bool {
    pal.chan.init_hsm();
    // A previous image's "running" may still be there: wait for "done".
    if !poll_until(HSM_DONE_TIMEOUT, || sys::hsm_boot_status() == HSM_DONE).await {
        error(
            "boot: HSM not initialized, status",
            &[sys::hsm_boot_status()],
        );
        return false;
    }
    hsm_state(pal, state::NORMAL_BOOT).await
}

/// Release: the HSM started and running.
async fn release(pal: &UnoAdminPal) -> bool {
    if !hsm_state(pal, state::START).await {
        return false;
    }
    if !poll_until(HSM_RUN_TIMEOUT, || sys::hsm_boot_status() == HSM_RUN).await {
        error("boot: HSM not running, status", &[sys::hsm_boot_status()]);
        return false;
    }
    true
}

/// Runs the boot handshake with the SP and the HSM.
pub async fn handshake(pal: &UnoAdminPal) {
    loop {
        let request = pal.chan.sp_next().await;
        let (ok, done) = match msg::state_of(&request) {
            Some(state::PREPARE_RELEASE) => (prepare(pal).await, false),
            Some(state::RELEASE) => {
                let ok = release(pal).await;
                (ok, ok)
            }
            _ => {
                error("boot: unexpected SP request", &[request[0]]);
                let _ = pal
                    .chan
                    .sp_reply(&msg::bare_reply(request[0], IpcStatus::NOT_SUPPORTED.0));
                continue;
            }
        };
        let status = if ok {
            IpcStatus::SUCCESS
        } else {
            IpcStatus::FAILED
        };
        if !pal.chan.sp_reply(&msg::echo(&request, status.0)) {
            error("boot: SP reply ring full", &[]);
        }
        info(
            "boot: SP state change done (state, ok)",
            &[request[1] & 0xFF, u32::from(ok)],
        );
        if done {
            break;
        }
    }
    if pal.reset.get() == ResetType::FwUpdate {
        // The previous image stopped fetching and masked controller events
        // for the update.
        ucd::set_inbound_paused(0, false);
        ucd::set_inbound_paused(1, false);
        ucd::set_ctrl_events_masked(false);
    }
    info("boot: complete", &[]);
}
