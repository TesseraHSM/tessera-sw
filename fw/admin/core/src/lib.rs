// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Admin core: platform-independent logic of the admin (controller
//! management) firmware.
//!
//! The admin core owns the device's controller-management plane. It serves
//! the admin queues of the PF and its VFs (queue creation, resource
//! assignment, identify, features, live migration), follows controller
//! enable/disable and NVM subsystem resets, handles PCIe resets and
//! function-level resets, and answers the security processor (firmware
//! update, stop-interface, DOE, TDISP) and the HSM core (self-test
//! quiesce).
//!
//! This crate is a pure async library with no executor dependency. A single
//! [`Admin`] lives in platform-owned static storage; the platform's
//! executor runs each `run_*` method as its own task.
//!
//! # Tasks
//!
//! | Method | Role |
//! |---|---|
//! | [`Admin::run_cmd_dispatch`] | Receives admin commands |
//! | [`Admin::run_cmd_worker`] | Executes admin commands (several instances) |
//! | [`Admin::run_ctrl`] | Controller enable/disable and NVM subsystem resets |
//! | [`Admin::run_pcie`] | PERST#, PF FLR, TDISP and IDE events |
//! | [`Admin::run_vflr`] | VF function-level resets |
//! | [`Admin::run_sp_requests`] | Security-processor requests (firmware update) |
//! | [`Admin::run_stop_interface`] | Security-processor stop-interface requests |
//! | [`Admin::run_hsm_requests`] | HSM requests (self-test quiesce) |
//! | [`Admin::run_doe`] | DOE mailbox |
//! | [`Admin::run_tdisp`] | TDISP notifications to the security processor |
//! | [`Admin::run_heartbeat`] | Liveliness indicator |
//! | [`Admin::run_telemetry`] | Link monitoring |
//!
//! # Documentation
//!
//! The design, the flows, the admin command set and the inter-core
//! messages are described in `docs/admin` at the repository root.

#![no_std]

/// Logs an informational message with numeric arguments.
macro_rules! info {
    ($admin:expr, $msg:literal $(, $arg:expr)* $(,)?) => {
        $admin.pal.log(
            ::tsra_fw_admin_pal_traits::LogLevel::Info,
            $msg,
            &[$($arg as u32),*],
        )
    };
}

/// Logs a warning with numeric arguments.
macro_rules! warn {
    ($admin:expr, $msg:literal $(, $arg:expr)* $(,)?) => {
        $admin.pal.log(
            ::tsra_fw_admin_pal_traits::LogLevel::Warn,
            $msg,
            &[$($arg as u32),*],
        )
    };
}

/// Logs an error with numeric arguments.
macro_rules! error {
    ($admin:expr, $msg:literal $(, $arg:expr)* $(,)?) => {
        $admin.pal.log(
            ::tsra_fw_admin_pal_traits::LogLevel::Error,
            $msg,
            &[$($arg as u32),*],
        )
    };
}

mod cmd;
mod ctrl;
mod doe;
mod func;
mod hsm;
mod lm;
mod pcie;
mod quiesce;
mod sp;
mod tdisp;

use core::cell::Cell;
use core::cell::RefCell;

use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::mutex::Mutex;
use embassy_sync::mutex::MutexGuard;
use embassy_sync::signal::Signal;
use func::FuncMgr;
use tsra_fw_admin_pal_traits::*;

/// Depth of the queue between the command dispatcher and the workers.
const CMD_QUEUE_DEPTH: usize = 8;

/// Liveliness refresh period. The security processor checks it every
/// second.
const HEARTBEAT_MS: u32 = 250;

/// Link monitoring period.
const TELEMETRY_MS: u32 = 1000;

/// An admin command with the epoch of its function when it was fetched.
struct CmdJob {
    cmd: AdminCmd,
    epoch: u32,
}

/// The admin firmware core.
///
/// Holds the platform and all cross-task state. Every field uses
/// single-threaded interior mutability; no borrow is held across an await.
pub struct Admin<P: AdminPal> {
    pal: P,
    funcs: RefCell<FuncMgr>,
    /// Serializes state changes of one function (admin commands acting on
    /// it, controller events, function-level resets, stop-interface).
    fn_locks: [Mutex<NoopRawMutex, ()>; NUM_FUNCTIONS],
    cmds: Channel<NoopRawMutex, CmdJob, CMD_QUEUE_DEPTH>,
    /// Commands fetched and not yet finished.
    cmds_busy: Cell<u32>,
    /// Live-migration image buffer.
    lm_buf: Mutex<NoopRawMutex, lm::LmBuf>,
    /// The controller task has no change pending or in progress.
    ctrl_idle: Cell<bool>,
    /// The PCIe task is handling a PCIe reset.
    pcie_busy: Cell<bool>,
    /// Bumped whenever the PCIe task starts handling PCIe resets.
    pcie_resets: Cell<u32>,
    vflr_pending: Cell<u64>,
    /// The VF FLR task is resetting VFs.
    vflr_busy: Cell<bool>,
    vflr_kick: Signal<NoopRawMutex, ()>,
    tdisp: RefCell<tdisp::TdispQueue>,
    tdisp_kick: Signal<NoopRawMutex, ()>,
    doe: doe::DoeShared,
    quiesce: quiesce::Quiesce,
    rng: hsm::RngState,
}

impl<P: AdminPal> Admin<P> {
    /// Creates the core around an initialized platform.
    pub fn new(pal: P) -> Self {
        Self {
            pal,
            funcs: RefCell::new(FuncMgr::new()),
            fn_locks: [const { Mutex::new(()) }; NUM_FUNCTIONS],
            cmds: Channel::new(),
            cmds_busy: Cell::new(0),
            lm_buf: Mutex::new(lm::LmBuf::new()),
            ctrl_idle: Cell::new(true),
            pcie_busy: Cell::new(false),
            pcie_resets: Cell::new(0),
            vflr_pending: Cell::new(0),
            vflr_busy: Cell::new(false),
            vflr_kick: Signal::new(),
            tdisp: RefCell::new(tdisp::TdispQueue::new()),
            tdisp_kick: Signal::new(),
            doe: doe::DoeShared::new(),
            quiesce: quiesce::Quiesce::new(),
            rng: hsm::RngState::new(),
        }
    }

    /// The platform.
    pub fn pal(&self) -> &P {
        &self.pal
    }

    /// Rebuilds function state after the platform booted.
    ///
    /// Loads the persistent resource table, and marks ready controllers as
    /// having admin queues (their state survives warm and firmware-update
    /// resets). On a warm reset the queues the host created are forgotten
    /// and every controller is flagged fatal so the host recovers it.
    pub fn start(&self) {
        let reset = self.pal.reset_type();
        let mut table = [ResEntry::default(); NUM_RESOURCES];
        if !self.pal.res_table_load(&mut table) {
            table = [ResEntry::default(); NUM_RESOURCES];
            if reset != ResetType::Por {
                warn!(self, "admin: resource table invalid, cleared");
            }
        }
        let mut funcs = self.funcs.borrow_mut();
        funcs.load(&table);
        if reset == ResetType::Warm {
            funcs.forget_queues();
        }
        for f in Pfn::all() {
            if self.pal.ctrl_state(f).ready {
                funcs.set_admin_valid(f, true);
            }
            if reset == ResetType::Warm {
                self.pal.set_fatal(f);
            }
        }
        self.pal.res_table_store(funcs.table());
        info!(self, "admin: started, free resources", funcs.free_count());
    }

    /// Takes the state-change lock of function `f`.
    async fn lock_fn(&self, f: Pfn) -> MutexGuard<'_, NoopRawMutex, ()> {
        self.fn_locks[f.index()].lock().await
    }

    /// Persists the resource table.
    fn store_table(&self) {
        self.pal.res_table_store(self.funcs.borrow().table());
    }

    /// Refreshes the liveliness indicator forever.
    pub async fn run_heartbeat(&self) -> ! {
        loop {
            self.pal.heartbeat();
            self.pal.sleep_ms(HEARTBEAT_MS).await;
        }
    }

    /// Logs PCIe link changes forever.
    pub async fn run_telemetry(&self) -> ! {
        let mut last: Option<LinkStatus> = None;
        loop {
            self.pal.sleep_ms(TELEMETRY_MS).await;
            let link = self.pal.link_status();
            if link != last {
                match link {
                    Some(l) => info!(self, "pcie: link up, speed/width", l.speed, l.width),
                    None => info!(self, "pcie: link down"),
                }
                last = link;
            }
        }
    }
}
