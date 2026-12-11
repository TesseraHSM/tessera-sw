// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Admin core firmware for the Uno platform: entry point and tasks.
//!
//! # Task architecture
//!
//! ```text
//!  main ──► PAL init ──► Admin::start ──► spawn boot, heartbeat ──► run loop
//!                                            │
//!                                 boot handshake (SP, HSM)
//!                                            │
//!                                  spawn the service tasks
//! ```
//!
//! Every service of the admin core is an async method of [`Admin`] that
//! runs forever; each gets its own Embassy task:
//!
//! - **`heartbeat`**: refreshes the liveliness word the SP checks. It is
//!   spawned with `boot`, so the word is refreshed during the handshake too.
//! - **`boot`**: runs the start-up handshake with the SP and the HSM
//!   ([`AdminPal::boot`]), then spawns the other tasks and ends.
//! - **`cmd_dispatch`**, and **`cmd_worker`** (`CMD_WORKERS` instances):
//!   admin commands. A function has one command in flight at most, so the
//!   workers serve different functions concurrently.
//! - **`ctrl`**, **`pcie`**, **`vflr`**: controller events, PCIe resets and
//!   VF function-level resets.
//! - **`sp_requests`**, **`stop_interface`**, **`hsm_requests`**: requests
//!   from the SP and the HSM.
//! - **`doe`**, **`tdisp`**: the DOE mailbox, and TDISP notifications to
//!   the SP.
//! - **`telemetry`**: logs PCIe link changes.
//!
//! # Run loop and interrupts
//!
//! `main` polls the executor in thread mode and, after every pass, calls
//! [`UnoAdminPal::poll_once`]: it sends queued log bytes and services the
//! event interrupts (PCIe, queue controller, IPC, admin channel, GDMA, DOE
//! and IDE). Those are never enabled in the NVIC; `poll_once` scans their
//! pending bits, acknowledges the sources and wakes the tasks waiting for
//! them. The loop never sleeps. Only the error interrupts are vectored (the
//! crash notification, ECC, GDMA and queue engine errors); their handlers
//! are in `tsra_fw_uno_admin_fault`.
//!
//! # Shared state
//!
//! The one [`Admin`] instance lives in a static [`OnceLock`] that `main`
//! fills before the executor starts. Only thread-mode code (the tasks and
//! the run loop) uses it.
//!
//! The design is described in `docs/admin` at the repository root.

#![no_std]
#![no_main]

use core::mem::MaybeUninit;

use embassy_executor::Spawner;
use embassy_executor::raw;
use embassy_sync::once_lock::OnceLock;
use tsra_fw_admin_core::Admin;
use tsra_fw_admin_pal_traits::*;
use tsra_fw_uno_admin_fault as _;
use tsra_fw_uno_admin_pac as _;
use tsra_fw_uno_admin_pal::UnoAdminPal;

// The boot stage that loads this image requires every loadable section to
// be at least 16 bytes long and a multiple of 16 bytes, `.data` included.
#[used]
#[allow(unsafe_code)]
#[unsafe(link_section = ".data")]
static mut DEFAULT_DATA: [u8; 16] = [0x1; 16];

/// The admin core, shared by all tasks.
struct Shared(Admin<UnoAdminPal>);

// SAFETY: the admin core uses single-threaded interior mutability. Only the
// tasks of the one thread-mode executor and the run loop between executor
// passes use it, on a single core; interrupt handlers never do.
#[allow(unsafe_code)]
unsafe impl Sync for Shared {}

static ADMIN: OnceLock<Shared> = OnceLock::new();

/// The admin core, once `main` created it.
async fn admin() -> &'static Admin<UnoAdminPal> {
    &ADMIN.get().await.0
}

/// Admin commands executed concurrently (each function has at most one in
/// flight).
const CMD_WORKERS: usize = 4;

#[embassy_executor::task]
async fn heartbeat() -> ! {
    admin().await.run_heartbeat().await
}

#[embassy_executor::task]
async fn cmd_dispatch() -> ! {
    admin().await.run_cmd_dispatch().await
}

#[embassy_executor::task(pool_size = CMD_WORKERS)]
async fn cmd_worker() -> ! {
    admin().await.run_cmd_worker().await
}

#[embassy_executor::task]
async fn ctrl() -> ! {
    admin().await.run_ctrl().await
}

#[embassy_executor::task]
async fn pcie() -> ! {
    admin().await.run_pcie().await
}

#[embassy_executor::task]
async fn vflr() -> ! {
    admin().await.run_vflr().await
}

#[embassy_executor::task]
async fn sp_requests() -> ! {
    admin().await.run_sp_requests().await
}

#[embassy_executor::task]
async fn stop_interface() -> ! {
    admin().await.run_stop_interface().await
}

#[embassy_executor::task]
async fn hsm_requests() -> ! {
    admin().await.run_hsm_requests().await
}

#[embassy_executor::task]
async fn doe() -> ! {
    admin().await.run_doe().await
}

#[embassy_executor::task]
async fn tdisp() -> ! {
    admin().await.run_tdisp().await
}

#[embassy_executor::task]
async fn telemetry() -> ! {
    admin().await.run_telemetry().await
}

/// Runs the boot handshake, then starts every service.
#[embassy_executor::task]
async fn boot(spawner: Spawner) {
    let admin = admin().await;
    admin.pal().boot().await;
    macro_rules! spawn {
        ($task:expr) => {
            match $task {
                Ok(token) => spawner.spawn(token),
                Err(_) => admin
                    .pal()
                    .log(LogLevel::Error, "app: task spawn failed", &[]),
            }
        };
    }
    spawn!(cmd_dispatch());
    for _ in 0..CMD_WORKERS {
        spawn!(cmd_worker());
    }
    spawn!(ctrl());
    spawn!(pcie());
    spawn!(vflr());
    spawn!(sp_requests());
    spawn!(stop_interface());
    spawn!(hsm_requests());
    spawn!(doe());
    spawn!(tdisp());
    spawn!(telemetry());
    admin.pal().log(LogLevel::Info, "app: running", &[]);
}

#[cortex_m_rt::entry]
fn main() -> ! {
    // `entry` hands this to `main`, which runs once, as a `&'static mut`.
    static mut EXECUTOR: MaybeUninit<raw::Executor> = MaybeUninit::uninit();

    let _ = ADMIN.init(Shared(Admin::new(UnoAdminPal::new())));
    let Some(Shared(admin)) = ADMIN.try_get() else {
        panic!("admin: no instance");
    };
    admin.pal().init();
    admin.start();

    // Thread mode only: the pender just raises the event `wfe` waits for,
    // and the run loop never sleeps.
    let executor: &'static raw::Executor =
        EXECUTOR.write(raw::Executor::new(usize::MAX as *mut ()));
    let spawner = executor.spawner();
    match (heartbeat(), boot(spawner)) {
        (Ok(heartbeat), Ok(boot)) => {
            spawner.spawn(heartbeat);
            spawner.spawn(boot);
        }
        _ => panic!("admin: task spawn failed"),
    }

    loop {
        // SAFETY: the executor is polled only here, in thread mode.
        #[allow(unsafe_code)]
        unsafe {
            executor.poll();
        }
        admin.pal().poll_once();
    }
}
