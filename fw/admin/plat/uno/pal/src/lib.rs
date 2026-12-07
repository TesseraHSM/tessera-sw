// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Uno platform layer of the admin core firmware.
//!
//! [`UnoAdminPal`] implements the admin PAL traits on the Uno SoC: the
//! queue controller (UCD), the GDMA, the PCIe controller and its DOE and
//! IDE blocks, MSI-X, and the IPC channels to the HSM and the SP.
//!
//! | Module | Contents |
//! |---|---|
//! | `boot` | Hardware bring-up by reset type, and the start-up handshake |
//! | `chan` | Message channels to the HSM and the SP, and the PCIe reset event |
//! | `msg` | IPC message encoding |
//! | `ipc` | `AdminHsm` and `AdminSp`: request decoding and replies |
//! | `io` | `AdminIo` and `AdminDma`: the admin channel and host copies |
//! | `hw` | `AdminCtrl`, `AdminPcie` and `AdminDoe` |
//! | `event` | Event state the run loop hands to the tasks |
//! | this module | `AdminPlatform`, the persistent resource table, and the event interrupt scan |
//!
//! # Event interrupts
//!
//! Event interrupts are never enabled in the NVIC. The application's run
//! loop calls [`UnoAdminPal::poll_once`] after every executor pass; it
//! checks their pending bits, acknowledges the sources and wakes the tasks
//! waiting for them. The IPC channels and the admin command receiver also
//! re-poll their rings every 100 ms, so a lost interrupt only delays them.
//!
//! # Threading
//!
//! The platform is used from thread mode only, on one core: by the tasks
//! of one executor and by the run loop between executor passes. It uses
//! plain interior mutability; interrupt handlers never touch it.
//!
//! The design is described in `docs/admin` at the repository root.

#![no_std]
#![allow(unsafe_code)]

mod boot;
mod chan;
mod event;
mod hw;
mod io;
mod ipc;
mod msg;

use core::cell::Cell;

use embassy_time::Instant;
use embassy_time::Timer;
use tsra_fw_admin_pal_traits::*;
use tsra_fw_uno_admin_drivers_doe as doe;
use tsra_fw_uno_admin_drivers_ide as ide;
use tsra_fw_uno_admin_drivers_log::LOG;
use tsra_fw_uno_admin_drivers_log::Level;
use tsra_fw_uno_admin_drivers_nvic::Interrupt;
use tsra_fw_uno_admin_drivers_nvic::Nvic;
use tsra_fw_uno_admin_drivers_pcie as pcie;
use tsra_fw_uno_admin_drivers_sys as sys;
use tsra_fw_uno_admin_drivers_ucd as ucd;

use crate::chan::Channels;
use crate::event::Pending;
use crate::io::QueueIo;

/// The admin core's platform.
pub struct UnoAdminPal {
    reset: Cell<ResetType>,
    chan: Channels,
    io: QueueIo,
    ctrl_events: Pending<CtrlEvents>,
    pcie_events: Pending<Option<PcieEvents>>,
    doe_irqs: Pending<u32>,
    doe: Cell<hw::DoeXfer>,
}

// SAFETY: the platform is used only from thread mode on a single core: by
// the tasks of one executor and by the run loop between executor passes.
// Interrupt handlers do not touch it.
unsafe impl Sync for UnoAdminPal {}

impl UnoAdminPal {
    /// The platform, before [`AdminPal::init`] brings up the hardware.
    pub const fn new() -> Self {
        Self {
            reset: Cell::new(ResetType::Por),
            chan: Channels::new(),
            io: QueueIo::new(),
            ctrl_events: Pending::new(CtrlEvents {
                en_changed: FnSet::EMPTY,
                nssr: FnSet::EMPTY,
            }),
            pcie_events: Pending::new(None),
            doe_irqs: Pending::new(0),
            doe: Cell::new(hw::DoeXfer { len: 0, offset: 0 }),
        }
    }

    /// Services the event interrupts: acknowledges each pending source and
    /// wakes the tasks waiting for it. Called by the run loop after every
    /// executor pass.
    pub fn poll_once(&self) {
        LOG.drain();
        let p2 = Nvic::pending_word(2);
        let p3 = Nvic::pending_word(3);
        let p4 = Nvic::pending_word(4);
        let p5 = Nvic::pending_word(5);
        if p2 | p3 | p4 | p5 == 0 {
            return;
        }
        if Nvic::in_word(Interrupt::PCIE_PERST_DOWN, p5) {
            Nvic::unpend(Interrupt::PCIE_PERST_DOWN);
            pcie::ack_perst_down();
            self.pcie_events
                .update(|e| e.get_or_insert_default().perst_down = true);
        }
        if Nvic::in_word(Interrupt::PCIE_PERST_UP, p5) {
            Nvic::unpend(Interrupt::PCIE_PERST_UP);
            pcie::ack_perst_up();
            self.pcie_events
                .update(|e| e.get_or_insert_default().perst_up = true);
        }
        if Nvic::in_word(Interrupt::PCIE, p5) {
            Nvic::unpend(Interrupt::PCIE);
            self.on_pcie_irq();
        }
        if Nvic::in_word(Interrupt::UCD, p3) {
            Nvic::unpend(Interrupt::UCD);
            let (en, nssr) = ucd::take_ctrl_events();
            if en | nssr != 0 {
                self.ctrl_events.update(|e| {
                    e.en_changed.merge(FnSet::from_bits(en));
                    e.nssr.merge(FnSet::from_bits(nssr));
                });
            }
        }
        if Nvic::in_word(Interrupt::INTC_IPC, p4) {
            Nvic::unpend(Interrupt::INTC_IPC);
            self.chan.ipc.wake();
        }
        if Nvic::in_word(Interrupt::UCD_OBCQ2, p3) {
            Nvic::unpend(Interrupt::UCD_OBCQ2);
            self.io.on_tx();
        }
        if Nvic::in_word(Interrupt::GDMA_CQ0, p2) {
            Nvic::unpend(Interrupt::GDMA_CQ0);
            self.io.on_dma();
        }
        if Nvic::in_word(Interrupt::UCD_IBCQ2, p3) {
            Nvic::unpend(Interrupt::UCD_IBCQ2);
            self.io.on_rx();
        }
        if Nvic::in_word(Interrupt::PCIE_DOE, p5) {
            Nvic::unpend(Interrupt::PCIE_DOE);
            let irqs = doe::take_irqs();
            if irqs != 0 {
                self.doe_irqs.update(|v| *v |= irqs);
            }
        }
        if Nvic::in_word(Interrupt::PCIE_IDE, p5) {
            Nvic::unpend(Interrupt::PCIE_IDE);
            if let Some(status) = ide::service() {
                self.pcie_events
                    .update(|e| e.get_or_insert_default().ide_insecure = Some(status));
            }
        }
    }

    fn on_pcie_irq(&self) {
        let ev = pcie::take_events();
        if !ev.flr && ev.vflr == 0 && ev.tdisp.is_none() {
            return;
        }
        self.pcie_events.update(|e| {
            let e = e.get_or_insert_default();
            e.flr |= ev.flr;
            e.vflr |= ev.vflr;
            if let Some(t) = ev.tdisp {
                let mut fns = FnSet::from_bits(t.fns);
                if let Some(prev) = e.tdisp {
                    fns.merge(prev.fns);
                }
                e.tdisp = Some(TdispInfo { fns, regs: t.regs });
            }
        });
    }

    /// Whether a PCIe reset was raised that the PCIe task has not taken
    /// yet: latched by [`Self::poll_once`], or still pending in the NVIC.
    fn pcie_reset_raised(&self) -> bool {
        let latched = self
            .pcie_events
            .get()
            .is_some_and(|e| e.perst_down || e.perst_up || e.flr || e.vflr != 0);
        latched
            || Nvic::is_pending(Interrupt::PCIE_PERST_DOWN)
            || Nvic::is_pending(Interrupt::PCIE_PERST_UP)
            || Nvic::is_pending(Interrupt::PCIE)
    }
}

impl Default for UnoAdminPal {
    fn default() -> Self {
        Self::new()
    }
}

fn level(level: LogLevel) -> Level {
    match level {
        LogLevel::Error => Level::Error,
        LogLevel::Warn => Level::Warn,
        LogLevel::Info => Level::Info,
    }
}

/// Persisted form of a resource table entry: `[owned, pfn, alloc, id]`.
fn entry_word(i: usize, e: &ResEntry) -> u32 {
    let (owned, pfn) = match e.owner {
        Some(f) => (1, u32::from(f.raw())),
        None => (0, 0),
    };
    owned | pfn << 8 | u32::from(e.alloc) << 16 | (i as u32) << 24
}

/// CRC of the table's owner bytes, a free entry counting as `[0, 0]`: a
/// table written by an earlier image may keep a freed entry's function byte.
fn table_crc(words: &[u32; NUM_RESOURCES]) -> u32 {
    words.iter().fold(0, |crc, w| {
        let owner = if w & 0xFF == 0 { 0 } else { *w as u16 };
        crc32(crc, &owner.to_le_bytes())
    })
}

impl AdminPlatform for UnoAdminPal {
    fn now_ms(&self) -> u64 {
        Instant::now().as_millis()
    }

    async fn sleep_ms(&self, ms: u32) {
        Timer::after_millis(u64::from(ms)).await;
    }

    fn log(&self, lvl: LogLevel, msg: &'static str, args: &[u32]) {
        LOG.log(level(lvl), Instant::now().as_millis() as u32, msg, args);
    }

    fn heartbeat(&self) {
        sys::heartbeat();
    }

    fn reset_type(&self) -> ResetType {
        self.reset.get()
    }

    fn identity(&self) -> Identity {
        Identity {
            fw_version: sys::fw_version(),
            soc_id: sys::soc_id(),
            svn: sys::svn(),
        }
    }

    fn res_table_load(&self, table: &mut [ResEntry; NUM_RESOURCES]) -> bool {
        let (words, crc) = sys::res_table_read();
        if table_crc(&words) != crc {
            return false;
        }
        for (entry, w) in table.iter_mut().zip(words) {
            let owner = match (w & 0xFF, (w >> 8) & 0xFF) {
                (0, _) => None,
                (_, pfn) => match Pfn::from_index(pfn as usize) {
                    Some(f) => Some(f),
                    None => return false,
                },
            };
            *entry = ResEntry {
                owner,
                alloc: if owner.is_some() { (w >> 16) as u8 } else { 0 },
            };
        }
        true
    }

    fn res_table_store(&self, table: &[ResEntry; NUM_RESOURCES]) {
        let mut words = [0u32; NUM_RESOURCES];
        for (i, (w, e)) in words.iter_mut().zip(table).enumerate() {
            *w = entry_word(i, e);
        }
        sys::res_table_write(&words, table_crc(&words));
    }

    fn set_inbound_paused(&self, control: bool, fast: bool) {
        ucd::set_inbound_paused(0, control);
        ucd::set_inbound_paused(1, fast);
    }

    fn inbound_paused(&self) -> (bool, bool) {
        (ucd::inbound_paused(0), ucd::inbound_paused(1))
    }

    fn set_ctrl_events_masked(&self, masked: bool) {
        ucd::set_ctrl_events_masked(masked);
    }

    fn fips_error(&self) -> ! {
        tsra_fw_uno_admin_fault::enter_error_state("admin: self-test guard expired")
    }

    fn trigger_crash(&self, kind: u32) -> ! {
        tsra_fw_uno_admin_fault::trigger_crash(kind)
    }
}

impl AdminIo for UnoAdminPal {
    async fn recv_cmd(&self) -> AdminCmd {
        self.io.recv().await
    }

    async fn post_cqe(&self, cmd: &AdminCmd, completion: AdminCompletion) -> AdminResult<()> {
        self.io.post(cmd, completion).await
    }

    fn release_cmd(&self, cmd: AdminCmd) {
        self.io.release(cmd);
    }
}

impl AdminDma for UnoAdminPal {
    async fn dma_to_host(&self, pfn: Pfn, host_addr: u64, data: &[u8]) -> AdminResult<()> {
        self.io.write_host(pfn, host_addr, data).await
    }

    async fn dma_from_host(&self, pfn: Pfn, host_addr: u64, data: &mut [u8]) -> AdminResult<()> {
        self.io.read_host(pfn, host_addr, data).await
    }

    async fn dma_from_host_to_fw(&self, pfn: Pfn, host_addr: u64, len: usize) -> AdminResult<()> {
        if len > FW_UPDATE_BUF_SIZE {
            return Err(AdminError::InvalidArg);
        }
        self.io.host_to_sram(pfn, host_addr, io::FW_BUF, len).await
    }

    async fn dma_fw_to_host(&self, pfn: Pfn, host_addr: u64, len: usize) -> AdminResult<()> {
        if len > FW_UPDATE_BUF_SIZE {
            return Err(AdminError::InvalidArg);
        }
        self.io.sram_to_host(pfn, host_addr, io::FW_BUF, len).await
    }
}

impl AdminPal for UnoAdminPal {
    fn init(&self) {
        boot::init(self);
    }

    async fn boot(&self) {
        boot::handshake(self).await;
    }
}
