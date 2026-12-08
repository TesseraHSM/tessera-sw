// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe data object exchange (DOE) mailbox.
//!
//! The host writes a request into the mailbox and sets Go. The request is
//! moved into a buffer that the security processor processes in place; its
//! response is then streamed back to the host. The mailbox is idle while
//! the link is down, and an abort, an FLR or PERST# drops an exchange in
//! progress, also one the security processor is working on: its response is
//! not sent, and the mailbox events still pending are dropped with it. If
//! the security processor does not answer in time, it may still be using
//! the buffer, so the mailbox reports busy (and refuses requests) and leaves
//! the buffer alone until its answer comes. A firmware update holds the
//! mailbox: it reports busy and refuses new exchanges, and an exchange in
//! progress runs to its end. After a warm or firmware-update reset, a link
//! still training from the bring-up before comes up without a PERST#
//! deassertion: the mailbox is served once it is up.

use core::cell::Cell;

use embassy_futures::select::Either;
use embassy_futures::select::Either3;
use embassy_futures::select::select;
use embassy_futures::select::select3;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::signal::Signal;
use tsra_fw_admin_pal_traits::*;

use crate::Admin;

/// Longest the security processor may take to process a request.
const SP_DOE_TIMEOUT_MS: u32 = 5_000;

/// How often to check for the security processor's late answer while it
/// may still be using the buffer.
const SP_DOE_POLL_MS: u32 = 100;

/// PCIe events the mailbox follows.
#[derive(Clone, Copy)]
pub(crate) enum DoeNotice {
    PerstDown = 1,
    PerstUp = 2,
    Flr = 4,
}

/// Mailbox state shared with the PCIe and firmware-update flows.
pub(crate) struct DoeShared {
    /// Pending [`DoeNotice`] bits.
    notices: Cell<u8>,
    kick: Signal<NoopRawMutex, ()>,
    /// An exchange is in progress.
    pub busy: Cell<bool>,
    /// A firmware update holds the mailbox (see [`Self::hold`]).
    held: Cell<bool>,
    /// The security processor may still be using the buffer: it did not
    /// answer a request in time.
    pub sp_owns: Cell<bool>,
    /// What the idle mailbox last reported: busy, or ready.
    idle_busy: Cell<bool>,
}

impl DoeShared {
    pub const fn new() -> Self {
        Self {
            notices: Cell::new(0),
            kick: Signal::new(),
            busy: Cell::new(false),
            held: Cell::new(false),
            sp_owns: Cell::new(false),
            idle_busy: Cell::new(false),
        }
    }

    /// Tells the mailbox task about a PCIe event.
    pub fn notify(&self, notice: DoeNotice) {
        self.notices.set(self.notices.get() | notice as u8);
        self.kick.signal(());
    }

    /// Holds (or releases) the mailbox for a firmware update: the mailbox
    /// task reports it busy while idle and refuses new exchanges.
    pub fn hold(&self, held: bool) {
        self.held.set(held);
        self.kick.signal(());
    }
}

/// Where the current exchange is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DoeState {
    /// Link down: the mailbox is not serviced.
    Standby,
    /// No exchange.
    Idle,
    /// Receiving a request.
    Receiving,
    /// Sending a response.
    Sending,
    /// An error was reported; only an abort, FLR or PERST# clears it.
    Error,
}

impl DoeState {
    /// Whether a request may be received.
    const fn can_receive(self) -> bool {
        matches!(self, DoeState::Idle | DoeState::Receiving)
    }
}

impl<P: AdminPal> Admin<P> {
    /// Services the DOE mailbox forever.
    pub async fn run_doe(&self) -> ! {
        let mut state = if self.pal.link_status().is_some() {
            self.doe_idle(false);
            DoeState::Idle
        } else {
            DoeState::Standby
        };
        // After a warm or firmware-update reset, a link that is not up yet
        // may still be training from the bring-up of the image before: no
        // PERST# deassertion reports it, so the link is watched until it is
        // up or PERST# resets it.
        let mut link_unknown =
            state == DoeState::Standby && self.pal.reset_type() != ResetType::Por;
        loop {
            let event = if self.doe.sp_owns.get() || link_unknown {
                match select3(
                    self.pal.doe_event(),
                    self.doe.kick.wait(),
                    self.pal.sleep_ms(SP_DOE_POLL_MS),
                )
                .await
                {
                    Either3::First(event) => Some(event),
                    _ => None,
                }
            } else {
                match select(self.pal.doe_event(), self.doe.kick.wait()).await {
                    Either::First(event) => Some(event),
                    Either::Second(()) => None,
                }
            };
            if link_unknown && self.pal.link_status().is_some() {
                // Up without a PERST# deassertion: serve the mailbox, the
                // event that woke this task included.
                link_unknown = false;
                if state == DoeState::Standby {
                    self.doe_idle(false);
                    state = DoeState::Idle;
                }
            }
            if self.doe.sp_owns.get() && !self.pal.sp_doe_pending() {
                self.doe.sp_owns.set(false);
                info!(self, "doe: SP released the buffer");
                // No exchange used the buffer since: clear what the SP left.
                self.pal.doe_abort();
                if state == DoeState::Idle {
                    self.doe_report_idle();
                }
            }
            let notices = self.doe.notices.replace(0);
            let mut reset = false;
            if notices & DoeNotice::PerstDown as u8 != 0 {
                if state != DoeState::Standby && state != DoeState::Idle {
                    self.doe_drop();
                }
                state = DoeState::Standby;
                self.doe.busy.set(false);
                link_unknown = false;
                reset = true;
            }
            if notices & DoeNotice::PerstUp as u8 != 0 && state == DoeState::Standby {
                // The link bring-up re-enabled the mailbox hardware: what
                // was latched before is stale.
                self.pal.doe_discard_events();
                self.doe_idle(false);
                state = DoeState::Idle;
                link_unknown = false;
                reset = true;
            }
            if notices & DoeNotice::Flr as u8 != 0 && state != DoeState::Standby {
                self.pal.doe_discard_events();
                self.doe_idle(state != DoeState::Idle);
                state = DoeState::Idle;
                reset = true;
            }
            // An event taken before a reset belongs to the dropped exchange.
            if reset {
                continue;
            }
            let Some(event) = event else {
                // The firmware update's hold may have changed what the idle
                // mailbox reports.
                let busy = self.doe.held.get() || self.doe.sp_owns.get();
                if state == DoeState::Idle && busy != self.doe.idle_busy.get() {
                    self.doe_report_idle();
                }
                continue;
            };
            if state == DoeState::Standby {
                continue;
            }
            state = self.doe_on_event(state, event).await;
        }
    }

    /// Ends any exchange (resetting the mailbox if `active`) and reports
    /// the mailbox ready, or busy while a firmware update holds it or the
    /// security processor may still be using the buffer.
    fn doe_idle(&self, active: bool) {
        if active {
            self.doe_drop();
            self.pal.doe_reset();
        }
        self.doe.busy.set(false);
        self.doe_report_idle();
    }

    /// Reports the idle mailbox ready, or busy while a firmware update holds
    /// it or the security processor may still be using the buffer.
    fn doe_report_idle(&self) {
        let busy = self.doe.held.get() || self.doe.sp_owns.get();
        self.doe.idle_busy.set(busy);
        self.pal.doe_set_busy(busy);
    }

    /// Drops the exchange and clears the buffer, unless the security
    /// processor may still be using it (it is cleared when the security
    /// processor answers).
    fn doe_drop(&self) {
        if !self.doe.sp_owns.get() {
            self.pal.doe_abort();
        }
    }

    /// Handles one mailbox event and returns the next state.
    async fn doe_on_event(&self, state: DoeState, event: DoeEvent) -> DoeState {
        match event {
            DoeEvent::Abort => {
                // What was latched with the abort belongs to the old
                // exchange.
                self.pal.doe_discard_events();
                self.doe_idle(state != DoeState::Idle);
                DoeState::Idle
            }
            DoeEvent::Poisoned | DoeEvent::TxOverflow | DoeEvent::RxUnderflow => {
                warn!(self, "doe: mailbox error");
                self.pal.doe_set_error();
                self.doe.busy.set(false);
                DoeState::Error
            }
            DoeEvent::RxReady | DoeEvent::Go if self.doe.sp_owns.get() => {
                // The host ignored busy: the buffer is not free yet.
                warn!(self, "doe: request while the SP holds the buffer");
                self.pal.doe_set_error();
                self.doe.busy.set(false);
                DoeState::Error
            }
            DoeEvent::RxReady | DoeEvent::Go if state == DoeState::Idle && self.doe.held.get() => {
                // The host ignored busy: no new exchange during an update.
                warn!(self, "doe: request during a firmware update");
                self.pal.doe_set_error();
                self.doe.busy.set(false);
                DoeState::Error
            }
            DoeEvent::RxReady if state.can_receive() => {
                self.doe.busy.set(true);
                if self.pal.doe_recv().is_err() {
                    self.doe.busy.set(false);
                    return DoeState::Error;
                }
                DoeState::Receiving
            }
            DoeEvent::Go if state.can_receive() => {
                self.doe.busy.set(true);
                if self.pal.doe_recv().is_err() || self.pal.doe_end_recv().is_err() {
                    self.doe.busy.set(false);
                    return DoeState::Error;
                }
                let reply = self.pal.sp_doe(SP_DOE_TIMEOUT_MS).await;
                if reply.is_err() {
                    // Keep the buffer until the security processor answers.
                    self.doe.sp_owns.set(true);
                }
                // An abort, FLR or PERST# meanwhile ended the exchange: its
                // response is dropped, and the pending event resets the
                // mailbox.
                if self.doe.notices.get() != 0 || self.pal.doe_abort_pending() {
                    return DoeState::Receiving;
                }
                match reply {
                    Ok(status) if status.is_success() => {
                        if self.pal.doe_send().is_err() {
                            self.doe.busy.set(false);
                            return DoeState::Error;
                        }
                        DoeState::Sending
                    }
                    _ => {
                        warn!(self, "doe: SP request failed");
                        self.pal.doe_set_error();
                        self.doe.busy.set(false);
                        DoeState::Error
                    }
                }
            }
            DoeEvent::TxReady if state == DoeState::Sending => {
                if self.pal.doe_send().is_err() {
                    self.doe.busy.set(false);
                    return DoeState::Error;
                }
                DoeState::Sending
            }
            DoeEvent::TxDone if state == DoeState::Sending => {
                self.pal.doe_end_send();
                self.doe_idle(false);
                DoeState::Idle
            }
            _ => state,
        }
    }
}
