// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe data object exchange (DOE) mailbox.
//!
//! The host writes a request into the mailbox and sets Go. The request is
//! moved into a buffer that the security processor processes in place; its
//! response is then streamed back to the host. The mailbox is idle while
//! the link is down, and an abort, an FLR or PERST# drops an exchange in
//! progress.

use core::cell::Cell;

use embassy_futures::select::Either;
use embassy_futures::select::select;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::signal::Signal;
use tsra_fw_admin_pal_traits::*;

use crate::Admin;

/// Longest the security processor may take to process a request.
const SP_DOE_TIMEOUT_MS: u32 = 5_000;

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
    /// A firmware update holds the mailbox busy so the host does not start
    /// an exchange.
    pub held: Cell<bool>,
}

impl DoeShared {
    pub const fn new() -> Self {
        Self {
            notices: Cell::new(0),
            kick: Signal::new(),
            busy: Cell::new(false),
            held: Cell::new(false),
        }
    }

    /// Tells the mailbox task about a PCIe event.
    pub fn notify(&self, notice: DoeNotice) {
        self.notices.set(self.notices.get() | notice as u8);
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
    /// Whether a request may be received. A firmware update's hold only
    /// reports the mailbox busy: an exchange the host started anyway is
    /// served, and the update's drain waits for it.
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
        loop {
            let event = match select(self.pal.doe_event(), self.doe.kick.wait()).await {
                Either::First(event) => Some(event),
                Either::Second(()) => None,
            };
            let notices = self.doe.notices.replace(0);
            if notices & DoeNotice::PerstDown as u8 != 0 {
                if state != DoeState::Standby && state != DoeState::Idle {
                    self.pal.doe_abort();
                }
                state = DoeState::Standby;
                self.doe.busy.set(false);
            }
            if notices & DoeNotice::PerstUp as u8 != 0 && state == DoeState::Standby {
                // Link bring-up re-enabled the mailbox hardware, unless
                // it failed.
                self.doe_idle(false);
                state = DoeState::Idle;
            }
            if notices & DoeNotice::Flr as u8 != 0 && state != DoeState::Standby {
                self.doe_idle(state != DoeState::Idle);
                state = DoeState::Idle;
            }
            let Some(event) = event else {
                continue;
            };
            if state == DoeState::Standby {
                continue;
            }
            state = self.doe_on_event(state, event).await;
        }
    }

    /// Ends any exchange (resetting the mailbox if `active`) and reports
    /// the mailbox ready, or busy while a firmware update holds it.
    fn doe_idle(&self, active: bool) {
        if active {
            self.pal.doe_abort();
            self.pal.doe_reset();
        }
        self.doe.busy.set(false);
        self.pal.doe_set_busy(self.doe.held.get());
    }

    /// Handles one mailbox event and returns the next state.
    async fn doe_on_event(&self, state: DoeState, event: DoeEvent) -> DoeState {
        match event {
            DoeEvent::Abort => {
                self.doe_idle(state != DoeState::Idle);
                DoeState::Idle
            }
            DoeEvent::Poisoned | DoeEvent::TxOverflow | DoeEvent::RxUnderflow => {
                warn!(self, "doe: mailbox error");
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
                match self.pal.sp_doe(SP_DOE_TIMEOUT_MS).await {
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
