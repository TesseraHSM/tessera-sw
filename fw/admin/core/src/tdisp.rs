// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TDISP notifications to the security processor.
//!
//! Security-relevant PCIe events (TDISP error interrupts, insecure IDE
//! streams, function-level resets, PERST#) are reported to the security
//! processor's TDISP policy engine, one source at a time in priority order.

use core::cell::Cell;

use tsra_fw_admin_pal_traits::*;

use crate::Admin;

/// Longest the security processor may take to answer a notification, on
/// top of stopping the interfaces of a TDISP error's functions first.
const SP_TDISP_TIMEOUT_MS: u32 = 30_000;

/// Time the security processor allows per function to stop interfaces.
const SP_STOP_IF_FN_MS: u32 = 1_200;

/// Interval between checks while a firmware update holds notifications.
const HOLD_POLL_MS: u32 = 20;

/// Notifications waiting to be sent.
pub(crate) struct TdispQueue {
    /// Pending sources, bit = [`TdispSource`] priority.
    sources: u8,
    /// Functions of pending TDISP error interrupts.
    fns: FnSet,
    /// Registers of the latest TDISP error interrupt.
    regs: [u32; 5],
    /// Status of the latest insecure-IDE interrupt.
    ide_status: u32,
    /// A PF FLR is among the pending FLRs.
    flr_pf: bool,
    /// A notification is being sent.
    pub busy: Cell<bool>,
}

const fn priority(source: TdispSource) -> u8 {
    match source {
        TdispSource::Tdisp => 0,
        TdispSource::Ide => 1,
        TdispSource::Flr => 2,
        TdispSource::PerstUp => 3,
        TdispSource::PerstDown => 4,
    }
}

const SOURCES: [TdispSource; 5] = [
    TdispSource::Tdisp,
    TdispSource::Ide,
    TdispSource::Flr,
    TdispSource::PerstUp,
    TdispSource::PerstDown,
];

impl TdispQueue {
    pub const fn new() -> Self {
        Self {
            sources: 0,
            fns: FnSet::EMPTY,
            regs: [0; 5],
            ide_status: 0,
            flr_pf: false,
            busy: Cell::new(false),
        }
    }

    /// Takes the highest-priority pending notification.
    fn pop(&mut self) -> Option<TdispNotify> {
        let source = *SOURCES
            .iter()
            .find(|s| self.sources & (1 << priority(**s)) != 0)?;
        self.sources &= !(1 << priority(source));
        let mut notify = TdispNotify {
            source,
            fns: FnSet::EMPTY,
            regs: [0; 5],
        };
        match source {
            TdispSource::Tdisp => {
                notify.fns = core::mem::take(&mut self.fns);
                notify.regs = self.regs;
            }
            TdispSource::Ide => notify.regs[0] = self.ide_status,
            TdispSource::Flr => notify.regs[0] = u32::from(core::mem::take(&mut self.flr_pf)),
            _ => {}
        }
        Some(notify)
    }
}

impl<P: AdminPal> Admin<P> {
    /// Queues a notification for the security processor. For an FLR,
    /// `regs[0]` is 1 for a PF FLR (the security processor then drops a
    /// native firmware update the host left unfinished) and 0 for VF FLRs.
    pub(crate) fn queue_tdisp(&self, source: TdispSource, fns: FnSet, regs: [u32; 5]) {
        let mut queue = self.tdisp.borrow_mut();
        queue.sources |= 1 << priority(source);
        match source {
            TdispSource::Tdisp => {
                queue.fns.merge(fns);
                queue.regs = regs;
            }
            TdispSource::Ide => queue.ide_status = regs[0],
            TdispSource::Flr => queue.flr_pf |= regs[0] != 0,
            _ => {}
        }
        self.tdisp_kick.signal(());
    }

    /// Sends queued notifications forever.
    pub async fn run_tdisp(&self) -> ! {
        loop {
            // A firmware update in progress holds notifications back; the
            // reset that follows it makes them moot.
            while self.quiesce.idfu.get() {
                self.pal.sleep_ms(HOLD_POLL_MS).await;
            }
            let next = self.tdisp.borrow_mut().pop();
            let Some(notify) = next else {
                self.tdisp_kick.wait().await;
                continue;
            };
            self.tdisp.borrow().busy.set(true);
            let timeout = SP_TDISP_TIMEOUT_MS + SP_STOP_IF_FN_MS * notify.fns.len();
            match self.pal.sp_tdisp(&notify, timeout).await {
                Ok(status) if !status.is_success() => {
                    warn!(self, "tdisp: SP status", priority(notify.source), status.0)
                }
                Err(_) => warn!(self, "tdisp: SP no reply", priority(notify.source)),
                Ok(_) => {}
            }
            self.tdisp.borrow().busy.set(false);
        }
    }

    /// Whether a notification is being sent.
    pub(crate) fn tdisp_busy(&self) -> bool {
        self.tdisp.borrow().busy.get()
    }
}
