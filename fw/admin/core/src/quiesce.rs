// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Quiescing host IO: who holds submission-queue fetching paused, and
//! waiting for fetched commands to return their queue credits.

use core::cell::Cell;

use tsra_fw_admin_pal_traits::*;

use crate::Admin;

/// Interval between drain checks.
const DRAIN_POLL_MS: u32 = 2;

/// Owners of the inbound pause.
#[derive(Clone, Copy)]
pub(crate) enum PauseOwner {
    /// Impactless firmware update (control and fast path).
    Idfu = 1,
    /// HSM random-number-generator self-test (control path).
    Rng = 2,
}

/// Quiesce state shared by the firmware-update and self-test flows.
pub(crate) struct Quiesce {
    /// Bitmap of [`PauseOwner`]s holding inbound fetching paused.
    pause_owners: Cell<u8>,
    /// A firmware-update drain is in progress (or finished, awaiting the
    /// reset).
    pub idfu: Cell<bool>,
    /// The HSM's random-number-generator self-test holds the control path
    /// quiesced.
    pub rng: Cell<bool>,
}

impl Quiesce {
    pub const fn new() -> Self {
        Self {
            pause_owners: Cell::new(0),
            idfu: Cell::new(false),
            rng: Cell::new(false),
        }
    }
}

impl<P: AdminPal> Admin<P> {
    /// Adds or removes `owner` from the inbound-pause owners and applies
    /// the result.
    pub(crate) fn set_pause(&self, owner: PauseOwner, paused: bool) {
        let bit = owner as u8;
        let owners = self.quiesce.pause_owners.get();
        let owners = if paused { owners | bit } else { owners & !bit };
        self.quiesce.pause_owners.set(owners);
        self.pal
            .set_inbound_paused(owners != 0, owners & PauseOwner::Idfu as u8 != 0);
    }

    /// Stops fetching from every IO submission queue of `f` and waits, for
    /// at most `timeout_ms`, until the commands already fetched return their
    /// credits. The caller holds `f`'s lock. Returns whether they drained.
    pub(crate) async fn drain_fn_sqs(&self, f: Pfn, timeout_ms: u32) -> bool {
        self.funcs
            .borrow()
            .for_each_sq(f, |q| self.pal.set_sq_enabled(q.queue, false));
        let start = self.pal.now_ms();
        loop {
            let mut drained = true;
            self.funcs.borrow().for_each_sq(f, |q| {
                drained &= self.pal.sq_drained(q.queue);
            });
            if drained {
                return true;
            }
            if self.pal.now_ms().saturating_sub(start) >= u64::from(timeout_ms) {
                return false;
            }
            self.pal.sleep_ms(DRAIN_POLL_MS).await;
        }
    }

    /// Whether every HSM-type IO submission queue has its credits back.
    pub(crate) fn hsm_sqs_drained(&self) -> bool {
        let mut drained = true;
        self.funcs
            .borrow()
            .for_each_hsm_sq(|q| drained &= self.pal.sq_drained(q));
        drained
    }

    /// Whether every submission queue (admin queues of ready controllers and
    /// every IO queue) has its credits back.
    pub(crate) fn all_sqs_drained(&self) -> bool {
        let funcs = self.funcs.borrow();
        let mut drained = true;
        for f in Pfn::all() {
            if funcs.func(f).admin_valid {
                drained &= self.pal.sq_drained(QueueRef::Admin(f));
            }
            funcs.for_each_sq(f, |q| drained &= self.pal.sq_drained(q.queue));
            if !drained {
                return false;
            }
        }
        drained
    }
}
