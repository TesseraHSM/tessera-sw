// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Controller enable/disable and NVM subsystem resets.
//!
//! The host enables a function's controller by setting `CC.EN` after
//! programming the admin queue registers, and waits for `CSTS.RDY`. It
//! disables the controller by clearing `CC.EN` (or with an NVM subsystem
//! reset) and waits for `CSTS.RDY` to clear. Changes are processed one
//! function at a time, lowest first; subsystem resets after pending
//! enable/disable changes.

use embassy_futures::select::Either;
use embassy_futures::select::select;
use tsra_fw_admin_pal_traits::*;

use crate::Admin;

/// Longest the HSM may take to answer a controller state change.
pub(crate) const HSM_PFN_TIMEOUT_MS: u32 = 10_000;

/// Longest a disable waits for the function's submission queues to drain.
/// The host waits 10.5 s for `CSTS.RDY` to clear.
const DISABLE_DRAIN_TIMEOUT_MS: u32 = 5_000;

impl<P: AdminPal> Admin<P> {
    /// Processes controller enable/disable changes and NVM subsystem resets
    /// forever.
    pub async fn run_ctrl(&self) -> ! {
        let mut changed = FnSet::EMPTY;
        let mut nssr = FnSet::EMPTY;
        loop {
            changed.merge(self.ctrl_injected.take());
            if changed.is_empty() && nssr.is_empty() {
                match select(self.pal.ctrl_events(), self.ctrl_kick.wait()).await {
                    Either::First(events) => {
                        changed.merge(events.en_changed);
                        nssr.merge(events.nssr);
                    }
                    Either::Second(()) => {}
                }
                continue;
            }
            if let Some(f) = changed.pop_first() {
                let _guard = self.lock_fn(f).await;
                let state = self.pal.ctrl_state(f);
                match (state.ready, state.enabled) {
                    (false, true) => self.ctrl_enable(f).await,
                    (true, false) => self.ctrl_disable(f, PfnAction::Disable).await,
                    _ => {}
                }
            } else if let Some(f) = nssr.pop_first() {
                let _guard = self.lock_fn(f).await;
                self.ctrl_disable(f, PfnAction::Migrate).await;
            }
        }
    }

    /// Queues a controller-enable change the firmware made itself, in case
    /// the hardware does not report firmware writes.
    pub(crate) fn inject_ctrl_change(&self, f: Pfn) {
        let mut set = self.ctrl_injected.get();
        set.insert(f);
        self.ctrl_injected.set(set);
        self.ctrl_kick.signal(());
    }

    /// Enables `f`'s controller: tells the HSM, creates the admin queues
    /// and sets `CSTS.RDY`. The caller holds `f`'s lock.
    ///
    /// If the HSM does not accept the function (a VF has no resources yet,
    /// for example), nothing is programmed: the controller does not become
    /// ready, and the host times out. It retries by toggling `CC.EN`.
    async fn ctrl_enable(&self, f: Pfn) {
        info!(self, "ctrl: enable", f.cntrl_id());
        match self
            .pal
            .hsm_pfn_action(f, PfnAction::Enable, HSM_PFN_TIMEOUT_MS)
            .await
        {
            Ok(status) if status.is_success() => {}
            Ok(status) => {
                warn!(self, "ctrl: HSM refused enable", f.cntrl_id(), status.0);
                return;
            }
            Err(_) => {
                warn!(self, "ctrl: HSM enable no reply", f.cntrl_id());
                return;
            }
        }
        if self.create_admin_queues(f).is_err() {
            error!(self, "ctrl: admin queue creation failed", f.cntrl_id());
            return;
        }
        self.pal.set_ready(f, true);
        self.funcs.borrow_mut().set_admin_valid(f, true);
        self.pal.msix_enable(f);
    }

    /// Creates `f`'s admin completion and submission queues from the
    /// registers the host programmed.
    pub(crate) fn create_admin_queues(&self, f: Pfn) -> AdminResult<()> {
        let attrs = self.pal.admin_queue_attrs(f);
        let queue = QueueRef::Admin(f);
        self.pal
            .create_cq(f, queue, 0, attrs.acq, attrs.acqs, Some(0))?;
        if let Err(e) = self.pal.create_sq(f, queue, 0, attrs.asq, attrs.asqs) {
            self.pal.delete_cq(queue);
            return Err(e);
        }
        Ok(())
    }

    /// Disables `f`'s controller: drains its IO queues, tells the HSM,
    /// deletes every queue and clears `CSTS.RDY`. The caller holds `f`'s
    /// lock.
    pub(crate) async fn ctrl_disable(&self, f: Pfn, action: PfnAction) {
        info!(
            self,
            "ctrl: disable (cntlid, nssr)",
            f.cntrl_id(),
            action == PfnAction::Migrate
        );
        if !self.drain_fn_sqs(f, DISABLE_DRAIN_TIMEOUT_MS).await {
            warn!(self, "ctrl: IO drain timed out", f.cntrl_id());
        }
        match self.pal.hsm_pfn_action(f, action, HSM_PFN_TIMEOUT_MS).await {
            Ok(status) if !status.is_success() => {
                warn!(self, "ctrl: HSM disable status", f.cntrl_id(), status.0)
            }
            Err(_) => warn!(self, "ctrl: HSM disable no reply", f.cntrl_id()),
            Ok(_) => {}
        }
        self.teardown_fn(f);
    }

    /// Deletes every queue of `f`, clears `CSTS.RDY` and invalidates
    /// commands in flight. Resource ownership is kept.
    pub(crate) fn teardown_fn(&self, f: Pfn) {
        {
            let funcs = self.funcs.borrow();
            funcs.for_each_sq(f, |q| self.pal.delete_sq(q.queue));
            funcs.for_each_cq(f, |q| self.pal.delete_cq(q.queue));
        }
        self.pal.delete_sq(QueueRef::Admin(f));
        self.pal.delete_cq(QueueRef::Admin(f));
        self.pal.set_ready(f, false);
        {
            let mut funcs = self.funcs.borrow_mut();
            funcs.forget_fn_queues(f);
            funcs.set_admin_valid(f, false);
        }
        self.store_table();
    }
}
