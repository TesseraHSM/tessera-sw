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
//!
//! The host waits 10.5 s for `CSTS.RDY` to change (`CAP.TO`), so a change
//! takes at most [`CTRL_CHANGE_TIMEOUT_MS`], the waits for the HSM channel
//! included. A partition the HSM may have left enabled for a controller
//! that is not ready is disabled at the function's next change (see
//! [`crate::func::Func::disable_due`]), and a partition the HSM did not
//! confirm migrated at a subsystem reset is migrated again before the
//! controller is enabled (see [`crate::func::Func::migrate_due`]).
//!
//! The HSM changes a partition without a lock, on the promise that none of
//! its host IO is in flight. So a disable first stops the function's IO
//! submission queues and waits for the commands fetched from them to
//! complete; if they do not within [`DISABLE_DRAIN_TIMEOUT_MS`], the core
//! stops, as the reference firmware does, and the SP resets the device.

use embassy_futures::select::Either;
use embassy_futures::select::select;
use tsra_fw_admin_pal_traits::*;

use crate::Admin;

/// Longest the HSM may take to answer the disable of a VF FLR.
pub(crate) const HSM_PFN_TIMEOUT_MS: u32 = 10_000;

/// Longest a controller change takes, from its start until it sets or
/// clears `CSTS.RDY`.
const CTRL_CHANGE_TIMEOUT_MS: u32 = 10_000;

/// Longest a disable (also of a VF FLR) waits for the function's submission
/// queues to drain: five 250 ms ticks, as in the reference firmware.
pub(crate) const DISABLE_DRAIN_TIMEOUT_MS: u32 = 1_250;

impl<P: AdminPal> Admin<P> {
    /// Processes controller enable/disable changes and NVM subsystem resets
    /// forever.
    pub async fn run_ctrl(&self) -> ! {
        let mut changed = FnSet::EMPTY;
        let mut nssr = FnSet::EMPTY;
        loop {
            if changed.is_empty() && nssr.is_empty() {
                self.ctrl_idle.set(true);
                let events = self.pal.ctrl_events().await;
                self.ctrl_idle.set(false);
                changed.merge(events.en_changed);
                nssr.merge(events.nssr);
                continue;
            }
            if let Some(f) = changed.pop_first() {
                let _guard = self.lock_fn(f).await;
                let state = self.pal.ctrl_state(f);
                match (state.ready, state.enabled) {
                    (false, true) => self.ctrl_enable(f).await,
                    (true, false) => self.ctrl_disable(f, PfnAction::Disable).await,
                    (false, false) => {
                        self.settle_due(f, self.ctrl_deadline()).await;
                    }
                    _ => {}
                }
            } else if let Some(f) = nssr.pop_first() {
                let _guard = self.lock_fn(f).await;
                self.ctrl_disable(f, PfnAction::Migrate).await;
            }
        }
    }

    /// The deadline of a controller change starting now.
    pub(crate) fn ctrl_deadline(&self) -> u64 {
        self.pal.now_ms() + u64::from(CTRL_CHANGE_TIMEOUT_MS)
    }

    /// Sends `action` for `f` to the HSM and waits for its reply until
    /// `deadline` (in [`AdminPlatform::now_ms`] time), the wait for the HSM
    /// channel included. `None` if no reply came in time; nothing is sent
    /// once the deadline has passed.
    async fn hsm_pfn_until(&self, f: Pfn, action: PfnAction, deadline: u64) -> Option<IpcStatus> {
        let left = deadline.saturating_sub(self.pal.now_ms()) as u32;
        if left == 0 {
            return None;
        }
        match select(
            self.pal.hsm_pfn_action(f, action, left),
            self.pal.sleep_ms(left),
        )
        .await
        {
            Either::First(Ok(status)) => Some(status),
            Either::First(Err(_)) | Either::Second(()) => None,
        }
    }

    /// Has the HSM disable `f`'s partition by `deadline`, with `f`'s
    /// controller not ready or being torn down. Until the HSM confirms, the
    /// function has a disable due. Returns whether the HSM confirmed.
    pub(crate) async fn hsm_disable(&self, f: Pfn, deadline: u64) -> bool {
        let confirmed = match self.hsm_pfn_until(f, PfnAction::Disable, deadline).await {
            Some(status) if status.is_success() => true,
            Some(status) => {
                warn!(self, "ctrl: HSM disable status", f.cntrl_id(), status.0);
                false
            }
            None => {
                warn!(self, "ctrl: HSM disable no reply", f.cntrl_id());
                false
            }
        };
        self.funcs.borrow_mut().set_disable_due(f, !confirmed);
        confirmed
    }

    /// Has the HSM migrate `f`'s partition (an NVM subsystem reset) by
    /// `deadline`, with `f`'s controller torn down or not ready. The HSM
    /// leaves a migrated partition enabled, with its migrated state, for the
    /// function's next enable. Until the HSM confirms, the function has a
    /// migrate due. Returns whether the HSM confirmed.
    pub(crate) async fn hsm_migrate(&self, f: Pfn, deadline: u64) -> bool {
        let confirmed = match self.hsm_pfn_until(f, PfnAction::Migrate, deadline).await {
            Some(status) if status.is_success() => true,
            Some(status) => {
                warn!(self, "ctrl: HSM migrate status", f.cntrl_id(), status.0);
                false
            }
            None => {
                warn!(self, "ctrl: HSM migrate no reply", f.cntrl_id());
                false
            }
        };
        self.funcs.borrow_mut().set_migrate_due(f, !confirmed);
        confirmed
    }

    /// Sends the HSM what it missed for `f`'s partition, before `f`'s
    /// controller is enabled or restored: the migrate of a subsystem reset,
    /// then a disable. Returns whether the HSM confirmed them.
    pub(crate) async fn settle_due(&self, f: Pfn, deadline: u64) -> bool {
        if self.funcs.borrow().func(f).migrate_due && !self.hsm_migrate(f, deadline).await {
            return false;
        }
        if self.funcs.borrow().func(f).disable_due {
            return self.hsm_disable(f, deadline).await;
        }
        true
    }

    /// Enables `f`'s controller: tells the HSM, creates the admin queues
    /// and sets `CSTS.RDY`. The caller holds `f`'s lock.
    ///
    /// If the HSM does not accept the function (a VF has no resources yet,
    /// for example), nothing is programmed: the controller does not become
    /// ready, and the host times out. It retries by toggling `CC.EN`. So it
    /// does when the HSM does not confirm the disable of a partition it may
    /// have left enabled: the HSM's enable accepts an enabled partition. If
    /// the host cleared `CC.EN` while the HSM enabled the partition, or the
    /// admin queues cannot be created, the HSM's enable is undone.
    async fn ctrl_enable(&self, f: Pfn) {
        info!(self, "ctrl: enable", f.cntrl_id());
        let deadline = self.ctrl_deadline();
        // What the HSM missed comes first.
        if !self.settle_due(f, deadline).await {
            return;
        }
        match self.hsm_pfn_until(f, PfnAction::Enable, deadline).await {
            Some(status) if status.is_success() => {}
            Some(status) => {
                warn!(self, "ctrl: HSM refused enable", f.cntrl_id(), status.0);
                return;
            }
            None => {
                warn!(self, "ctrl: HSM enable no reply", f.cntrl_id());
                // The HSM may have enabled the partition all the same.
                self.funcs.borrow_mut().set_disable_due(f, true);
                return;
            }
        }
        if !self.pal.ctrl_state(f).enabled {
            // Cleared meanwhile: the host is tearing its admin queues down.
            // Undone within the change's deadline; past it, the disable
            // stays due. The change that follows finds the controller not
            // ready.
            self.hsm_disable(f, deadline).await;
            return;
        }
        if self.create_admin_queues(f).is_err() {
            error!(self, "ctrl: admin queue creation failed", f.cntrl_id());
            // Undone within the change's deadline; past it, the disable
            // stays due.
            self.hsm_disable(f, deadline).await;
            return;
        }
        self.pal.set_ready(f, true);
        {
            let mut funcs = self.funcs.borrow_mut();
            funcs.set_admin_valid(f, true);
            funcs.set_disable_due(f, false);
        }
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
    /// deletes every queue and clears `CSTS.RDY`, within
    /// [`CTRL_CHANGE_TIMEOUT_MS`]. The caller holds `f`'s lock. IO that
    /// does not drain stops the core (see the module documentation).
    pub(crate) async fn ctrl_disable(&self, f: Pfn, action: PfnAction) {
        info!(
            self,
            "ctrl: disable (cntlid, nssr)",
            f.cntrl_id(),
            action == PfnAction::Migrate
        );
        let deadline = self.ctrl_deadline();
        self.drain_or_stop(f).await;
        if action == PfnAction::Disable {
            self.hsm_disable(f, deadline).await;
        } else {
            self.hsm_migrate(f, deadline).await;
        }
        self.teardown_fn(f);
    }

    /// Stops `f`'s IO submission queues and waits until the commands
    /// fetched from them complete, before the HSM disables `f`'s partition.
    /// Stops the core if they do not within [`DISABLE_DRAIN_TIMEOUT_MS`].
    /// The caller holds `f`'s lock.
    pub(crate) async fn drain_or_stop(&self, f: Pfn) {
        if !self.drain_fn_sqs(f, DISABLE_DRAIN_TIMEOUT_MS).await {
            error!(self, "ctrl: IO drain timed out", f.cntrl_id());
            self.pal.fatal("IO drain timeout");
        }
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
