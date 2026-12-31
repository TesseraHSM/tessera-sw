// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Requests from the security processor (SP).
//!
//! - Shutdown: prepare for an impactless firmware update. Host IO and
//!   controller events are stopped, every admin command, controller change,
//!   PCIe reset, VF FLR, DOE exchange and TDISP notification finishes,
//!   every queue drains, then the HSM is asked to shut down, all within the
//!   SP's drain budget. A PCIe reset that starts before the reply fails the
//!   update. The device then waits, quiesced, for the SP's reset, and
//!   resumes if none comes.
//! - Stop interface: stop the listed functions' IO (TDISP).

use embassy_futures::select::Either;
use embassy_futures::select::select;
use tsra_fw_admin_pal_traits::*;

use crate::Admin;
use crate::quiesce::PauseOwner;

/// Drain budget when the SP's is out of range.
const IDFU_DEFAULT_DRAIN_MS: u32 = 1_500;

/// Accepted SP drain budgets.
const IDFU_DRAIN_RANGE_MS: core::ops::RangeInclusive<u32> = 500..=25_000;

/// Least time left for the HSM shutdown.
const IDFU_HSM_MIN_MS: u32 = 500;

/// Interval between drain checks.
const IDFU_POLL_MS: u32 = 2;

/// Least time the SP has to reset the device after a successful shutdown.
const IDFU_RESET_WAIT_MS: u32 = 1_000;

/// Time a stop-interface spends at most on one function, the wait for its
/// lock included. The SP allows 1.2 s per function.
const STOP_IF_FN_MS: u32 = 1_100;

/// Least time of a function's stop-interface left for the HSM.
const STOP_IF_HSM_MIN_MS: u32 = 400;

impl<P: AdminPal> Admin<P> {
    /// Serves the SP's general requests forever.
    pub async fn run_sp_requests(&self) -> ! {
        loop {
            let request = self.pal.sp_request().await;
            match request.kind {
                SpRequestKind::Shutdown { drain_ms } => self.idfu(&request, drain_ms).await,
                SpRequestKind::Unsupported => self.pal.sp_reply(&request, IpcStatus::NOT_SUPPORTED),
                SpRequestKind::Invalid => self.pal.sp_reply(&request, IpcStatus::INVALID_FIELD),
            }
        }
    }

    /// Prepares for an impactless firmware update.
    async fn idfu(&self, request: &SpRequest, drain_ms: u32) {
        let budget = if IDFU_DRAIN_RANGE_MS.contains(&drain_ms) {
            drain_ms
        } else {
            IDFU_DEFAULT_DRAIN_MS
        };
        info!(self, "idfu: shutdown requested, drain ms", drain_ms);
        let start = self.pal.now_ms();
        self.quiesce.idfu.set(true);
        self.set_pause(PauseOwner::Idfu, true);
        self.pal.set_ctrl_events_masked(true);
        self.doe.hold(true);

        let mut status = None;
        let mut resets = 0;
        loop {
            let elapsed = self.pal.now_ms().saturating_sub(start) as u32;
            // The SP may still write the DOE buffer after a request it did
            // not answer in time: the next image would not know.
            let idle = self.cmds_busy.get() == 0
                && !self.quiesce.rng.get()
                && !self.doe.busy.get()
                && !self.doe.sp_owns.get()
                && !self.tdisp_busy()
                && self.ctrl_idle.get()
                && self.pcie_resets_idle();
            // Credits count once both inbound engines stopped fetching.
            if idle && self.pal.inbound_paused() == (true, true) && self.all_sqs_drained() {
                resets = self.pcie_resets.get();
                break;
            }
            if elapsed >= budget {
                warn!(self, "idfu: drain timed out");
                status = Some(IpcStatus::TIMEOUT);
                break;
            }
            self.pal.sleep_ms(IDFU_POLL_MS).await;
        }
        let status = match status {
            Some(status) => status,
            None => {
                let elapsed = self.pal.now_ms().saturating_sub(start) as u32;
                let remaining = budget.saturating_sub(elapsed);
                if remaining < IDFU_HSM_MIN_MS {
                    IpcStatus::TIMEOUT
                } else {
                    // The budget also covers waiting for the HSM channel.
                    match select(
                        self.pal.hsm_shutdown(remaining, remaining),
                        self.pal.sleep_ms(remaining),
                    )
                    .await
                    {
                        Either::First(Ok(status)) if status.is_success() => IpcStatus::SUCCESS,
                        Either::First(Ok(status)) => {
                            warn!(self, "idfu: HSM shutdown status", status.0);
                            IpcStatus::FAILED
                        }
                        Either::First(Err(_)) | Either::Second(()) => {
                            warn!(self, "idfu: HSM shutdown no reply");
                            IpcStatus::FAILED
                        }
                    }
                }
            }
        };
        // A PCIe reset that started meanwhile would not finish before the
        // update's reset.
        let status = if status.is_success()
            && (self.pcie_resets.get() != resets || !self.pcie_resets_idle())
        {
            warn!(self, "idfu: PCIe reset during the drain");
            IpcStatus::FAILED
        } else {
            status
        };
        self.pal.sp_reply(request, status);
        if status.is_success() {
            // The SP resets the device now. It may not (its reset failed, or
            // it stopped waiting for this reply): then resume after the rest
            // of the drain budget, as after a failed update.
            info!(self, "idfu: ready for update");
            let elapsed = self.pal.now_ms().saturating_sub(start) as u32;
            let wait = budget.saturating_sub(elapsed).max(IDFU_RESET_WAIT_MS);
            self.pal.sleep_ms(wait).await;
            error!(self, "idfu: no reset after shutdown, resuming");
        }
        self.quiesce.idfu.set(false);
        self.set_pause(PauseOwner::Idfu, false);
        self.pal.set_ctrl_events_masked(false);
        self.doe.hold(false);
    }

    /// Serves the SP's stop-interface requests forever.
    ///
    /// Every listed function stops fetching at once; then, one function at
    /// a time, its IO drains and the HSM disables its partition. The reply
    /// is a failure if any function did not drain or was not disabled in
    /// time.
    pub async fn run_stop_interface(&self) -> ! {
        loop {
            let request = self.pal.sp_stop_if_request().await;
            let Some(fns) = request.fns else {
                self.pal
                    .sp_stop_if_reply(&request, IpcStatus::INVALID_FIELD);
                continue;
            };
            info!(
                self,
                "stopif: request (vf mask lo/hi, pf)",
                fns.vf_mask(),
                fns.vf_mask() >> 32,
                fns.has_pf()
            );
            let mut each = fns;
            while let Some(f) = each.pop_first() {
                self.funcs
                    .borrow()
                    .for_each_sq(f, |q| self.pal.set_sq_enabled(q.queue, false));
            }
            let mut stopped = true;
            let mut each = fns;
            while let Some(f) = each.pop_first() {
                stopped &= self.stop_fn(f).await;
            }
            let status = if stopped {
                IpcStatus::SUCCESS
            } else {
                IpcStatus::FAILED
            };
            self.pal.sp_stop_if_reply(&request, status);
        }
    }

    /// Stops function `f` for a stop-interface within [`STOP_IF_FN_MS`]:
    /// waits for its IO to drain, then has the HSM disable its partition.
    /// Returns whether both happened.
    async fn stop_fn(&self, f: Pfn) -> bool {
        let deadline = self.pal.now_ms() + u64::from(STOP_IF_FN_MS);
        let left = || deadline.saturating_sub(self.pal.now_ms()) as u32;
        let Either::First(_guard) = select(self.lock_fn(f), self.pal.sleep_ms(left())).await else {
            warn!(self, "stopif: function busy", f.cntrl_id());
            return false;
        };
        let drained = self
            .drain_fn_sqs(f, left().saturating_sub(STOP_IF_HSM_MIN_MS))
            .await;
        if !drained {
            // The HSM must not disable the partition with host IO in
            // flight: the queues stay stopped, and the SP gets a failure.
            warn!(self, "stopif: IO drain timed out", f.cntrl_id());
            return false;
        }
        // The deadline also covers waiting for the HSM channel.
        match select(
            self.pal.hsm_pfn_action(f, PfnAction::Disable, left()),
            self.pal.sleep_ms(left()),
        )
        .await
        {
            Either::First(Ok(status)) if status.is_success() => true,
            Either::First(Ok(status)) => {
                warn!(self, "stopif: HSM status", f.cntrl_id(), status.0);
                false
            }
            Either::First(Err(_)) | Either::Second(()) => {
                warn!(self, "stopif: HSM no reply", f.cntrl_id());
                false
            }
        }
    }
}
