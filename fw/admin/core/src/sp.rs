// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Requests from the security processor (SP).
//!
//! - Shutdown: prepare for an impactless firmware update. Host IO and
//!   controller events are stopped, every admin command, DOE exchange and
//!   TDISP notification finishes, every queue drains, then the HSM is asked
//!   to shut down. The device then waits, quiesced, for the SP's reset, and
//!   resumes if none comes.
//! - Stop interface: stop the listed functions' IO (TDISP).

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

/// Longest a stop-interface waits for a function's queues to drain. The SP
/// allows 1.2 s per function.
const STOP_IF_DRAIN_MS: u32 = 700;

/// Longest a stop-interface waits for the HSM, per function.
const STOP_IF_HSM_MS: u32 = 1_000;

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
        self.doe.held.set(true);
        if !self.doe.busy.get() {
            self.pal.doe_set_busy(true);
        }

        let mut status = None;
        loop {
            let elapsed = self.pal.now_ms().saturating_sub(start) as u32;
            let idle = self.cmds_busy.get() == 0
                && !self.quiesce.rng.get()
                && !self.doe.busy.get()
                && !self.tdisp_busy();
            if idle && self.all_sqs_drained() {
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
                    match self.pal.hsm_shutdown(remaining, remaining).await {
                        Ok(status) if status.is_success() => IpcStatus::SUCCESS,
                        Ok(status) => {
                            warn!(self, "idfu: HSM shutdown status", status.0);
                            IpcStatus::FAILED
                        }
                        Err(_) => {
                            warn!(self, "idfu: HSM shutdown no reply");
                            IpcStatus::FAILED
                        }
                    }
                }
            }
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
        self.doe.held.set(false);
        if !self.doe.busy.get() {
            self.pal.doe_set_busy(false);
        }
    }

    /// Serves the SP's stop-interface requests forever.
    pub async fn run_stop_interface(&self) -> ! {
        loop {
            let request = self.pal.sp_stop_if_request().await;
            let Some(mut fns) = request.fns else {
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
            while let Some(f) = fns.pop_first() {
                let _guard = self.lock_fn(f).await;
                if !self.drain_fn_sqs(f, STOP_IF_DRAIN_MS).await {
                    warn!(self, "stopif: IO drain timed out", f.cntrl_id());
                }
                match self
                    .pal
                    .hsm_pfn_action(f, PfnAction::Disable, STOP_IF_HSM_MS)
                    .await
                {
                    Ok(status) if !status.is_success() => {
                        warn!(self, "stopif: HSM status", f.cntrl_id(), status.0)
                    }
                    Err(_) => warn!(self, "stopif: HSM no reply", f.cntrl_id()),
                    Ok(_) => {}
                }
            }
            self.pal.sp_stop_if_reply(&request, IpcStatus::SUCCESS);
        }
    }
}
