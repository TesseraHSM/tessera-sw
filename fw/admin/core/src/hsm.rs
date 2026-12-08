// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Requests from the HSM core.
//!
//! The HSM periodically runs a known-answer test of the random number
//! generator. It first asks for host IO to be quiesced (Prepare); once the
//! HSM's queues have drained, this core lets the test run, then resumes IO
//! when the HSM reports the test done. A Prepare that cannot be served in
//! time is deferred and the HSM retries. The HSM stops without reporting
//! Done when its test fails: if Done does not come in time, host IO stays
//! paused and this core enters the FIPS error state. A late Done does the
//! same, as in the reference firmware.

use core::cell::Cell;

use embassy_futures::select::Either;
use embassy_futures::select::select;
use tsra_fw_admin_pal_traits::*;

use crate::Admin;
use crate::quiesce::PauseOwner;

/// Longest the HSM queues may take to drain for the self-test.
const RNG_DRAIN_BUDGET_MS: u32 = 1_500;

/// Longest the self-test may hold host IO quiesced, as in the reference
/// firmware. The HSM reports Done right after its test passes.
const RNG_GUARD_MS: u32 = 1_000;

/// Interval between drain checks.
const RNG_POLL_MS: u32 = 2;

/// Self-test quiesce bookkeeping.
pub(crate) struct RngState {
    /// When the current quiesce window closes (ms), if one is open.
    deadline: Cell<Option<u64>>,
}

impl RngState {
    pub const fn new() -> Self {
        Self {
            deadline: Cell::new(None),
        }
    }
}

impl<P: AdminPal> Admin<P> {
    /// Serves requests from the HSM forever.
    pub async fn run_hsm_requests(&self) -> ! {
        loop {
            let request = match self.rng.deadline.get() {
                Some(deadline) => {
                    let left = deadline.saturating_sub(self.pal.now_ms());
                    // Checked before each wait: a timer that has expired
                    // still yields once, which a ready request would win.
                    if left == 0 {
                        self.rng_guard_expired()
                    }
                    // The guard first: requests ready meanwhile do not put
                    // off its expiry.
                    match select(self.pal.sleep_ms(left as u32), self.pal.hsm_request()).await {
                        Either::First(()) => self.rng_guard_expired(),
                        Either::Second(request) => request,
                    }
                }
                None => self.pal.hsm_request().await,
            };
            match request.kind {
                HsmRequestKind::RngPrepare => self.rng_prepare(&request).await,
                HsmRequestKind::RngDone => self.rng_done(&request),
                HsmRequestKind::TriggerCrash(kind) => {
                    warn!(self, "hsm: crash requested", kind);
                    self.pal.hsm_reply(&request, IpcStatus::SUCCESS);
                    self.pal.trigger_crash(kind);
                }
                HsmRequestKind::NegativeSelfTest(id) => {
                    // The admin core runs no self-tests of its own.
                    warn!(self, "hsm: negative self-test not supported", id);
                    self.pal.hsm_reply(&request, IpcStatus::NOT_SUPPORTED)
                }
                HsmRequestKind::Unsupported => {
                    self.pal.hsm_reply(&request, IpcStatus::NOT_SUPPORTED)
                }
                HsmRequestKind::Invalid => self.pal.hsm_reply(&request, IpcStatus::INVALID_FIELD),
            }
        }
    }

    /// The RNG self-test did not report Done in time: host IO stays paused,
    /// and this core enters the FIPS error state.
    fn rng_guard_expired(&self) -> ! {
        error!(self, "rng: self-test done not received");
        self.pal.fips_error()
    }

    /// Quiesces the control path for the HSM's RNG self-test.
    async fn rng_prepare(&self, request: &HsmRequest) {
        if self.quiesce.idfu.get() || self.quiesce.rng.get() {
            warn!(self, "rng: self-test deferred (busy)");
            self.pal.hsm_reply(request, IpcStatus::DEFERRED);
            return;
        }
        self.quiesce.rng.set(true);
        self.set_pause(PauseOwner::Rng, true);
        let start = self.pal.now_ms();
        loop {
            if self.pal.inbound_paused().0 && self.hsm_sqs_drained() {
                let now = self.pal.now_ms();
                self.rng.deadline.set(Some(now + u64::from(RNG_GUARD_MS)));
                info!(self, "rng: IO quiesced for self-test (ms)", now - start);
                self.pal.hsm_reply(request, IpcStatus::SUCCESS);
                return;
            }
            if self.pal.now_ms().saturating_sub(start) >= u64::from(RNG_DRAIN_BUDGET_MS) {
                warn!(self, "rng: self-test deferred (drain)");
                self.rng_release();
                self.pal.hsm_reply(request, IpcStatus::DEFERRED);
                return;
            }
            self.pal.sleep_ms(RNG_POLL_MS).await;
        }
    }

    /// Ends the quiesce after the HSM's RNG self-test. A Done that comes
    /// once the guard expired (before this task saw the expiry) is a
    /// failure all the same.
    fn rng_done(&self, request: &HsmRequest) {
        match self.rng.deadline.get() {
            Some(deadline) if self.pal.now_ms() >= deadline => {
                error!(self, "rng: self-test done too late");
                self.pal.fips_error()
            }
            Some(_) => {
                self.rng_release();
                info!(self, "rng: self-test done, IO resumed");
                self.pal.hsm_reply(request, IpcStatus::SUCCESS);
            }
            None => self.pal.hsm_reply(request, IpcStatus::INVALID_FIELD),
        }
    }

    /// Resumes the control path after the self-test.
    fn rng_release(&self) {
        self.rng.deadline.set(None);
        self.quiesce.rng.set(false);
        self.set_pause(PauseOwner::Rng, false);
    }
}
