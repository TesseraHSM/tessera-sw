// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe resets: PERST#, PF function-level reset (FLR) and VF FLRs.
//!
//! PERST# assertion and a PF FLR reset every function: once the flows in
//! progress on any function have finished, the HSM is told (it releases
//! every partition), then every queue is deleted, every controller register
//! set is reset and every resource is freed. Nothing is freed before the
//! HSM acknowledges, however long it takes (a hung HSM gets the device
//! reset by the SP). A VF FLR disables only that VF.

use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::mutex::MutexGuard;
use tsra_fw_admin_pal_traits::*;

use crate::Admin;
use crate::ctrl::HSM_PFN_TIMEOUT_MS;
use crate::doe::DoeNotice;

/// How long to wait for the HSM to release its partitions for a PCIe reset
/// before logging that it is late (and waiting on).
const HSM_RESET_TIMEOUT_MS: u32 = 10_000;

impl<P: AdminPal> Admin<P> {
    /// Handles PERST#, PF FLR, TDISP and IDE events forever.
    pub async fn run_pcie(&self) -> ! {
        let mut link_up = self.pal.link_status().is_some();
        loop {
            let events = self.pal.pcie_events().await;
            if events.perst_down {
                self.doe.notify(DoeNotice::PerstDown);
                self.queue_tdisp(TdispSource::PerstDown, FnSet::EMPTY, [0; 5]);
                if link_up {
                    link_up = false;
                    info!(self, "pcie: PERST# asserted");
                    self.reset_all(ResetReason::Perst).await;
                    self.pal.perst_down();
                }
            }
            if events.perst_up {
                if !link_up {
                    match self.pal.perst_up().await {
                        Ok(()) => {
                            link_up = true;
                            info!(self, "pcie: PERST# deasserted, link configured");
                        }
                        Err(AdminError::Protocol) => {
                            info!(self, "pcie: PERST# deassertion did not hold")
                        }
                        Err(_) => error!(self, "pcie: link bring-up failed"),
                    }
                }
                // Only a link bring-up that went through re-enables the
                // mailbox hardware.
                if link_up {
                    self.doe.notify(DoeNotice::PerstUp);
                }
                self.queue_tdisp(TdispSource::PerstUp, FnSet::EMPTY, [0; 5]);
            }
            if events.flr {
                self.doe.notify(DoeNotice::Flr);
                self.queue_tdisp(TdispSource::Flr, FnSet::EMPTY, [0; 5]);
                if link_up {
                    info!(self, "pcie: PF FLR");
                    self.reset_all(ResetReason::Flr).await;
                    if self.pal.complete_flr(Pfn::PF).await.is_err() {
                        error!(self, "pcie: PF FLR completion timed out");
                    }
                }
            }
            if events.vflr != 0 {
                self.vflr_pending.set(self.vflr_pending.get() | events.vflr);
                self.vflr_kick.signal(());
                self.queue_tdisp(TdispSource::Flr, FnSet::EMPTY, [0; 5]);
            }
            if let Some(tdisp) = events.tdisp {
                self.queue_tdisp(TdispSource::Tdisp, tdisp.fns, tdisp.regs);
            }
            if let Some(status) = events.ide_insecure {
                self.queue_tdisp(TdispSource::Ide, FnSet::EMPTY, [status, 0, 0, 0, 0]);
            }
        }
    }

    /// Resets every function for PERST# or a PF FLR.
    async fn reset_all(&self, reason: ResetReason) {
        // Hold every function first: no command or controller change is
        // half done while the functions are reset, and none reaches the HSM
        // after it released the partitions.
        let mut guards: [Option<MutexGuard<'_, NoopRawMutex, ()>>; NUM_FUNCTIONS] =
            [const { None }; NUM_FUNCTIONS];
        for f in Pfn::all() {
            guards[f.index()] = Some(self.lock_fn(f).await);
        }
        let mut acked = self
            .pal
            .hsm_reset(reason, HSM_RESET_TIMEOUT_MS)
            .await
            .is_ok();
        while !acked {
            warn!(self, "pcie: HSM reset acknowledgement late, waiting");
            acked = self.pal.hsm_reset_wait(HSM_RESET_TIMEOUT_MS).await.is_ok();
        }
        for f in Pfn::all() {
            {
                let funcs = self.funcs.borrow();
                funcs.for_each_sq(f, |q| self.pal.delete_sq(q.queue));
                funcs.for_each_cq(f, |q| self.pal.delete_cq(q.queue));
            }
            self.pal.delete_sq(QueueRef::Admin(f));
            self.pal.delete_cq(QueueRef::Admin(f));
            self.pal.reset_ctrl(f);
        }
        self.funcs.borrow_mut().reset_all();
        self.store_table();
        drop(guards);
    }

    /// Handles VF function-level resets forever, lowest VF first.
    pub async fn run_vflr(&self) -> ! {
        loop {
            let mut pending = self.vflr_pending.replace(0);
            if pending == 0 {
                self.vflr_busy.set(false);
                self.vflr_kick.wait().await;
                continue;
            }
            self.vflr_busy.set(true);
            while pending != 0 {
                let n = pending.trailing_zeros() as u8;
                pending &= !(1u64 << n);
                let Some(f) = Pfn::vf(n) else {
                    continue;
                };
                let _guard = self.lock_fn(f).await;
                if self.pal.ctrl_state(f).ready {
                    info!(self, "pcie: VF FLR", n);
                    match self
                        .pal
                        .hsm_pfn_action(f, PfnAction::Disable, HSM_PFN_TIMEOUT_MS)
                        .await
                    {
                        Ok(status) if !status.is_success() => {
                            warn!(self, "pcie: HSM VF disable status", n, status.0)
                        }
                        Err(_) => warn!(self, "pcie: HSM VF disable no reply", n),
                        Ok(_) => {}
                    }
                    self.teardown_fn(f);
                }
                if self.pal.complete_flr(f).await.is_err() {
                    error!(self, "pcie: VF FLR completion timed out", n);
                }
            }
        }
    }
}
