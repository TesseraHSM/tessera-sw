// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Set Resource Count (0xC3) and Get Resource Count (0xC4).
//!
//! The PF assigns queue resources to itself and its VFs. The HSM gets the
//! function's resource bitmap with the VM launch GUID and provisions the
//! function's partition accordingly; for an unchanged bitmap it keeps the
//! partition and binds the new GUID. An unchanged count is sent only with a
//! GUID the HSM has not confirmed for the function (a new VM), or after a
//! request the HSM did not confirm: the host replays Set Resource Count
//! verbatim whenever it re-initializes a controller, and the HSM keeps the
//! GUID across controller disables and resets.
//!
//! Resources a function gives up stay its own until the HSM confirms that
//! the partition dropped them: the HSM keeps a partition's resources (and
//! the keys in them) when it fails to free them, so another function must
//! not get them before. Likewise a VF changes hands only once the HSM
//! confirmed that its old partition is disabled.
//!
//! For a changed bitmap the HSM provisions the partition again and leaves
//! it allocated (only a PF's first resources keep it enabled). A ready PF
//! keeps working through that, as in the reference firmware: a change of
//! its nonzero count is refused while it has an IO submission queue (the
//! HSM must not change a partition with its host IO in flight), and its
//! partition is enabled again afterwards (the HSM's enable of an enabled
//! partition, also one the host provisioned further, changes nothing).
//!
//! The function gets no new IO submission queue until the HSM confirms its
//! resources (see the queue commands): the retry of a change the HSM did
//! not confirm has the count unchanged, but the HSM may still provision the
//! partition again then. That state does not survive a restart of this
//! core, though the HSM keeps its partitions across one: a ready PF's first
//! request after a restart is refused, too, while the PF has an IO
//! submission queue.

use tsra_fw_admin_pal_traits::*;

use super::CmdResult;
use super::Issuer;
use crate::Admin;
use crate::ctrl::HSM_PFN_TIMEOUT_MS;

/// Longest the HSM may take to provision a partition (key generation).
const HSM_SET_RESOURCE_TIMEOUT_MS: u32 = 25_000;

impl<P: AdminPal> Admin<P> {
    /// Get Resource Count (0xC4): DW0 = the target's resource count.
    pub(super) fn cmd_get_res_cnt(&self, sqe: &AdminSqe) -> CmdResult {
        let target = Pfn::from_cntrl_id(sqe.cdw(10)).ok_or(AdminStatus::INVALID_FIELD)?;
        Ok(AdminCompletion::ok(u32::from(
            self.funcs.borrow().func(target).res_cnt,
        )))
    }

    /// Set Resource Count (0xC3), PF only.
    ///
    /// DW0 is the count when it did not change, and 0 when it changed.
    pub(super) async fn cmd_set_res_cnt(&self, issuer: Issuer, sqe: &AdminSqe) -> CmdResult {
        if !issuer.pfn.is_pf() {
            return Err(AdminStatus::INVALID_OPCODE);
        }
        let count = sqe.cdw(11);
        if count > NUM_RESOURCES as u32 {
            return Err(AdminStatus::INVALID_FIELD);
        }
        let count = count as u8;
        let target = Pfn::from_cntrl_id(sqe.cdw(10)).ok_or(AdminStatus::INVALID_FIELD)?;
        let guid = sqe.cdw12_15_bytes();

        let _guard = self.lock_for(target, issuer).await?;
        // An enabled VF is torn down first, even if its count does not
        // change: its VM is gone, and the host re-probes it. Its IO drains
        // and the HSM disables its partition before any resource moves.
        if !target.is_pf() {
            let state = self.pal.ctrl_state(target);
            if state.enabled {
                self.pal.set_enable(target, false);
            }
            let func = self.funcs.borrow().func(target);
            if state.ready {
                self.ctrl_disable(target, PfnAction::Disable).await;
            } else if func.disable_due || !self.res_assigned(&func, count, &guid) {
                // The HSM may have the partition enabled all the same: left
                // enabled, or migrated by a subsystem reset (which keeps it
                // enabled, with the VM's state). Only a repeat of the
                // assignment it confirmed (the same VM) keeps it.
                self.hsm_disable(target, self.ctrl_deadline()).await;
            }
            // The VF does not change hands while the HSM may still have its
            // old partition enabled. The HSM's disable is idempotent: the
            // host retries.
            if self.funcs.borrow().func(target).disable_due {
                return Err(AdminStatus::INTERNAL_ERROR);
            }
        }
        let func = self.funcs.borrow().func(target);
        let unchanged = count == func.res_cnt;
        if self.res_assigned(&func, count, &guid) {
            return Ok(AdminCompletion::ok(u32::from(count)));
        }
        // The HSM provisions a partition again for a changed allocation, its
        // keys included, without a lock: a ready PF's host IO must not be in
        // flight, so it may have no IO submission queue then. The HSM's
        // bitmap is not known to be the PF's before it confirmed a request
        // since this core started (only a confirmed one with resources
        // binds a GUID).
        let pf_ready = target.is_pf() && self.pal.ctrl_state(target).ready;
        if pf_ready && func.res_cnt != 0 && (!unchanged || func.guid.is_none()) {
            let mut has_sq = false;
            self.funcs.borrow().for_each_sq(target, |_| has_sq = true);
            if has_sq {
                return Err(AdminStatus::INTERNAL_ERROR);
            }
        }
        if count > func.res_cnt {
            let fits = self
                .funcs
                .borrow_mut()
                .set_res_cnt(target, count, |_, _| {});
            if !fits {
                return Err(AdminStatus::INTERNAL_ERROR);
            }
        } else if count < func.res_cnt {
            // The queues on the resources given up go now; the resources
            // stay the function's until the HSM confirms.
            self.funcs
                .borrow_mut()
                .forget_queues_above(target, count, |res, alloc| {
                    for (i, kind) in crate::func::KINDS.iter().enumerate() {
                        let queue = QueueRef::Io { res, kind: *kind };
                        if alloc & (1 << i) != 0 {
                            self.pal.delete_sq(queue);
                        }
                        if alloc & (1 << (i + 3)) != 0 {
                            self.pal.delete_cq(queue);
                        }
                    }
                });
        }
        // Whatever the HSM does with the request, only its success confirms
        // it.
        self.funcs.borrow_mut().set_res_unacked(target, true);
        self.store_table();
        let mask = self.funcs.borrow().kept_mask(target, count);
        info!(
            self,
            "cmd: set resources (cntlid, count)",
            target.cntrl_id(),
            count
        );
        match self
            .pal
            .hsm_set_resource(target, mask, &guid, HSM_SET_RESOURCE_TIMEOUT_MS)
            .await
        {
            Ok(status) if status.is_success() => {
                {
                    let mut funcs = self.funcs.borrow_mut();
                    // A shrink releases the resources given up now.
                    funcs.set_res_cnt(target, count, |_, _| {});
                    funcs.set_guid(target, (count != 0).then_some(guid));
                }
                // The HSM leaves a partition it provisioned again allocated:
                // a ready PF's is enabled again (an enable of an enabled
                // partition does nothing). Until then the request counts as
                // not confirmed, and the host's retry sends it again.
                if pf_ready && count != 0 && !self.pf_enable_again().await {
                    self.store_table();
                    return Err(AdminStatus::INTERNAL_ERROR);
                }
                self.funcs.borrow_mut().set_res_unacked(target, false);
                self.store_table();
                Ok(AdminCompletion::ok(if unchanged {
                    u32::from(count)
                } else {
                    0
                }))
            }
            Ok(status) => {
                warn!(
                    self,
                    "cmd: HSM set resource status",
                    target.cntrl_id(),
                    status.0
                );
                Err(AdminStatus::INTERNAL_ERROR)
            }
            Err(_) => {
                warn!(self, "cmd: HSM set resource no reply", target.cntrl_id());
                Err(AdminStatus::INTERNAL_ERROR)
            }
        }
    }

    /// Whether the HSM holds the assignment of `count` resources, for the
    /// VM with `guid`, already: it confirmed it (without resources there is
    /// no partition to bind a GUID to).
    fn res_assigned(&self, func: &crate::func::Func, count: u8, guid: &[u8; 16]) -> bool {
        count == func.res_cnt && !func.res_unacked && (count == 0 || func.guid == Some(*guid))
    }

    /// Has the HSM enable the ready PF's partition again. Returns whether
    /// the HSM confirmed.
    async fn pf_enable_again(&self) -> bool {
        match self
            .pal
            .hsm_pfn_action(Pfn::PF, PfnAction::Enable, HSM_PFN_TIMEOUT_MS)
            .await
        {
            Ok(status) if status.is_success() => true,
            Ok(status) => {
                warn!(self, "cmd: HSM PF enable status", status.0);
                false
            }
            Err(_) => {
                warn!(self, "cmd: HSM PF enable no reply");
                false
            }
        }
    }
}
