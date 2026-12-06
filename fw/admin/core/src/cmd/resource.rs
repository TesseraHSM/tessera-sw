// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Set Resource Count (0xC3) and Get Resource Count (0xC4).
//!
//! The PF assigns queue resources to itself and its VFs. The HSM gets the
//! function's resource bitmap with the VM launch GUID and provisions the
//! function's partition accordingly; for an unchanged bitmap it keeps the
//! partition and binds the new GUID. An unchanged count is sent only with a
//! GUID the HSM has not confirmed for the function (a new VM), or after a
//! change the HSM did not confirm: the host replays Set Resource Count
//! verbatim whenever it re-initializes a controller, and the HSM keeps the
//! GUID across controller disables and resets.

use tsra_fw_admin_pal_traits::*;

use super::CmdResult;
use super::Issuer;
use crate::Admin;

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
            if state.ready {
                self.ctrl_disable(target, PfnAction::Disable).await;
            }
        }
        let func = self.funcs.borrow().func(target);
        let unchanged = count == func.res_cnt;
        // The HSM holds this assignment already (without resources there is
        // no partition to bind a GUID to).
        if unchanged && !func.res_unacked && (count == 0 || func.guid == Some(guid)) {
            return Ok(AdminCompletion::ok(u32::from(count)));
        }
        if !unchanged {
            let fits = self
                .funcs
                .borrow_mut()
                .set_res_cnt(target, count, |res, alloc| {
                    // Queues left on a released resource are unreachable now.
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
            if !fits {
                return Err(AdminStatus::INTERNAL_ERROR);
            }
            self.funcs.borrow_mut().set_res_unacked(target, true);
            self.store_table();
        }
        let mask = self.funcs.borrow().res_mask(target);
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
                let mut funcs = self.funcs.borrow_mut();
                funcs.set_res_unacked(target, false);
                funcs.set_guid(target, (count != 0).then_some(guid));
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
}
