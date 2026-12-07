// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Admin command processing.
//!
//! Each function has one admin command in flight at most: its admin queue
//! credit returns only after the command's completion is posted. Commands
//! of different functions run concurrently on the worker tasks.

mod features;
mod fw_update;
mod identify;
mod queue;
mod resource;

use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::mutex::MutexGuard;
use tsra_fw_admin_pal_traits::*;

use crate::Admin;
use crate::CmdJob;

/// Admin command opcodes.
pub(crate) mod opc {
    pub const DELETE_SQ: u8 = 0x00;
    pub const CREATE_SQ: u8 = 0x01;
    pub const GET_LOG_PAGE: u8 = 0x02;
    pub const DELETE_CQ: u8 = 0x04;
    pub const CREATE_CQ: u8 = 0x05;
    pub const IDENTIFY: u8 = 0x06;
    pub const SET_FEATURES: u8 = 0x09;
    pub const GET_FEATURES: u8 = 0x0A;
    pub const FW_COMMIT: u8 = 0x10;
    pub const FW_DOWNLOAD: u8 = 0x11;
    pub const FW_PREPARE: u8 = 0xC0;
    pub const FW_CAPS: u8 = 0xC1;
    pub const FW_STATUS: u8 = 0xC2;
    pub const SET_RES_CNT: u8 = 0xC3;
    pub const GET_RES_CNT: u8 = 0xC4;
    pub const VF_PREPARE: u8 = 0xC5;
    pub const VF_STOP: u8 = 0xC6;
    pub const VF_START: u8 = 0xC7;
    pub const VF_SAVE: u8 = 0xC8;
    pub const VF_RESTORE: u8 = 0xC9;
}

/// Shorthand for a handler's early error return.
pub(crate) type CmdResult = Result<AdminCompletion, AdminStatus>;

/// Whether `base` can be a queue's base address: the queue controller
/// ignores the low two bits of one, so a base that is not dword aligned
/// would put the queue elsewhere.
pub(crate) const fn queue_base_ok(base: u64) -> bool {
    base & 0x3 == 0
}

/// The function that issued a command, with its epoch when the command was
/// fetched.
#[derive(Clone, Copy)]
pub(crate) struct Issuer {
    pub pfn: Pfn,
    pub epoch: u32,
}

impl<P: AdminPal> Admin<P> {
    /// Receives admin commands forever and queues them for the workers.
    pub async fn run_cmd_dispatch(&self) -> ! {
        loop {
            let cmd = self.pal.recv_cmd().await;
            let func = self.funcs.borrow().func(cmd.pfn);
            if !func.admin_valid {
                // The controller is not ready: no queue to complete into.
                self.pal.release_cmd(cmd);
                continue;
            }
            self.cmds_busy.set(self.cmds_busy.get() + 1);
            self.cmds
                .send(CmdJob {
                    cmd,
                    epoch: func.epoch,
                })
                .await;
        }
    }

    /// Executes queued admin commands forever.
    ///
    /// A command whose controller was disabled or reset after it was
    /// fetched is dropped: it neither acts nor completes. Handlers that wait
    /// for a function's lock check again once they hold it (see
    /// [`Self::lock_for`]).
    pub async fn run_cmd_worker(&self) -> ! {
        loop {
            let CmdJob { cmd, epoch } = self.cmds.receive().await;
            let issuer = Issuer {
                pfn: cmd.pfn,
                epoch,
            };
            if self.issuer_current(issuer) {
                let completion = self.execute(&cmd, issuer).await;
                if self.issuer_current(issuer)
                    && self.pal.post_cqe(&cmd, completion).await.is_err()
                    && self.issuer_current(issuer)
                {
                    warn!(
                        self,
                        "cmd: completion post failed",
                        cmd.pfn.cntrl_id(),
                        cmd.sqe.opcode()
                    );
                }
            }
            self.pal.release_cmd(cmd);
            self.cmds_busy.set(self.cmds_busy.get().saturating_sub(1));
        }
    }

    /// Whether `issuer`'s controller still has the admin queues the command
    /// was fetched from.
    fn issuer_current(&self, issuer: Issuer) -> bool {
        self.funcs.borrow().cmd_current(issuer.pfn, issuer.epoch)
    }

    /// Takes `f`'s lock for a command of `issuer`. Fails if the issuer's
    /// controller was disabled or reset meanwhile: the command must not act
    /// (and its completion is dropped).
    pub(crate) async fn lock_for(
        &self,
        f: Pfn,
        issuer: Issuer,
    ) -> Result<MutexGuard<'_, NoopRawMutex, ()>, AdminStatus> {
        let guard = self.lock_fn(f).await;
        if self.issuer_current(issuer) {
            Ok(guard)
        } else {
            Err(AdminStatus::INTERNAL_ERROR)
        }
    }

    /// Executes one admin command.
    async fn execute(&self, cmd: &AdminCmd, issuer: Issuer) -> AdminCompletion {
        let f = cmd.pfn;
        let sqe = &cmd.sqe;
        let result = match sqe.opcode() {
            opc::DELETE_SQ => self.cmd_delete_sq(issuer, sqe).await,
            opc::CREATE_SQ => self.cmd_create_sq(issuer, sqe).await,
            opc::DELETE_CQ => self.cmd_delete_cq(issuer, sqe).await,
            opc::CREATE_CQ => self.cmd_create_cq(issuer, sqe).await,
            opc::IDENTIFY => self.cmd_identify(issuer, sqe).await,
            opc::SET_FEATURES => self.cmd_features(f, sqe, false),
            opc::GET_FEATURES => self.cmd_features(f, sqe, true),
            opc::SET_RES_CNT => self.cmd_set_res_cnt(issuer, sqe).await,
            opc::GET_RES_CNT => self.cmd_get_res_cnt(sqe),
            opc::VF_PREPARE..=opc::VF_RESTORE => self.cmd_lm(issuer, sqe).await,
            opc::GET_LOG_PAGE
            | opc::FW_COMMIT
            | opc::FW_DOWNLOAD
            | opc::FW_PREPARE..=opc::FW_STATUS => self.cmd_fw_update(issuer, sqe).await,
            _ => Err(AdminStatus::INVALID_OPCODE),
        };
        result.unwrap_or_else(AdminCompletion::err)
    }
}
