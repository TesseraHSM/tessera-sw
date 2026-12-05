// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Admin command processing.
//!
//! Each function has one admin command in flight at most: its admin queue
//! credit returns only after the command's completion is posted. Commands
//! of different functions run concurrently on the worker tasks.

mod features;
mod identify;
mod queue;
mod resource;

use tsra_fw_admin_pal_traits::*;

use crate::Admin;
use crate::CmdJob;

/// Admin command opcodes.
pub(crate) mod opc {
    pub const DELETE_SQ: u8 = 0x00;
    pub const CREATE_SQ: u8 = 0x01;
    pub const DELETE_CQ: u8 = 0x04;
    pub const CREATE_CQ: u8 = 0x05;
    pub const IDENTIFY: u8 = 0x06;
    pub const SET_FEATURES: u8 = 0x09;
    pub const GET_FEATURES: u8 = 0x0A;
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
    pub async fn run_cmd_worker(&self) -> ! {
        loop {
            let CmdJob { cmd, epoch } = self.cmds.receive().await;
            let completion = self.execute(&cmd).await;
            // A command whose controller was disabled (or reset) meanwhile
            // has no queue to complete into.
            if self.funcs.borrow().cmd_current(cmd.pfn, epoch)
                && self.pal.post_cqe(&cmd, completion).await.is_err()
            {
                warn!(
                    self,
                    "cmd: completion post failed",
                    cmd.pfn.cntrl_id(),
                    cmd.sqe.opcode()
                );
            }
            self.pal.release_cmd(cmd);
            self.cmds_busy.set(self.cmds_busy.get().saturating_sub(1));
        }
    }

    /// Executes one admin command.
    async fn execute(&self, cmd: &AdminCmd) -> AdminCompletion {
        let f = cmd.pfn;
        let sqe = &cmd.sqe;
        let result = match sqe.opcode() {
            opc::DELETE_SQ => self.cmd_delete_sq(f, sqe).await,
            opc::CREATE_SQ => self.cmd_create_sq(f, sqe).await,
            opc::DELETE_CQ => self.cmd_delete_cq(f, sqe).await,
            opc::CREATE_CQ => self.cmd_create_cq(f, sqe).await,
            opc::IDENTIFY => self.cmd_identify(f, sqe).await,
            opc::SET_FEATURES => self.cmd_features(f, sqe, false),
            opc::GET_FEATURES => self.cmd_features(f, sqe, true),
            opc::SET_RES_CNT => self.cmd_set_res_cnt(f, sqe).await,
            opc::GET_RES_CNT => self.cmd_get_res_cnt(sqe),
            opc::VF_PREPARE..=opc::VF_RESTORE => self.cmd_lm(f, sqe).await,
            _ => Err(AdminStatus::INVALID_OPCODE),
        };
        result.unwrap_or_else(AdminCompletion::err)
    }
}
