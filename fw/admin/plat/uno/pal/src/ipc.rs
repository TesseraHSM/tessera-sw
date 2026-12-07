// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Requests to and from the HSM and the SP: the `AdminHsm` and `AdminSp`
//! traits.
//!
//! Requests from the peers are decoded here:
//!
//! - HSM: RNG self-test Prepare and Done (tag `0x52`, no payload), Trigger
//!   Crash (payload length 8: the kind in word 1, the target core in word
//!   2, 0 for the admin core) and Negative Self-Test (payload length 4: the
//!   test ID in word 1). A message with the response flag, or a malformed
//!   one of these, is invalid; any other opcode is unsupported.
//! - SP: Shutdown (the drain time in word 1, payload length 4); any other
//!   message is unsupported. Stop Interface arrives on its own channel
//!   (VFs in words 1 and 2, the PF in word 3; a message with the response
//!   flag or another layout is invalid).
//!
//! A reply is the request's header with the response flag and the status.
//! Shutdown and Stop Interface replies carry their message's payload length
//! (4 and 12) with a zero payload.
//!
//! The SP's reply to a Firmware Update echoes the request with the command's
//! status and result in words 7 and 8; any other reply is a protocol error.

use tsra_fw_admin_pal_traits::*;
use tsra_fw_uno_admin_drivers_doe as doe;
use tsra_fw_uno_admin_drivers_ipc::Msg;

use crate::UnoAdminPal;
use crate::msg;
use crate::msg::op;

fn status_of(reply: &Msg) -> IpcStatus {
    IpcStatus(msg::status(reply[0]))
}

impl AdminHsm for UnoAdminPal {
    async fn hsm_pfn_action(
        &self,
        pfn: Pfn,
        action: PfnAction,
        timeout_ms: u32,
    ) -> AdminResult<IpcStatus> {
        let action = match action {
            PfnAction::Disable => 0,
            PfnAction::Enable => 1,
            PfnAction::Migrate => 2,
        };
        let reply = self
            .chan
            .hsm_request(|tag| msg::pfn_action(tag, pfn.raw(), action), timeout_ms)
            .await?;
        Ok(status_of(&reply))
    }

    async fn hsm_set_resource(
        &self,
        pfn: Pfn,
        mask: u128,
        guid: &[u8; 16],
        timeout_ms: u32,
    ) -> AdminResult<IpcStatus> {
        let reply = self
            .chan
            .hsm_request(
                |tag| msg::set_resource(tag, pfn.raw(), mask, guid),
                timeout_ms,
            )
            .await?;
        Ok(status_of(&reply))
    }

    async fn hsm_shutdown(&self, drain_ms: u32, timeout_ms: u32) -> AdminResult<IpcStatus> {
        let reply = self
            .chan
            .hsm_request(|tag| msg::shutdown(tag, drain_ms), timeout_ms)
            .await?;
        Ok(status_of(&reply))
    }

    async fn hsm_reset(&self, reason: ResetReason, timeout_ms: u32) -> AdminResult<()> {
        self.chan.hsm_reset(reason, timeout_ms).await
    }

    async fn hsm_reset_wait(&self, timeout_ms: u32) -> AdminResult<()> {
        self.chan.hsm_reset_wait(timeout_ms).await
    }

    async fn hsm_request(&self) -> HsmRequest {
        let m = self.chan.hsm_next().await;
        let h = m[0];
        let kind = match msg::opcode(h) {
            _ if msg::is_response(h) => HsmRequestKind::Invalid,
            op::RNG_PREPARE | op::RNG_DONE => {
                if msg::len(h) != 0 || msg::tag(h) != msg::RNG_TAG {
                    HsmRequestKind::Invalid
                } else if msg::opcode(h) == op::RNG_PREPARE {
                    HsmRequestKind::RngPrepare
                } else {
                    HsmRequestKind::RngDone
                }
            }
            op::TRIGGER_CRASH
                if msg::len(h) == msg::TRIGGER_CRASH_LEN && m[2] == msg::CRASH_TARGET_ADMIN =>
            {
                HsmRequestKind::TriggerCrash(m[1])
            }
            op::TRIGGER_CRASH => HsmRequestKind::Invalid,
            op::NEGATIVE_SELF_TEST if msg::len(h) == 4 => HsmRequestKind::NegativeSelfTest(m[1]),
            op::NEGATIVE_SELF_TEST => HsmRequestKind::Invalid,
            _ => HsmRequestKind::Unsupported,
        };
        HsmRequest { kind, header: h }
    }

    fn hsm_reply(&self, request: &HsmRequest, status: IpcStatus) {
        let mut reply = msg::bare_reply(request.header, status.0);
        if let HsmRequestKind::NegativeSelfTest(id) = request.kind {
            // The HSM checks that the reply carries the test ID.
            reply[1] = id;
        }
        if !self.chan.hsm_reply(&reply) {
            self.log(
                LogLevel::Warn,
                "ipc: HSM reply ring full",
                &[request.header],
            );
        }
    }
}

/// Source codes of a TDISP notification.
fn tdisp_source(source: TdispSource) -> u32 {
    match source {
        TdispSource::Tdisp => 0,
        TdispSource::Ide => 1,
        TdispSource::Flr => 2,
        TdispSource::PerstUp => 3,
        TdispSource::PerstDown => 4,
    }
}

impl AdminSp for UnoAdminPal {
    async fn sp_request(&self) -> SpRequest {
        let m = self.chan.sp_next().await;
        let h = m[0];
        let kind = if msg::opcode(h) == op::SHUTDOWN && !msg::is_response(h) {
            match msg::shutdown_drain(&m) {
                Some(drain_ms) => SpRequestKind::Shutdown { drain_ms },
                None => SpRequestKind::Invalid,
            }
        } else {
            SpRequestKind::Unsupported
        };
        SpRequest { kind, header: h }
    }

    fn sp_reply(&self, request: &SpRequest, status: IpcStatus) {
        let reply = match request.kind {
            SpRequestKind::Shutdown { .. } => msg::shutdown_reply(request.header, status.0),
            _ => msg::bare_reply(request.header, status.0),
        };
        if !self.chan.sp_reply(&reply) {
            self.log(LogLevel::Warn, "ipc: SP reply ring full", &[request.header]);
        }
    }

    async fn sp_stop_if_request(&self) -> StopIfRequest {
        let m = self.chan.stop_if_next().await;
        StopIfRequest {
            fns: msg::stop_if_fns(&m).map(FnSet::from_bits),
            header: m[0],
        }
    }

    fn sp_stop_if_reply(&self, request: &StopIfRequest, status: IpcStatus) {
        let reply = if request.fns.is_some() {
            msg::stop_if_reply(request.header, status.0)
        } else {
            msg::bare_reply(request.header, status.0)
        };
        if !self.chan.stop_if_reply(&reply) {
            self.log(
                LogLevel::Warn,
                "ipc: SP stop reply ring full",
                &[request.header],
            );
        }
    }

    async fn sp_doe(&self, timeout_ms: u32) -> AdminResult<IpcStatus> {
        let reply = self
            .chan
            .sp_doe(|tag| msg::doe(tag, doe::BUFFER), timeout_ms)
            .await?;
        Ok(status_of(&reply))
    }

    fn sp_doe_pending(&self) -> bool {
        self.chan.sp_doe_pending()
    }

    async fn sp_tdisp(&self, notify: &TdispNotify, timeout_ms: u32) -> AdminResult<IpcStatus> {
        let source = tdisp_source(notify.source);
        let vf_mask = notify.fns.vf_mask();
        let pf_mask = u32::from(notify.fns.has_pf());
        let reply = self
            .chan
            .sp_request(
                |tag| msg::tdisp(tag, source, vf_mask, pf_mask, &notify.regs),
                timeout_ms,
            )
            .await?;
        Ok(status_of(&reply))
    }

    async fn sp_fw_update(
        &self,
        request: &FwUpdateRequest,
        timeout_ms: u32,
    ) -> AdminResult<FwUpdateReply> {
        if request.len as usize > FW_UPDATE_BUF_SIZE {
            return Err(AdminError::InvalidArg);
        }
        let reply = self
            .chan
            .sp_fw(
                |tag| {
                    msg::fw_update(
                        tag,
                        request.opcode,
                        request.cdw10,
                        request.cdw11,
                        crate::io::FW_BUF,
                        request.len,
                    )
                },
                timeout_ms,
            )
            .await?;
        match msg::fw_update_result(&reply, request.opcode) {
            Some((status, dw0)) => Ok(FwUpdateReply { status, dw0 }),
            None => {
                self.log(
                    LogLevel::Warn,
                    "ipc: bad firmware update reply",
                    &[reply[0], reply[1], reply[2]],
                );
                Err(AdminError::Protocol)
            }
        }
    }

    fn sp_fw_update_pending(&self) -> bool {
        self.chan.sp_fw_pending()
    }
}
