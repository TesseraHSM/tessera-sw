// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Messages exchanged with the security processor (SP).

use crate::types::*;

/// A request from the SP.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SpRequestKind {
    /// Prepare for an impactless firmware update within `drain_ms`.
    Shutdown {
        /// Time the SP allows for draining, in milliseconds.
        drain_ms: u32,
    },
    /// A request this core does not serve.
    Unsupported,
    /// A malformed request.
    Invalid,
}

/// A request from the SP, with what is needed to reply to it.
#[derive(Clone, Copy)]
pub struct SpRequest {
    /// What the SP asks for.
    pub kind: SpRequestKind,
    /// The request header, echoed in the reply.
    pub header: u32,
}

/// A stop-interface request from the SP.
#[derive(Clone, Copy)]
pub struct StopIfRequest {
    /// Functions to stop, or `None` if the request is malformed.
    pub fns: Option<FnSet>,
    /// The request header, echoed in the reply.
    pub header: u32,
}

/// Source of a TDISP notification to the SP, in priority order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TdispSource {
    /// TDISP error interrupt.
    Tdisp,
    /// IDE stream became insecure.
    Ide,
    /// Function-level reset (PF or VF).
    Flr,
    /// PERST# deasserted.
    PerstUp,
    /// PERST# asserted.
    PerstDown,
}

/// A TDISP notification to the SP.
#[derive(Clone, Copy)]
pub struct TdispNotify {
    /// What happened.
    pub source: TdispSource,
    /// Functions concerned (TDISP only).
    pub fns: FnSet,
    /// Captured registers (TDISP: interrupt status and request capture;
    /// IDE: interrupt status in `regs[0]`).
    pub regs: [u32; 5],
}

/// Opcode of the request that polls a firmware commit the SP is still
/// programming. The SP never takes it from a host.
pub const FW_UPDATE_POLL: u8 = 0xFE;

/// Status the SP reports while a firmware commit is still programming.
pub const FW_UPDATE_PENDING: u32 = 0xFFFF;

/// Size of the firmware-update buffer shared with the SP.
pub const FW_UPDATE_BUF_SIZE: usize = 4096;

/// A native firmware-update command the core forwards to the SP for the PF.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FwUpdateRequest {
    /// The admin opcode, or [`FW_UPDATE_POLL`].
    pub opcode: u8,
    /// Command dword 10.
    pub cdw10: u32,
    /// Command dword 11.
    pub cdw11: u32,
    /// Bytes of the firmware-update buffer the SP reads (data from the
    /// host) or fills (data to the host), at most [`FW_UPDATE_BUF_SIZE`].
    pub len: u32,
}

/// The SP's answer to a firmware-update request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FwUpdateReply {
    /// The command's status: a 15-bit NVMe status, or [`FW_UPDATE_PENDING`].
    pub status: u32,
    /// Completion dword 0: the SP's detail code.
    pub dw0: u32,
}

/// Messages to and from the SP.
pub trait AdminSp {
    /// Waits for the next general request from the SP.
    async fn sp_request(&self) -> SpRequest;

    /// Replies to a general request from the SP.
    fn sp_reply(&self, request: &SpRequest, status: IpcStatus);

    /// Waits for the next stop-interface request from the SP.
    async fn sp_stop_if_request(&self) -> StopIfRequest;

    /// Replies to a stop-interface request.
    fn sp_stop_if_reply(&self, request: &StopIfRequest, status: IpcStatus);

    /// Asks the SP to process the DOE request in the mailbox buffer and
    /// waits for its reply.
    async fn sp_doe(&self, timeout_ms: u32) -> AdminResult<IpcStatus>;

    /// Whether the SP may still be processing a DOE request whose reply
    /// timed out: the mailbox buffer is not free until its reply arrives.
    fn sp_doe_pending(&self) -> bool;

    /// Sends a TDISP notification to the SP and waits for its reply.
    async fn sp_tdisp(&self, notify: &TdispNotify, timeout_ms: u32) -> AdminResult<IpcStatus>;

    /// Sends a firmware-update request to the SP and waits for its reply.
    /// The SP reads the request's data from, and writes the data it returns
    /// to, the firmware-update buffer. The time limit also covers the wait
    /// for the channel.
    ///
    /// # Errors
    /// - [`AdminError::NoResource`] if the request could not be sent in time.
    /// - [`AdminError::Timeout`] if it was sent but not answered: the SP may
    ///   still be using the buffer (see [`Self::sp_fw_update_pending`]).
    /// - [`AdminError::Protocol`] if the SP refused the message or its reply
    ///   is malformed.
    async fn sp_fw_update(
        &self,
        request: &FwUpdateRequest,
        timeout_ms: u32,
    ) -> AdminResult<FwUpdateReply>;

    /// Whether the SP may still be using the firmware-update buffer: a
    /// request's reply timed out and has not come since.
    fn sp_fw_update_pending(&self) -> bool;
}
