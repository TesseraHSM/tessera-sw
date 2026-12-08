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
    /// waits for its reply. Once the request is sent, the SP owns the buffer
    /// until its reply arrives, also if this future is dropped meanwhile
    /// (see [`Self::sp_doe_pending`]).
    async fn sp_doe(&self, timeout_ms: u32) -> AdminResult<IpcStatus>;

    /// Whether the SP may still own the mailbox buffer: a DOE request was
    /// sent and its reply has not arrived (it timed out, or the call was
    /// dropped). The buffer is not free until it does.
    fn sp_doe_pending(&self) -> bool;

    /// Sends a TDISP notification to the SP and waits for its reply.
    async fn sp_tdisp(&self, notify: &TdispNotify, timeout_ms: u32) -> AdminResult<IpcStatus>;
}
