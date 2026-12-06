// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Messages exchanged with the HSM core.

use crate::types::*;

/// Partition action requested from the HSM for a function.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PfnAction {
    /// The function's controller was disabled.
    Disable,
    /// The function's controller was enabled.
    Enable,
    /// The function received an NVM subsystem reset.
    Migrate,
}

/// PCIe reset reported to the HSM.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ResetReason {
    /// PF function-level reset.
    Flr,
    /// PERST# assertion.
    Perst,
}

/// A request from the HSM.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HsmRequestKind {
    /// Quiesce host IO for the HSM's random-number-generator self-test.
    RngPrepare,
    /// The random-number-generator self-test finished.
    RngDone,
    /// Crash this core (test support), with the crash kind.
    TriggerCrash(u32),
    /// Make one of this core's self-tests fail (test support), with the
    /// self-test ID. The reply carries the ID back.
    NegativeSelfTest(u32),
    /// A request this core does not serve.
    Unsupported,
    /// A malformed request.
    Invalid,
}

/// A request from the HSM, with what is needed to reply to it.
#[derive(Clone, Copy)]
pub struct HsmRequest {
    /// What the HSM asks for.
    pub kind: HsmRequestKind,
    /// The request header, echoed in the reply.
    pub header: u32,
}

/// Messages to and from the HSM core.
pub trait AdminHsm {
    /// Tells the HSM a function's controller changed state and waits for
    /// its reply.
    async fn hsm_pfn_action(
        &self,
        pfn: Pfn,
        action: PfnAction,
        timeout_ms: u32,
    ) -> AdminResult<IpcStatus>;

    /// Assigns resources (`mask`, bit i = resource i) and a VM launch GUID
    /// to a function's partition and waits for the reply.
    async fn hsm_set_resource(
        &self,
        pfn: Pfn,
        mask: u128,
        guid: &[u8; 16],
        timeout_ms: u32,
    ) -> AdminResult<IpcStatus>;

    /// Asks the HSM to prepare for an impactless firmware update and waits
    /// for its reply.
    async fn hsm_shutdown(&self, drain_ms: u32, timeout_ms: u32) -> AdminResult<IpcStatus>;

    /// Reports a PCIe reset to the HSM and waits until it has released the
    /// affected state.
    async fn hsm_reset(&self, reason: ResetReason, timeout_ms: u32) -> AdminResult<()>;

    /// Waits again, after [`Self::hsm_reset`] timed out, for the HSM to
    /// acknowledge the reset it was told about (nothing is sent).
    async fn hsm_reset_wait(&self, timeout_ms: u32) -> AdminResult<()>;

    /// Waits for the next request from the HSM.
    async fn hsm_request(&self) -> HsmRequest;

    /// Replies to a request from the HSM.
    fn hsm_reply(&self, request: &HsmRequest, status: IpcStatus);
}
