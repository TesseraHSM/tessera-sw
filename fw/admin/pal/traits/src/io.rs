// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Admin submission and completion queues.

use crate::types::*;

/// An admin command fetched from a function's admin submission queue.
///
/// Holds the hardware buffer and the queue credit of the command until it
/// is released with [`AdminIo::release_cmd`].
pub struct AdminCmd {
    /// Function that submitted the command.
    pub pfn: Pfn,
    /// The submission queue entry.
    pub sqe: AdminSqe,
    /// Platform handle of the command's buffer.
    pub slot: u16,
}

/// Admin queue receive/complete.
pub trait AdminIo {
    /// Waits for the next admin command.
    ///
    /// Entries that fail the platform's own checks (bad buffer, unknown
    /// source, fetch error) are released by the platform and never
    /// returned, and so are commands fetched from an admin submission queue
    /// that was deleted since. Only one task calls this.
    async fn recv_cmd(&self) -> AdminCmd;

    /// Posts the completion of `cmd` to its function's admin completion
    /// queue and waits until the hardware has written it.
    ///
    /// Not cancel-safe: the caller awaits it to the end before it releases
    /// `cmd` or lets the function's admin queues be deleted. Until it
    /// returns, the hardware may still write the completion, and a dropped
    /// call may keep the platform's completion slot.
    async fn post_cqe(&self, cmd: &AdminCmd, completion: AdminCompletion) -> AdminResult<()>;

    /// Returns the command's buffer and its submission queue credit, which
    /// lets the hardware fetch the function's next admin command.
    fn release_cmd(&self, cmd: AdminCmd);
}
