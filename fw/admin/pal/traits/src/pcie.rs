// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe controller: resets, function-level resets, TDISP and IDE events.

use crate::types::*;

/// PCIe controller services.
pub trait AdminPcie {
    /// Waits for PCIe events and returns everything accumulated since the
    /// last call.
    async fn pcie_events(&self) -> PcieEvents;

    /// Brings the link up after PERST# deassertion (controller reset and
    /// MAC configuration). Fails with [`AdminError::Protocol`], doing
    /// nothing, if PERST# is not deasserted (anymore).
    async fn perst_up(&self) -> AdminResult<()>;

    /// Resets the controller after PERST# assertion, unless PERST# is
    /// already deasserted again.
    fn perst_down(&self);

    /// Completes a function-level reset of `pfn`.
    async fn complete_flr(&self, pfn: Pfn) -> AdminResult<()>;

    /// Whether a PCIe reset (PERST# edge, PF or VF FLR) was raised that
    /// [`Self::pcie_events`] has not returned yet.
    fn pcie_reset_pending(&self) -> bool;

    /// The link status, if the link is up.
    fn link_status(&self) -> Option<LinkStatus>;
}
