// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The aggregate admin platform trait.

use crate::*;

/// Aggregate platform trait implemented by every admin PAL.
///
/// ## Lifecycle
///
/// ```text
/// AdminPal::init(&self)        — hardware bring-up (sync, before any task)
///   ↓
/// AdminPal::boot(&self).await  — start-up handshake with the SP and HSM
///   ↓
/// core tasks run
/// ```
pub trait AdminPal:
    AdminPlatform + AdminIo + AdminDma + AdminCtrl + AdminPcie + AdminDoe + AdminHsm + AdminSp
{
    /// One-time hardware bring-up. Runs before the executor starts.
    fn init(&self);

    /// Performs the start-up handshake with the SP and the HSM. Returns
    /// once the device is operational.
    async fn boot(&self);
}
