// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! HSM platform abstraction layer trait.
//!
//! Defines the [`HsmPal`] aggregate trait — the single bound that the
//! HSM core uses to talk to a platform implementation.  Concrete
//! platforms (`UnoHsmPal` for STM32, `StdHsmPal` for the host-side
//! emulator) implement [`HsmPal`] by composing all of the smaller PAL
//! sub-traits in this crate.
//!
//! ## Lifecycle
//!
//! ```text
//! HsmPal::default()        — construct (zero-init)
//!   ↓
//! HsmPal::init(&self)      — one-time hardware bring-up (sync)
//!   ↓
//! HsmPal::run(&self).await — main event loop, returns on fatal error
//!   ↓
//! HsmPal::deinit(&self)    — release resources (sync)
//! ```
//!
//! The trait is `&self` throughout: PAL implementations rely on
//! interior mutability (no atomics; the firmware is single-core and
//! cooperatively scheduled).

use super::*;

/// Aggregate platform trait implemented by every HSM PAL.
///
/// `HsmPal` is the single entry point the HSM core depends on.  All
/// hardware- and platform-specific behavior is reached through one of
/// the supertraits listed below; this trait itself only adds the
/// platform-wide lifecycle hooks ([`init`](Self::init),
/// [`run`](Self::run), [`deinit`](Self::deinit)), the PSK policy clock
/// ([`psk_policy_clock`](Self::psk_policy_clock)), and the [`Default`]
/// constructibility constraint.
///
/// ## Supertraits
///
/// | Trait | Purpose |
/// |-------|---------|
/// | [`HsmAlloc`] | Per-IO bump-allocator scopes (DTCM and DMA SRAM) |
/// | [`HsmPalFeatures`] | Compile-time platform capabilities (API revision, IO protocol) |
/// | [`HsmIoController`] | I/O submission and completion |
/// | [`HsmGdmaController`] | Host↔device memory copies (GDMA) |
/// | [`HsmPartitionManager`] | Partition lifecycle and identity queries |
/// | [`HsmPartitionLock`] | Per-partition async mutex for DDI handlers |
/// | [`HsmCertStore`] | Per-partition certificate chain storage |
/// | [`HsmSessionManager`] | Session allocation (vault-backed) |
/// | [`HsmVault`] | Key storage with firmware capacity emulation |
/// | [`HsmKeyMasking`] | In-place key masking and unmasking |
/// | [`HsmCrypto`] | Cryptographic operations (hash, hmac, kdf, …) |
///
/// ## Construction
///
/// `HsmPal: Default` lets the core build the platform from a constant
/// context.  Implementations should make `default()` cheap (no
/// hardware access, no allocations, no panics); real bring-up belongs
/// in [`init`](Self::init).
pub trait HsmPal:
    HsmPalFeatures
    + HsmAlloc
    + HsmIoController
    + HsmCustomDispatch
    + HsmPartitionManager
    + HsmPartitionLock
    + HsmCertStore
    + HsmSeedStore
    + HsmSessionManager
    + HsmVault
    + HsmKeyMasking
    + HsmCrypto
    + Default
{
    /// PSK policy time in this boot's monotonic clock domain and ticks/second.
    ///
    /// Retained-policy recovery must use the same clock and frequency. The
    /// frequency is constant and nonzero; clock/conversion errors fail closed.
    fn psk_policy_clock(&self) -> HsmResult<(u64, core::num::NonZeroU64)>;

    fn init(&self);

    /// Drives the platform's main event loop.
    ///
    /// This future runs for the lifetime of the firmware: it polls
    /// the IO controller for incoming SQEs, dispatches them through
    /// the core's IO pipeline, and yields back to the executor while
    /// hardware operations are in flight.  It returns only on a
    /// fatal, unrecoverable error.
    ///
    /// # Parameters
    ///
    /// - `&self` — initialised platform.  Must have had
    ///   [`init`](Self::init) called previously.
    ///
    /// # Returns
    ///
    /// `()` once the loop has terminated.  Errors are surfaced
    /// internally (logged, mapped to CQE statuses, etc.) and do not
    /// propagate from this method.
    async fn run(&self);

    /// Releases platform resources.
    ///
    /// Called after [`run`](Self::run) returns.  Powers down
    /// peripherals, flushes any pending logs, and clears
    /// vault/session state.  Idempotent — safe to call from drop or
    /// panic paths.
    ///
    /// # Parameters
    ///
    /// - `&self` — platform instance to tear down.
    ///
    /// # Returns
    ///
    /// Nothing.
    fn deinit(&self);
}
