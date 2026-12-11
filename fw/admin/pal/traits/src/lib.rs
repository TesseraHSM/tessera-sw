// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Platform Abstraction Layer (PAL) trait definitions for the admin
//! firmware.
//!
//! This crate is the contract between the platform-independent admin core
//! (`tsra_fw_admin_core`) and a platform implementation (for example
//! `tsra_fw_uno_admin_pal` for hardware). It is `#![no_std]` and has no
//! dependencies.
//!
//! # Trait hierarchy
//!
//! ```text
//! AdminPal
//!  ├── AdminPlatform — time, logging, liveliness, reset type, identity,
//!  │                   persistent resource table, quiesce controls
//!  ├── AdminIo       — admin submission/completion queues
//!  ├── AdminDma      — host memory copies
//!  ├── AdminCtrl     — controller register sets, admin and IO queues,
//!  │                   controller-enable and subsystem-reset events
//!  ├── AdminPcie     — PCIe reset, function-level reset and TDISP/IDE
//!  │                   events, link bring-up
//!  ├── AdminDoe      — PCIe data object exchange mailbox
//!  ├── AdminHsm      — requests to, and requests from, the HSM core
//!  └── AdminSp       — requests from, and requests to, the security
//!                      processor
//! ```
//!
//! # Conventions
//!
//! - Every method takes `&self`. The firmware is single-core and
//!   cooperatively scheduled, so implementations use plain interior
//!   mutability.
//! - Wire formats (IPC messages, queue entries, register layouts) stay in
//!   the platform. The core works with the decoded types in [`types`].
//! - Every `async` method is cancel-safe: dropping its future leaves the
//!   platform able to serve the next call. The exception is
//!   [`AdminIo::post_cqe`], which the caller awaits to the end.

#![no_std]
#![allow(async_fn_in_trait)]

mod ctrl;
mod dma;
mod doe;
mod hsm;
mod io;
mod pal;
mod pcie;
mod platform;
mod sp;
pub mod types;

pub use ctrl::*;
pub use dma::*;
pub use doe::*;
pub use hsm::*;
pub use io::*;
pub use pal::*;
pub use pcie::*;
pub use platform::*;
pub use sp::*;
pub use types::*;
