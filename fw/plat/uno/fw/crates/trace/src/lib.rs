// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! HSM firmware tracing.
//!
//! Re-exports the tracing macros for Uno code in `tracing`: the facade's
//! level-gated `trace!` and `debug!`, and the Uno log crate's `info!`,
//! `warn!`, and `error!`, which also hold each call to Uno's debug-log
//! policy.
//!
//! When the `tracing` feature is enabled, this crate also provides the
//! `__hsm_trace_emit` implementation that formats trace events with tick
//! count and task ID. The output destination is selected by the
//! mutually-exclusive `backend-uart` / `backend-semihosting` features;
//! with neither enabled the emitter compiles to a no-op (output disabled).
//! With `backend-uart`, each line holds the UART lock that CP1 shares with
//! CP0.
//!
//! `error_uart!` takes the same arguments as `error!`. It prints with text
//! output when one of this crate's `level-*` features is on, to the UART
//! with `backend-uart` or through semihosting with `backend-semihosting`,
//! and compiles to nothing otherwise. It never records, so it suits only
//! lines that no debug-log record may hold, such as the fault crate's
//! development stack dump.
//!
//! # Usage
//!
//! ```ignore
//! use tsra_fw_uno_trace::tracing::*;
//!
//! info!("iic", "initialized depth={}", depth);
//! debug!("gdma", "submit tag={} slot={}", tag, slot);
//! error!("core", err, "operation failed");
//! ```

#![no_std]

#[cfg(feature = "tracing")]
#[allow(unsafe_code)]
mod emit;

#[cfg(all(feature = "tracing", feature = "backend-uart"))]
#[allow(unsafe_code)]
mod lock;

#[doc(hidden)]
pub use tsra_fw_hsm_core_tracing::__text;

/// The tracing macros for Uno code.
pub mod tracing {
    pub use tsra_fw_hsm_core_tracing::debug;
    pub use tsra_fw_hsm_core_tracing::trace;
    pub use tsra_fw_uno_debug_log::error;
    pub use tsra_fw_uno_debug_log::info;
    pub use tsra_fw_uno_debug_log::warn;
}

/// Prints like `error!` with text output, and compiles to nothing otherwise.
/// It never records.
#[macro_export]
#[cfg(any(
    feature = "level-trace",
    feature = "level-debug",
    feature = "level-info",
    feature = "level-warn",
    feature = "level-error"
))]
macro_rules! error_uart {
    ($($t:tt)*) => { $crate::__text!(error, b'E', $($t)*) };
}
/// Prints like `error!` with text output, and compiles to nothing otherwise.
/// It never records.
#[macro_export]
#[cfg(not(any(
    feature = "level-trace",
    feature = "level-debug",
    feature = "level-info",
    feature = "level-warn",
    feature = "level-error"
)))]
macro_rules! error_uart {
    ($($t:tt)*) => {};
}
