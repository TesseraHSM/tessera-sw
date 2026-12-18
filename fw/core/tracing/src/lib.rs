// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! HSM tracing facade.
//!
//! Provides level-gated tracing macros with a target string parameter.
//! The PAL provides the emit implementation via `__hsm_trace_emit`.
//!
//! With `debug-log` and a bare-metal target, `error!`, `warn!`, and `info!`
//! go to the debug-log frontend (`__dl`), which records or drops them by the
//! log policy that the build selects (`HsmBuildLogPolicy`), whatever the
//! `level-*` features, so any function can call them. Such a build must
//! select a policy. A call that text output also prints goes there with the
//! text hook, so that the call evaluates each value once.
//!
//! ## Usage
//!
//! ```ignore
//! use tsra_fw_hsm_tracing::{debug, info, error};
//! info!("iic", "initialized depth={}", depth);
//! error!("core", HsmCoreError::POLL_IO_FAILURE, "poll_io failed");
//! ```
//!
//! ## Log level threshold
//!
//! Enable one of: `level-trace`, `level-debug`, `level-info`, `level-warn`,
//! `level-error`. Text output prints the messages at or above the threshold.
//! A message below it prints nothing, and compiles to nothing unless
//! debug-log output records it.
//!
//! ## Platform macros
//!
//! A platform's own macros call `__strict_info!`, `__strict_warn!`, and
//! `__strict_error!`, as `__strict_info!(<policy>; <call>)`, which hold each
//! call to the platform's policy in the frontend's strict mode; see the
//! `__dl` module. The call is level-gated and printed as above.

#![no_std]

#[doc(hidden)]
pub mod __dl;

#[cfg(all(feature = "debug-log", target_os = "none"))]
const _: () = assert!(
    <__dl::HsmBuildLogPolicy as __dl::HsmLogPolicy>::RECORDS,
    "with debug-log output on a bare-metal target, the build must select a log policy: set TSRA_LOG_MAX_VALUES, TSRA_LOG_VALUE_BITS, and TSRA_LOG_PLACEHOLDERS in the [env] table of its .cargo/config.toml"
);

/// Where an `error!`, `warn!`, or `info!` call goes when text output doesn't
/// print its level: with debug-log output on a bare-metal target, to the
/// debug-log frontend `$dl`, with the build's policy (`@build`) or the route
/// in brackets; otherwise nowhere.
#[doc(hidden)]
#[macro_export]
#[cfg(all(feature = "debug-log", target_os = "none"))]
macro_rules! __off {
    ($dl:ident, @build $($t:tt)*) => {
        $crate::$dl!([lenient] $crate::__dl::HsmBuildLogPolicy; $($t)*)
    };
    ($dl:ident, [$($r:tt)*] $($t:tt)*) => { $crate::$dl!($($r)*; $($t)*) };
}
#[doc(hidden)]
#[macro_export]
#[cfg(not(all(feature = "debug-log", target_os = "none")))]
macro_rules! __off {
    ($($t:tt)*) => {};
}

/// Where an `error!`, `warn!`, or `info!` call goes when text output prints
/// its level: with debug-log output on a bare-metal target, to the debug-log
/// frontend `$dl` with the text hook and the level, which records or drops
/// the call and then prints it; otherwise to `__text!` alone.
#[doc(hidden)]
#[macro_export]
#[cfg(all(feature = "debug-log", target_os = "none"))]
macro_rules! __on {
    ($m:ident, $dl:ident, $level:literal, @build $($t:tt)*) => {
        $crate::$dl!(
            [lenient] $crate::__dl::HsmBuildLogPolicy;
            @text($crate::__hsm_trace_emit, $level); $($t)*
        )
    };
    ($m:ident, $dl:ident, $level:literal, [$($r:tt)*] $($t:tt)*) => {
        $crate::$dl!($($r)*; @text($crate::__hsm_trace_emit, $level); $($t)*)
    };
}
#[doc(hidden)]
#[macro_export]
#[cfg(not(all(feature = "debug-log", target_os = "none")))]
macro_rules! __on {
    ($m:ident, $dl:ident, $level:literal, @build $($t:tt)*) => { $crate::__text!($m, $level, $($t)*) };
    ($m:ident, $dl:ident, $level:literal, [$($r:tt)*] $($t:tt)*) => { $crate::__text!($m, $level, $($t)*) };
}

/// Prints a call through the text hook, and never records. For `error!`, the
/// message ends with ` [err:<code>]`, with the code as eight hex digits. The
/// Uno trace crate's `error_uart!` uses it too.
#[doc(hidden)]
#[macro_export]
macro_rules! __text {
    (error, $level:literal, $tgt:expr, $err:expr, $($t:tt)*) => {{
        #[allow(unsafe_code)]
        unsafe {
            $crate::__hsm_trace_emit(
                $level, $tgt,
                format_args!("{} [err:{:08x}]", format_args!($($t)*), $err.0),
            )
        }
    }};
    ($m:ident, $level:literal, $tgt:expr, $($t:tt)*) => {{
        #[allow(unsafe_code)]
        unsafe { $crate::__hsm_trace_emit($level, $tgt, format_args!($($t)*)) }
    }};
}

#[allow(unsafe_code)]
unsafe extern "Rust" {
    #[doc(hidden)]
    pub fn __hsm_trace_emit(level: u8, target: &str, args: core::fmt::Arguments<'_>);
}

// ── trace ───────────────────────────────────────────────────────────

#[macro_export]
#[cfg(feature = "level-trace")]
macro_rules! trace {
    ($tgt:expr, $($t:tt)*) => {{
        #[allow(unsafe_code)]
        unsafe { $crate::__hsm_trace_emit(b'T', $tgt, format_args!($($t)*)) }
    }};
}
#[macro_export]
#[cfg(not(feature = "level-trace"))]
macro_rules! trace {
    ($tgt:expr, $($t:tt)*) => {};
}

// ── debug ───────────────────────────────────────────────────────────

#[macro_export]
#[cfg(any(feature = "level-trace", feature = "level-debug"))]
macro_rules! debug {
    ($tgt:expr, $($t:tt)*) => {{
        #[allow(unsafe_code)]
        unsafe { $crate::__hsm_trace_emit(b'D', $tgt, format_args!($($t)*)) }
    }};
}
#[macro_export]
#[cfg(not(any(feature = "level-trace", feature = "level-debug")))]
macro_rules! debug {
    ($tgt:expr, $($t:tt)*) => {};
}

// ── info ────────────────────────────────────────────────────────────

/// Routes an `info!` call by the `level-*` features.
#[doc(hidden)]
#[macro_export]
#[cfg(any(
    feature = "level-trace",
    feature = "level-debug",
    feature = "level-info"
))]
macro_rules! __gate_info {
    ($($t:tt)*) => { $crate::__on!(info, __dl_info, b'I', $($t)*) };
}
#[doc(hidden)]
#[macro_export]
#[cfg(not(any(
    feature = "level-trace",
    feature = "level-debug",
    feature = "level-info"
)))]
macro_rules! __gate_info {
    ($($t:tt)*) => { $crate::__off!(__dl_info, $($t)*) };
}

#[macro_export]
macro_rules! info {
    ($tgt:expr, $($t:tt)*) => { $crate::__gate_info!(@build $tgt, $($t)*) };
}

/// `info!` for a platform's own code, in the frontend's strict mode.
#[doc(hidden)]
#[macro_export]
macro_rules! __strict_info {
    ($p:ty; $tgt:expr, $($t:tt)*) => {
        $crate::__gate_info!([[strict] $p] $tgt, $($t)*)
    };
}

// ── warn ────────────────────────────────────────────────────────────

/// Routes a `warn!` call by the `level-*` features.
#[doc(hidden)]
#[macro_export]
#[cfg(any(
    feature = "level-trace",
    feature = "level-debug",
    feature = "level-info",
    feature = "level-warn"
))]
macro_rules! __gate_warn {
    ($($t:tt)*) => { $crate::__on!(warn, __dl_warn, b'W', $($t)*) };
}
#[doc(hidden)]
#[macro_export]
#[cfg(not(any(
    feature = "level-trace",
    feature = "level-debug",
    feature = "level-info",
    feature = "level-warn"
)))]
macro_rules! __gate_warn {
    ($($t:tt)*) => { $crate::__off!(__dl_warn, $($t)*) };
}

#[macro_export]
macro_rules! warn {
    ($tgt:expr, $($t:tt)*) => { $crate::__gate_warn!(@build $tgt, $($t)*) };
}

/// `warn!` for a platform's own code, in the frontend's strict mode.
#[doc(hidden)]
#[macro_export]
macro_rules! __strict_warn {
    ($p:ty; $tgt:expr, $($t:tt)*) => {
        $crate::__gate_warn!([[strict] $p] $tgt, $($t)*)
    };
}

// ── error ───────────────────────────────────────────────────────────

/// Routes an `error!` call by the `level-*` features.
#[doc(hidden)]
#[macro_export]
#[cfg(any(
    feature = "level-trace",
    feature = "level-debug",
    feature = "level-info",
    feature = "level-warn",
    feature = "level-error"
))]
macro_rules! __gate_error {
    ($($t:tt)*) => { $crate::__on!(error, __dl_error, b'E', $($t)*) };
}
#[doc(hidden)]
#[macro_export]
#[cfg(not(any(
    feature = "level-trace",
    feature = "level-debug",
    feature = "level-info",
    feature = "level-warn",
    feature = "level-error"
)))]
macro_rules! __gate_error {
    ($($t:tt)*) => { $crate::__off!(__dl_error, $($t)*) };
}

#[macro_export]
macro_rules! error {
    ($($t:tt)*) => { $crate::__gate_error!(@build $($t)*) };
}

/// `error!` for a platform's own code, in the frontend's strict mode.
#[doc(hidden)]
#[macro_export]
macro_rules! __strict_error {
    ($p:ty; $($t:tt)*) => {
        $crate::__gate_error!([[strict] $p] $($t)*)
    };
}
