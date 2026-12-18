// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Debug-log records for the Uno platform: Uno's log policy, and the macros
//! for Uno code.
//!
//! With the tracing facade's `debug-log` feature and a bare-metal target
//! (`target_os = "none"`), the facade's debug-log frontend records or drops
//! each `error!`, `warn!`, and `info!` call by a platform's log policy,
//! whatever the `level-*` features. Uno's policy is [`UnoLogPolicy`]: Uno
//! code's macros pass it, and it takes its limits from the build, as the
//! facade's own macros do (see "The build's limits"):
//!
//! - **Record.** A call that fits a record (see "Calls that fit") passes one
//!   record to the platform's `__hsm_log_record`.
//! - **Drop.** A call through the facade's own macros, such as core's, that
//!   doesn't fit leaves no record. Where the compiler generates code for it,
//!   it leaves a drop note, which the Uno xtask prints as a warning. A call
//!   through this crate's macros, which Uno code uses, that doesn't fit is a
//!   compile error instead.
//!
//! When text output also prints the call's level, the call is also printed;
//! see "Text output". Otherwise, a call formats nothing.
//!
//! ## Records
//!
//! A platform that turns on debug-log output defines this function once:
//!
//! ```ignore
//! #[unsafe(no_mangle)]
//! pub fn __hsm_log_record(desc: u32, arg1: u32, arg2: u32)
//! ```
//!
//! Its sink stores each call as one 12-byte record of three little-endian
//! 32-bit words: the descriptor, then `arg1`, then `arg2`. The descriptor
//! holds, from the lowest byte up:
//!
//! | Byte | Field |
//! |---|---|
//! | 0 | Severity: 0 for an error, 1 for a warning, 2 for info |
//! | 1 | Component |
//! | 2 | Message number |
//! | 3 | 0 |
//!
//! This crate doesn't choose the descriptor. Each call that records refers to
//! an undefined symbol, `__tsra_log:<crate>:<kind>:<target>:<message>`, where
//! `<crate>` is the calling package and `<kind>` is `E+` for an error with a
//! code, `W` for a warning, or `I` for info. The platform's linker script
//! gives the symbol the descriptor as its value, and the call passes the
//! symbol's address. The symbol is never read, and a message that the
//! platform doesn't number stops the link with the symbol's name.
//!
//! ## Calls that fit
//!
//! A call fits a record when it follows these rules:
//!
//! - The target and the message are string literals.
//! - The target matches `[a-z0-9_]+`.
//! - The message isn't empty, doesn't end with a space, and holds no `"`,
//!   `\`, or control character.
//! - Each placeholder is `{}`, `{:x}`, `{:#x}`, `{:08x}`, or `{:#010x}`, and
//!   the call passes one value per placeholder, with no named argument.
//! - A call passes at most two values. Each is a `u32`, `u16`, `u8`, `bool`,
//!   or `usize` on a 32-bit target, or a reference to one.
//! - `error!` takes an error, then the message, then at most one value. The
//!   error's `.0` field is its code, which follows the same type rule. The
//!   code comes after the value: it's `arg1` when the call has no value, and
//!   `arg2` when it has one.
//!
//! A value that a call doesn't pass is 0. A call that records evaluates each
//! value once.
//!
//! ## The build's limits
//!
//! The Uno build selects the log policy's limits: `TSRA_LOG_MAX_VALUES`,
//! `TSRA_LOG_VALUE_BITS`, and `TSRA_LOG_PLACEHOLDERS` in
//! `fw/plat/uno/fw/.cargo/config.toml`. The facade's own macros take them
//! through `HsmBuildLogPolicy`, and [`UnoLogPolicy`] takes them from there,
//! so they're stated once. The build fails unless they equal Uno's
//! encoding:
//!
//! - As many values as a record holds after its descriptor, the words that
//!   `__hsm_log_record` takes.
//! - A record word's width. Each of Uno's value types converts to a record
//!   word, and none is wider.
//! - The placeholders that Uno's decoder renders, in any order, which
//!   `build.rs` reads from the decoder's table (`tsra_log_map::PLACEHOLDERS`).
//!
//! Every build of this crate needs the variables, its host tests included,
//! or it fails. Cargo reads them from the `.cargo/config.toml` of the
//! directory where it runs, so run it in `fw/plat/uno/fw`, or in a fixture
//! whose config repeats the table.
//!
//! ## Uno code
//!
//! Uno code calls this crate's `error!`, `warn!`, and `info!`, which the Uno
//! trace crate's `tracing` module re-exports. They pass [`UnoLogPolicy`] to
//! the facade's `__strict_*` macros, for the frontend's strict mode, where
//! the policy's [`HsmLogValue`] implementations are the value types. A call
//! that doesn't fit fails to compile, so a line with more values than a
//! record holds keeps only the values that fit. A line that no record may
//! hold, such as the fault crate's development stack dump, prints with the
//! Uno trace crate's `error_uart!`, which never records. Each call also
//! leaves a marker in the `.tsra_log_sites` section, which isn't loaded: the
//! call's crate, target, message, file, and line. The Uno xtask reads the
//! markers, and fails when one target and message comes from more than one
//! line.
//!
//! ## Other code
//!
//! Code above the PAL, such as the core library, calls the facade's macros,
//! from any function. They use the build's log policy (`HsmBuildLogPolicy`),
//! with the same limits as [`UnoLogPolicy`], and the sink
//! [`__hsm_log_words`], which stores each record through [`UnoLogPolicy`]. A
//! call that fits records, and copies of one message share its number. A
//! call that doesn't fit drops. Where the compiler generates code
//! for it, it leaves a note in the `.tsra_log_drops` section, which isn't
//! loaded: the crate, the file and line, and a reason id, separated by tabs.
//! The Uno xtask prints each note's reason in words. The file comes from
//! `file!()`, and a note can't hold `\`, so build debug-log images on Linux
//! or WSL, where paths use `/`. Without text output, a call dropped for its
//! shape, target, message, or placeholders evaluates none of its values, and
//! a call dropped for a value's or the code's type evaluates that value once
//! and formats nothing.
//!
//! An untyped integer literal, such as `5`, has the type `i32`, so it doesn't
//! fit. Two cases don't follow "record or drop":
//!
//! - A value whose type is a generic parameter drops, even when the code runs
//!   with a type that fits, unless the calling function requires
//!   `tsra_fw_hsm_core_tracing::__dl::Value` for that type. The frontend
//!   decides from the type while the compiler checks the generic function,
//!   before it knows the type. With the bound, the call records or drops by
//!   the type that it runs with.
//! - A NUL character (`\0`) in a target or message stops the build, in every
//!   crate. Each call names a symbol after its message, and the compiler
//!   rejects a NUL in a symbol name.
//!
//! ## Text output
//!
//! When text output prints a call's level, the call records or drops as
//! above, and then prints: it passes the level, the target, and the
//! formatted message to the text hook, as text output alone does. An
//! `error!` call's message ends with ` [err:<code>]`, with the code as eight
//! hex digits. The call evaluates each value, and then the error, once for
//! both outputs, whether it records or drops. Uno code has the same checks
//! as without text output.

#![cfg_attr(not(test), no_std)]

#[cfg(test)]
mod tests {
    mod checks;
    mod records;
}

use tsra_fw_hsm_core_tracing::__dl::Value;
#[doc(hidden)]
pub use tsra_fw_hsm_core_tracing::__strict_error;
#[doc(hidden)]
pub use tsra_fw_hsm_core_tracing::__strict_info;
#[doc(hidden)]
pub use tsra_fw_hsm_core_tracing::__strict_warn;
use tsra_fw_hsm_core_tracing_contract::HsmBuildLogPolicy;
use tsra_fw_hsm_core_tracing_contract::HsmLogPolicy;
use tsra_fw_hsm_core_tracing_contract::HsmLogValue;

// `DECODER_PLACEHOLDERS`, from `build.rs`.
include!(concat!(env!("OUT_DIR"), "/decoder.rs"));

#[allow(unsafe_code)]
unsafe extern "Rust" {
    /// Stores one debug-log record: the descriptor, then two values. See
    /// the crate docs.
    pub fn __hsm_log_record(desc: u32, arg1: u32, arg2: u32);
}

/// One word of a record: the descriptor, or a value.
type Word = u32;

/// A record's words after its descriptor, as `__hsm_log_record` takes them.
type RecordValues = [Word; 2];

/// Uno's debug-log policy: the build's limits (see "The build's limits" in
/// the crate docs), and the platform's `__hsm_log_record` sink.
pub struct UnoLogPolicy;

impl HsmLogPolicy for UnoLogPolicy {
    type Word = Word;
    const RECORDS: bool = HsmBuildLogPolicy::RECORDS;
    const MAX_VALUES: usize = HsmBuildLogPolicy::MAX_VALUES;
    const VALUE_BITS: u32 = HsmBuildLogPolicy::VALUE_BITS;
    const PLACEHOLDERS: &'static [&'static str] = HsmBuildLogPolicy::PLACEHOLDERS;

    /// Passes one record to the platform. The token's address is the
    /// record's descriptor, and a value that the call doesn't pass is 0.
    /// The build's checks and Uno's value conversions keep each value of a
    /// log macro call within a record word. Code that replaces the macros'
    /// hidden helpers can pass any word.
    #[inline(always)]
    #[allow(unsafe_code)]
    fn record(token: *const u8, values: &[u64]) {
        let word = |index: usize| values.get(index).map_or(0, |value| *value as Word);
        let [arg1, arg2]: RecordValues = [word(0), word(1)];
        // SAFETY: the platform that turns on debug-log output defines
        // `__hsm_log_record` with this signature.
        unsafe { __hsm_log_record(token.addr() as Word, arg1, arg2) }
    }
}

/// The sink of the build's log policy, which the facade's macros use: stores
/// one record through [`UnoLogPolicy`]. See "Other code" in the crate docs.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub fn __hsm_log_words(token: usize, words: &[u64]) {
    <UnoLogPolicy as HsmLogPolicy>::record(core::ptr::without_provenance(token), words);
}

// The definition and the declaration in `tsra_fw_hsm_core_tracing_contract`
// must both have this type.
const _: fn(usize, &[u64]) = __hsm_log_words;
const _: unsafe fn(usize, &[u64]) = tsra_fw_hsm_core_tracing_contract::__hsm_log_words;

const _: () = assert!(
    HsmBuildLogPolicy::RECORDS,
    "the Uno build must select its log policy: set TSRA_LOG_* in its .cargo/config.toml"
);

const _: () = assert!(
    !HsmBuildLogPolicy::RECORDS
        || HsmBuildLogPolicy::MAX_VALUES == size_of::<RecordValues>() / size_of::<Word>(),
    "TSRA_LOG_MAX_VALUES isn't the number of values that a Uno record holds"
);

const _: () = assert!(
    !HsmBuildLogPolicy::RECORDS || HsmBuildLogPolicy::VALUE_BITS == Word::BITS,
    "TSRA_LOG_VALUE_BITS isn't the width of a Uno record word"
);

const _: () = assert!(
    !HsmBuildLogPolicy::RECORDS
        || (within(HsmBuildLogPolicy::PLACEHOLDERS, DECODER_PLACEHOLDERS)
            && within(DECODER_PLACEHOLDERS, HsmBuildLogPolicy::PLACEHOLDERS)),
    "TSRA_LOG_PLACEHOLDERS isn't the placeholders that Uno's decoder renders"
);

/// Whether each of `a` is in `b`.
const fn within(a: &[&str], b: &[&str]) -> bool {
    let mut i = 0;
    while i < a.len() {
        let mut found = false;
        let mut j = 0;
        while j < b.len() {
            found |= same(a[i].as_bytes(), b[j].as_bytes());
            j += 1;
        }
        if !found {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether two byte strings are equal.
const fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// One of Uno's value types: its conversion to a record word, and the check
/// that the type isn't wider than a record word.
macro_rules! uno_value {
    ($(#[$cfg:meta])* $ty:ty, $doc:literal, $value:ident => $word:expr) => {
        $(#[$cfg])*
        #[doc = $doc]
        impl HsmLogValue<$ty> for UnoLogPolicy {
            #[inline(always)]
            fn word($value: &$ty) -> Word {
                $word
            }
        }

        $(#[$cfg])*
        const _: () = assert!(
            <$ty as Value>::BITS <= Word::BITS,
            concat!("`", stringify!($ty), "` is wider than a Uno record word")
        );
    };
}

uno_value!(u32, "A `u32` value.", value => *value);
uno_value!(u16, "A `u16` value.", value => Word::from(*value));
uno_value!(u8, "A `u8` value.", value => Word::from(*value));
uno_value!(bool, "A `bool` value: 1 or 0.", value => Word::from(*value));
uno_value!(
    #[cfg(target_pointer_width = "32")]
    usize,
    "A `usize` value, on a 32-bit target.",
    value => *value as Word
);

/// A reference to a value.
impl<T> HsmLogValue<&T> for UnoLogPolicy
where
    UnoLogPolicy: HsmLogValue<T>,
{
    #[inline(always)]
    fn word(value: &&T) -> Word {
        <UnoLogPolicy as HsmLogValue<T>>::word(*value)
    }
}

/// `info!` for Uno code: the facade's `info!`, held to [`UnoLogPolicy`] in
/// the strict mode. See the crate docs.
#[macro_export]
macro_rules! info {
    ($($t:tt)*) => {
        $crate::__strict_info!($crate::UnoLogPolicy; $($t)*)
    };
}

/// `warn!` for Uno code: the facade's `warn!`, held to [`UnoLogPolicy`] in
/// the strict mode. See the crate docs.
#[macro_export]
macro_rules! warn {
    ($($t:tt)*) => {
        $crate::__strict_warn!($crate::UnoLogPolicy; $($t)*)
    };
}

/// `error!` for Uno code: the facade's `error!`, held to [`UnoLogPolicy`] in
/// the strict mode. The code comes after the value: it's `arg1` when the
/// call has no value, and `arg2` when it has one. See the crate docs.
#[macro_export]
macro_rules! error {
    ($($t:tt)*) => {
        $crate::__strict_error!($crate::UnoLogPolicy; $($t)*)
    };
}
