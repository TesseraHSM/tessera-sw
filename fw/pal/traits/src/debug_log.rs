// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Debug-log policy: which `error!`, `warn!`, and `info!` calls a platform
//! records, and how it stores a record.
//!
//! The tracing facade's `error!`, `warn!`, and `info!` use the policy that
//! the build selects, [`HsmBuildLogPolicy`], so a call needs no platform type
//! or parameter. A platform selects its policy in the `[env]` table of its
//! build's `.cargo/config.toml`. Cargo passes the table to every crate that
//! the build compiles, dependencies included:
//!
//! - `TSRA_LOG_MAX_VALUES`: the most values that one record holds, an
//!   `error!` call's code included, as a decimal number.
//! - `TSRA_LOG_VALUE_BITS`: the widest value, in bits, that a record holds,
//!   as a decimal number from 1 to 64.
//! - `TSRA_LOG_PLACEHOLDERS`: the placeholders that a message may hold, such
//!   as `{}` and `{:x}`, separated by spaces.
//!
//! Set all three, each with `force = true` so that the shell's environment
//! can't change it, or none: a build that sets none keeps no records, and the
//! facade stops it if it's a bare-metal build with the `debug-log` feature. The
//! platform also defines the policy's sink once, and the linker connects each
//! call that records to it. The sink gets the token's address, and the call's
//! values in order:
//!
//! ```ignore
//! #[unsafe(no_mangle)]
//! pub fn __hsm_log_words(token: usize, words: &[u64])
//! ```
//!
//! A platform's own log macros can pass a policy type of their own instead,
//! one that also names its value types ([`HsmLogValue`]), and that can take
//! its limits from [`HsmBuildLogPolicy`].

/// A platform's debug-log policy: which calls fit a record, and the sink
/// that stores one.
///
/// With the tracing facade's `debug-log` feature on a bare-metal target, the
/// facade's debug-log frontend checks each `error!`, `warn!`, and `info!`
/// call against a policy, and then records or drops the call. The frontend
/// fixes a call's shape: a literal target, a literal message, and its
/// values, with an `error!` call's code after them. The policy sets how many
/// values a call may pass, how wide each may be, and which placeholders a
/// message may hold, and stores each record.
///
/// Each call that records passes a token: the address of an undefined
/// symbol, `__tsra_log:<crate>:<kind>:<target>:<message>`, which the
/// platform's linker script defines.
pub trait HsmLogPolicy {
    /// One record word: the type that [`HsmLogValue::word`] returns. A
    /// platform whose record words are narrower than `u64` names its own
    /// type, so that a value conversion for its policy can't return a wider
    /// word. The debug-log frontend's strict mode, which a platform's own
    /// macros use, requires a word no wider than
    /// [`VALUE_BITS`](Self::VALUE_BITS).
    type Word: Copy + Into<u64>;

    /// Whether the platform keeps records. If `false`, the debug-log
    /// frontend's lenient mode drops every call, and its strict mode, which a
    /// platform's own macros use, fails to compile.
    const RECORDS: bool;

    /// The most values that one record holds, an `error!` call's code
    /// included.
    const MAX_VALUES: usize;

    /// The widest value, in bits, that a record holds.
    const VALUE_BITS: u32;

    /// The placeholders that a message may hold, each without its braces:
    /// `""` for `{}`, `":x"` for `{:x}`, and so on.
    const PLACEHOLDERS: &'static [&'static str];

    /// Stores one record: the call's token, then its values in order, with
    /// an `error!` call's code last. Each value fits in
    /// [`VALUE_BITS`](Self::VALUE_BITS), and a call passes at most
    /// [`MAX_VALUES`](Self::MAX_VALUES).
    fn record(token: *const u8, values: &[u64]);
}

/// A value type that a platform's debug-log policy takes from the platform's
/// own code.
///
/// A platform's own log macros hold each call to the platform's policy, in
/// the debug-log frontend's strict mode: each value, and an `error!` call's
/// code, must be of a type `T` for which the policy implements this trait,
/// or the call fails to compile. [`word`](Self::word) converts the value to
/// the policy's record word, [`Word`](HsmLogPolicy::Word).
#[diagnostic::on_unimplemented(
    message = "`{T}` can't be a log value with debug-log output",
    note = "with debug-log output, a platform's own log call passes only values of the types that its log policy, `{Self}`, takes"
)]
pub trait HsmLogValue<T>: HsmLogPolicy {
    /// The value's record word.
    fn word(value: &T) -> Self::Word;
}

/// The debug-log policy that the build selects: its limits come from the
/// build's `TSRA_LOG_*` variables, and its sink is the platform's
/// `__hsm_log_words`. See the module docs.
pub struct HsmBuildLogPolicy;

impl HsmLogPolicy for HsmBuildLogPolicy {
    type Word = u64;
    const RECORDS: bool = build::RECORDS;
    const MAX_VALUES: usize = build::MAX_VALUES;
    const VALUE_BITS: u32 = build::VALUE_BITS;
    const PLACEHOLDERS: &'static [&'static str] = &build::PLACEHOLDERS;

    #[inline(always)]
    #[allow(unsafe_code)]
    fn record(token: *const u8, values: &[u64]) {
        // SAFETY: a build that selects a policy links a platform that defines
        // `__hsm_log_words` with this signature.
        unsafe { __hsm_log_words(token.addr(), values) }
    }
}

#[allow(unsafe_code)]
unsafe extern "Rust" {
    /// The sink of the build's policy, which the platform defines. See the
    /// module docs. It's public so that the platform can check that its
    /// definition has this type.
    #[doc(hidden)]
    pub fn __hsm_log_words(token: usize, words: &[u64]);
}

/// The build's `TSRA_LOG_*` variables, read when this crate compiles.
mod build {
    const MAX_VALUES_TEXT: Option<&str> = option_env!("TSRA_LOG_MAX_VALUES");
    const VALUE_BITS_TEXT: Option<&str> = option_env!("TSRA_LOG_VALUE_BITS");
    const PLACEHOLDERS_TEXT: Option<&'static str> = option_env!("TSRA_LOG_PLACEHOLDERS");

    /// Whether the build selects a policy, by setting all three variables.
    pub(super) const RECORDS: bool = match (MAX_VALUES_TEXT, VALUE_BITS_TEXT, PLACEHOLDERS_TEXT) {
        (Some(_), Some(_), Some(_)) => true,
        (None, None, None) => false,
        _ => panic!(
            "set TSRA_LOG_MAX_VALUES, TSRA_LOG_VALUE_BITS, and TSRA_LOG_PLACEHOLDERS together, or none of them"
        ),
    };

    pub(super) const MAX_VALUES: usize = match MAX_VALUES_TEXT {
        None => 0,
        Some(text) => match number(text) {
            Some(value) => value,
            None => panic!("TSRA_LOG_MAX_VALUES must be a decimal number"),
        },
    };

    pub(super) const VALUE_BITS: u32 = match VALUE_BITS_TEXT {
        None => 0,
        Some(text) => match number(text) {
            Some(value @ 1..=64) => value as u32,
            _ => panic!("TSRA_LOG_VALUE_BITS must be a decimal number from 1 to 64"),
        },
    };

    const COUNT: usize = match PLACEHOLDERS_TEXT {
        None => 0,
        Some(text) => count(text),
    };

    pub(super) const PLACEHOLDERS: [&str; COUNT] = match PLACEHOLDERS_TEXT {
        None => [""; COUNT],
        Some(text) => specs(text),
    };

    /// A decimal number, or `None`.
    const fn number(text: &str) -> Option<usize> {
        let bytes = text.as_bytes();
        if bytes.is_empty() {
            return None;
        }
        let mut value: usize = 0;
        let mut i = 0;
        while i < bytes.len() {
            if !bytes[i].is_ascii_digit() {
                return None;
            }
            value = match value.checked_mul(10) {
                Some(tens) => match tens.checked_add((bytes[i] - b'0') as usize) {
                    Some(sum) => sum,
                    None => return None,
                },
                None => return None,
            };
            i += 1;
        }
        Some(value)
    }

    /// The number of placeholders in a list.
    const fn count(text: &str) -> usize {
        let bytes = text.as_bytes();
        let mut count = 0;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Each placeholder in a list, without its braces.
    const fn specs<const N: usize>(text: &'static str) -> [&'static str; N] {
        let bytes = text.as_bytes();
        let mut specs = [""; N];
        let mut n = 0;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b' ' {
                i += 1;
                continue;
            }
            assert!(
                bytes[i] == b'{',
                "TSRA_LOG_PLACEHOLDERS must list placeholders, such as {{}} and {{:x}}, separated by spaces"
            );
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'}' {
                assert!(
                    bytes[end] != b'{' && bytes[end] != b' ',
                    "TSRA_LOG_PLACEHOLDERS must list placeholders, such as {{}} and {{:x}}, separated by spaces"
                );
                end += 1;
            }
            assert!(
                end < bytes.len(),
                "TSRA_LOG_PLACEHOLDERS must list placeholders, such as {{}} and {{:x}}, separated by spaces"
            );
            let (head, _) = bytes.split_at(end);
            let (_, spec) = head.split_at(start);
            specs[n] = match core::str::from_utf8(spec) {
                Ok(spec) => spec,
                Err(_) => panic!("TSRA_LOG_PLACEHOLDERS must be ASCII"),
            };
            n += 1;
            i = end + 1;
        }
        specs
    }
}

/// The debug-log policy of a platform without debug-log records: the
/// debug-log frontend's lenient mode drops every call, and its strict mode
/// fails to compile.
pub struct HsmTextOnlyLog;

impl HsmLogPolicy for HsmTextOnlyLog {
    type Word = u64;
    const RECORDS: bool = false;
    const MAX_VALUES: usize = 0;
    const VALUE_BITS: u32 = 0;
    const PLACEHOLDERS: &'static [&'static str] = &[];

    fn record(_token: *const u8, _values: &[u64]) {}
}
