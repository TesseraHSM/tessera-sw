// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The debug-log frontend, which the facade's `error!`, `warn!`, and `info!`
//! reach with `debug-log` on a bare-metal target.
//!
//! A call records when its shape, target, message, and values fit the
//! platform's log policy ([`HsmLogPolicy`]); otherwise it drops. The
//! `__dl_info!`, `__dl_warn!`, and `__dl_error!` macros take a mode and a
//! policy before the call:
//!
//! - `[lenient] <policy>;`: a call that doesn't fit drops. Where the compiler
//!   generates code for it, it leaves a note in the `.tsra_log_drops`
//!   section, which isn't loaded: the crate, the file and line, and the
//!   reason (`form`, `named`, `shape`, `error_shape`, `value`, or `code`),
//!   separated by tabs. The facade's own macros use this mode, with the
//!   build's policy ([`HsmBuildLogPolicy`]).
//! - `[strict] <policy>;`: a call that doesn't fit fails to compile, and
//!   each call leaves a marker in the `.tsra_log_sites` section, which isn't
//!   loaded: the call's crate, target, message, file, and line. The policy
//!   must keep records, its record word must be no wider than its
//!   `VALUE_BITS`, and its [`HsmLogValue`] implementations are the types that
//!   a value and an `error!` call's code may have; each converts a value to
//!   its word. A call in this mode never drops. A platform's own
//!   macros use this mode, through the facade's `__strict_*` macros, with a
//!   policy type that has no generic parameter.
//!
//! A call has a literal target, a literal message, and then its values; an
//! `error!` call has an error between the target and the message, and the
//! error's `.0` field is its code, which comes after the values. The policy
//! sets how many values a call may pass, how wide each may be, and which
//! placeholders a message may hold. A call that records passes the policy the
//! address of its token, `__tsra_log:<crate>:<kind>:<target>:<message>`,
//! where `<crate>` is the calling package and `<kind>` is `E+` for an error
//! with a code, `W` for a warning, or `I` for info, and then its values in
//! order, the code last. The platform's linker script defines each token.
//!
//! In both modes, a value's fit comes from its type alone, and a call that
//! records evaluates each value once. Without text output, a call dropped
//! for its shape, number of values, target, message, or placeholders
//! evaluates none of its values, and a call dropped for a value's or the
//! code's type evaluates each value once. An untyped integer literal, such as
//! `5`, has the type `i32`, so it doesn't fit. A value whose type is a
//! generic parameter of the calling function can fit only where the function
//! requires [`Value`] for that type, in the lenient mode, or the policy's
//! [`HsmLogValue`] for it, in the strict mode. A NUL character (`\0`) in a
//! target or message stops the build, because the compiler rejects it in a
//! token's name.
//!
//! In the `@text` form, such as `__dl_info!([lenient] P; @text(hook, b'I');
//! "iic", "depth={}", depth)`, a call records or drops as above, and then
//! passes the level, the target, and the formatted message to `hook`. An
//! `error!` call's message ends with ` [err:<code>]`, with the code as eight
//! hex digits. The call evaluates each value, and then the error, once for
//! both outputs, whether it records or drops.

pub use tsra_fw_hsm_pal_traits::HsmBuildLogPolicy;
pub use tsra_fw_hsm_pal_traits::HsmLogPolicy;
pub use tsra_fw_hsm_pal_traits::HsmLogValue;

mod sealed {
    /// Seals [`Value`](super::Value).
    pub trait Sealed {}

    impl Sealed for u8 {}
    impl Sealed for u16 {}
    impl Sealed for u32 {}
    impl Sealed for u64 {}
    impl Sealed for usize {}
    impl Sealed for bool {}
    impl<T: Sealed> Sealed for &T {}
}

/// A value that a record can carry, if the policy takes its width. Only this
/// module's types implement it, so no value is wider than its `BITS`.
pub trait Value: Copy + sealed::Sealed {
    /// The value's width in bits.
    const BITS: u32;

    /// The value, zero-extended to 64 bits.
    fn to_u64(self) -> u64;
}

impl Value for u8 {
    const BITS: u32 = 8;

    #[inline(always)]
    fn to_u64(self) -> u64 {
        u64::from(self)
    }
}

impl Value for u16 {
    const BITS: u32 = 16;

    #[inline(always)]
    fn to_u64(self) -> u64 {
        u64::from(self)
    }
}

impl Value for u32 {
    const BITS: u32 = 32;

    #[inline(always)]
    fn to_u64(self) -> u64 {
        u64::from(self)
    }
}

impl Value for u64 {
    const BITS: u32 = 64;

    #[inline(always)]
    fn to_u64(self) -> u64 {
        self
    }
}

impl Value for usize {
    const BITS: u32 = usize::BITS;

    #[inline(always)]
    fn to_u64(self) -> u64 {
        self as u64
    }
}

impl Value for bool {
    const BITS: u32 = 1;

    #[inline(always)]
    fn to_u64(self) -> u64 {
        u64::from(self)
    }
}

impl<T: Value> Value for &T {
    const BITS: u32 = T::BITS;

    #[inline(always)]
    fn to_u64(self) -> u64 {
        (*self).to_u64()
    }
}

/// A value's type, without the value.
pub struct Sel<T: ?Sized>(core::marker::PhantomData<T>);

/// The selector for a value's type.
#[inline(always)]
pub fn sel_of<T: ?Sized>(_: &T) -> Sel<T> {
    Sel(core::marker::PhantomData)
}

/// Picked when the type is a [`Value`].
pub trait SelValue {
    /// The value's width in bits.
    fn __tsra_bits(&self) -> u32;
}

impl<T: Value> SelValue for Sel<T> {
    #[inline(always)]
    fn __tsra_bits(&self) -> u32 {
        T::BITS
    }
}

/// An untyped integer literal falls back to `i32`, which no record holds.
impl SelValue for Sel<i32> {
    #[inline(always)]
    fn __tsra_bits(&self) -> u32 {
        0
    }
}

/// Picked, through one more reference, for any other type.
pub trait SelFallback {
    /// 0: no record holds the value.
    fn __tsra_bits(&self) -> u32;
}

impl<T: ?Sized> SelFallback for &Sel<T> {
    #[inline(always)]
    fn __tsra_bits(&self) -> u32 {
        0
    }
}

/// Holds a value on the recording path.
pub struct Probe<'a, T: ?Sized>(pub &'a T);

/// Converts a [`Value`].
pub trait ViaValue {
    /// The value, zero-extended to 64 bits.
    fn __tsra_value(&self) -> u64;
}

impl<T: Value> ViaValue for Probe<'_, T> {
    #[inline(always)]
    fn __tsra_value(&self) -> u64 {
        (*self.0).to_u64()
    }
}

/// Type-checks the recording path for an untyped integer literal; never
/// runs.
impl ViaValue for Probe<'_, i32> {
    #[inline(always)]
    fn __tsra_value(&self) -> u64 {
        0
    }
}

/// Type-checks the recording path for any other type; never runs.
pub trait ViaFallback {
    /// 0.
    fn __tsra_value(&self) -> u64;
}

impl<T: ?Sized> ViaFallback for &Probe<'_, T> {
    #[inline(always)]
    fn __tsra_value(&self) -> u64 {
        0
    }
}

/// Whether a value of `bits` bits fits `P`'s records. A type that isn't a
/// [`Value`] has 0 bits.
#[inline(always)]
pub const fn fits<P: HsmLogPolicy>(bits: u32) -> bool {
    bits != 0 && bits <= P::VALUE_BITS
}

/// A call's record words, in order, the error code last. One function, so
/// that macro-expanded source shows each call's words in one place.
#[inline(always)]
pub fn words<const N: usize>(words: [u64; N]) -> [u64; N] {
    words
}

/// Passes one record to `P`: the token, then the call's words.
#[inline(always)]
pub fn record<P: HsmLogPolicy>(token: *const u8, words: &[u64]) {
    P::record(token, words);
}

/// A value's word in the strict mode, from `P`'s [`HsmLogValue`]
/// implementation for its type, widened from `P`'s record word. A type that
/// `P` doesn't take fails to compile.
#[inline(always)]
pub fn strict_word<P: HsmLogValue<T>, T>(value: &T) -> u64 {
    P::word(value).into()
}

// The Uno platform's host tools check its message map against copies of
// `target_ok`, `message_ok`, and `placeholders` (`Key::check` in
// `fw/plat/uno/crates/log_map`), so a rule that changes here must change
// there too.

/// Whether a target matches `[a-z0-9_]+`.
pub const fn target_ok(target: &str) -> bool {
    let bytes = target.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether a message can be part of a symbol name in a linker script and
/// be read back from a link error: it isn't empty, doesn't end with a
/// space, and holds no `"`, `\`, or control character.
pub const fn message_ok(message: &str) -> bool {
    let bytes = message.as_bytes();
    if bytes.is_empty() || bytes[bytes.len() - 1] == b' ' {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b'"' || byte == b'\\' || byte.is_ascii_control() {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `bytes[start..end]` is one of `P`'s placeholders.
const fn spec_ok<P: HsmLogPolicy>(bytes: &[u8], start: usize, end: usize) -> bool {
    let specs = P::PLACEHOLDERS;
    let mut s = 0;
    while s < specs.len() {
        let spec = specs[s].as_bytes();
        if spec.len() == end - start {
            let mut j = 0;
            while j < spec.len() && bytes[start + j] == spec[j] {
                j += 1;
            }
            if j == spec.len() {
                return true;
            }
        }
        s += 1;
    }
    false
}

/// The number of placeholders in a message, or `usize::MAX` if a brace
/// isn't paired or a placeholder isn't one of `P`'s. `{{` and `}}` are
/// literal braces.
pub const fn placeholders<P: HsmLogPolicy>(message: &str) -> usize {
    let bytes = message.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        let doubled = i + 1 < bytes.len() && bytes[i + 1] == byte;
        if (byte == b'{' || byte == b'}') && doubled {
            i += 2;
        } else if byte == b'{' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'}' {
                end += 1;
            }
            if end == bytes.len() || !spec_ok::<P>(bytes, start, end) {
                return usize::MAX;
            }
            count += 1;
            i = end + 1;
        } else if byte == b'}' {
            return usize::MAX;
        } else {
            i += 1;
        }
    }
    count
}

/// Whether `P`'s records hold a call's `count` values and `code` error codes
/// (0 or 1).
pub const fn values_ok<P: HsmLogPolicy>(count: usize, code: usize) -> bool {
    count + code <= P::MAX_VALUES
}

/// Whether a call with `count` values fits `P`'s records, apart from the
/// number and types of its values: `P` keeps records, and the target, the
/// message, and its placeholders fit.
pub const fn form_ok<P: HsmLogPolicy>(target: &str, message: &str, count: usize) -> bool {
    P::RECORDS && target_ok(target) && message_ok(message) && placeholders::<P>(message) == count
}

/// Copies text into a byte array, for a marker.
pub const fn site<const N: usize>(text: &str) -> [u8; N] {
    let bytes = text.as_bytes();
    let mut out = [0; N];
    let mut i = 0;
    while i < N && i < bytes.len() {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

/// `info!` with debug-log output: records the call, or drops it. In the
/// `@text` form, it also prints the call. See the module docs.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_info {
    ($mode:tt $p:ty; @text($emit:path, $level:literal); $($call:tt)*) => {
        $crate::__dl_vw!($mode $p; "I", "info", ($emit, $level); $($call)*)
    };
    ($mode:tt $p:ty; $($call:tt)*) => {
        $crate::__dl_vw!($mode $p; "I", "info", (); $($call)*)
    };
}

/// `warn!` with debug-log output: records the call, or drops it. In the
/// `@text` form, it also prints the call. See the module docs.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_warn {
    ($mode:tt $p:ty; @text($emit:path, $level:literal); $($call:tt)*) => {
        $crate::__dl_vw!($mode $p; "W", "warn", ($emit, $level); $($call)*)
    };
    ($mode:tt $p:ty; $($call:tt)*) => {
        $crate::__dl_vw!($mode $p; "W", "warn", (); $($call)*)
    };
}

/// `error!` with debug-log output: records the call, or drops it. The code
/// comes after the values. In the `@text` form, it also prints the call. See
/// the module docs.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_error {
    ($mode:tt $p:ty; @text($emit:path, $level:literal); $($call:tt)*) => {
        $crate::__dl_e!($mode $p; ($emit, $level); $($call)*)
    };
    ($mode:tt $p:ty; $($call:tt)*) => {
        $crate::__dl_e!($mode $p; (); $($call)*)
    };
}

/// An `info!` or `warn!` call: with a literal target and message, looks for
/// a named argument; otherwise, the call's shape doesn't fit.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_vw {
    ($mode:tt $p:ty; $kind:literal, $name:literal, ($($text:tt)*); $tgt:literal, $msg:literal $(, $($args:tt)*)?) => {
        $crate::__dl_scan!(
            __dl_vw_args { $mode $p; $kind, $name, ($($text)*); $tgt, $msg; $($($args)*)? };
            $($($args)*)?
        )
    };
    ($mode:tt $p:ty; $kind:literal, $name:literal, (); $($call:tt)*) => {
        $crate::__dl_drop!(
            $mode shape;
            "with debug-log output, `", $name, "!` takes a literal target and a literal message"
        )
    };
    ($mode:tt $p:ty; $kind:literal, $name:literal, ($emit:path, $level:literal); $tgt:expr, $($t:tt)*) => {{
        $crate::__dl_drop!(
            $mode shape;
            "with debug-log output, `", $name, "!` takes a literal target and a literal message"
        );
        $crate::__dl_print!($emit, $level, $tgt, ::core::format_args!($($t)*));
    }};
}

/// An `error!` call: with a literal target, an error, and a literal message,
/// looks for a named argument; otherwise, the call's shape doesn't fit.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_e {
    ($mode:tt $p:ty; ($($text:tt)*); $tgt:literal, $err:expr, $msg:literal $(, $($args:tt)*)?) => {
        $crate::__dl_scan!(
            __dl_e_args { $mode $p; ($($text)*); $tgt, $err, $msg; $($($args)*)? };
            $($($args)*)?
        )
    };
    ($mode:tt $p:ty; (); $($call:tt)*) => {
        $crate::__dl_drop!(
            $mode error_shape;
            "with debug-log output, `error!` takes a literal target, an error code, and a literal message"
        )
    };
    ($mode:tt $p:ty; ($emit:path, $level:literal); $tgt:expr, $err:expr, $($t:tt)*) => {{
        $crate::__dl_drop!(
            $mode error_shape;
            "with debug-log output, `error!` takes a literal target, an error code, and a literal message"
        );
        $crate::__dl_print!(
            $emit, $level, $tgt,
            ::core::format_args!("{} [err:{:08x}]", ::core::format_args!($($t)*), $err.0)
        );
    }};
    ($mode:tt $p:ty; ($emit:path, $level:literal); $tgt:expr, $($t:tt)*) => {{
        $crate::__dl_drop!(
            $mode error_shape;
            "with debug-log output, `error!` takes a literal target, an error code, and a literal message"
        );
        $crate::__dl_print!($emit, $level, $tgt, ::core::format_args!($($t)*));
    }};
}

/// Looks for a named argument (`name = value`) among a call's arguments,
/// without evaluating any, and continues with `$cb!(@named ...)` or
/// `$cb!(@positional ...)`.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_scan {
    ($cb:ident { $($ctx:tt)* }; $n:ident = $($rest:tt)*) => {
        $crate::$cb!(@named $($ctx)*)
    };
    ($cb:ident { $($ctx:tt)* }; $a:expr, $($rest:tt)*) => {
        $crate::__dl_scan!($cb { $($ctx)* }; $($rest)*)
    };
    ($cb:ident { $($ctx:tt)* }; $($a:expr)?) => {
        $crate::$cb!(@positional $($ctx)*)
    };
}

/// An `info!` or `warn!` call with a literal target and message, after the
/// scan for a named argument.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_vw_args {
    (@named $mode:tt $p:ty; $kind:literal, $name:literal, (); $tgt:literal, $msg:literal; $($args:tt)*) => {
        $crate::__dl_named!($mode)
    };
    (@named $mode:tt $p:ty; $kind:literal, $name:literal, ($emit:path, $level:literal); $tgt:literal, $msg:literal; $($args:tt)*) => {{
        $crate::__dl_named!($mode);
        $crate::__dl_print!($emit, $level, $tgt, ::core::format_args!($msg, $($args)*));
    }};
    // Without text output: checks the call, and then evaluates its values.
    (@positional $mode:tt $p:ty; $kind:literal, $name:literal, (); $tgt:literal, $msg:literal; $($a:expr),* $(,)?) => {
        $crate::__dl_rec!($mode $p; shape, $tgt, $msg, $crate::__dl_count!($($a),*), 0; {
            $crate::__dl_bind!(__dl_vw_done { $mode $p; $kind, $tgt, $msg; () } [] $($a),*)
        })
    };
    // With text output: evaluates the values, and then records or drops the
    // call, and prints it.
    (@positional $mode:tt $p:ty; $kind:literal, $name:literal, ($emit:path, $level:literal); $tgt:literal, $msg:literal; $($a:expr),* $(,)?) => {
        $crate::__dl_bind!(__dl_vw_done { $mode $p; $kind, $tgt, $msg; ($emit, $level) } [] $($a),*)
    };
}

/// An `info!` or `warn!` call, once each of its values is bound.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_vw_done {
    (@bound { $mode:tt $p:ty; $kind:literal, $tgt:literal, $msg:literal; () } [$($b:ident)*]) => {
        $crate::__dl_values!($mode $p; $kind, $tgt, $msg; [$($b)*])
    };
    (@bound { $mode:tt $p:ty; $kind:literal, $tgt:literal, $msg:literal; ($emit:path, $level:literal) } [$($b:ident)*]) => {{
        $crate::__dl_rec!($mode $p; shape, $tgt, $msg, $crate::__dl_count!($($b),*), 0; {
            $crate::__dl_values!($mode $p; $kind, $tgt, $msg; [$($b)*])
        });
        $crate::__dl_print!($emit, $level, $tgt, ::core::format_args!($msg, $(*$b),*));
    }};
}

/// An `error!` call with a literal target and message, after the scan for a
/// named argument.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_e_args {
    (@named $mode:tt $p:ty; (); $tgt:literal, $err:expr, $msg:literal; $($args:tt)*) => {
        $crate::__dl_named!($mode)
    };
    (@named $mode:tt $p:ty; ($emit:path, $level:literal); $tgt:literal, $err:expr, $msg:literal; $($args:tt)*) => {{
        $crate::__dl_named!($mode);
        $crate::__dl_print!(
            $emit, $level, $tgt,
            ::core::format_args!("{} [err:{:08x}]", ::core::format_args!($msg, $($args)*), $err.0)
        );
    }};
    // Without text output: checks the call, and then evaluates its values
    // and its code.
    (@positional $mode:tt $p:ty; (); $tgt:literal, $err:expr, $msg:literal; $($a:expr),* $(,)?) => {
        $crate::__dl_rec!($mode $p; error_shape, $tgt, $msg, $crate::__dl_count!($($a),*), 1; {
            $crate::__dl_bind!(__dl_e_done { $mode $p; $tgt, $msg; (); $err } [] $($a),*)
        })
    };
    // With text output: evaluates the values and then the error, records or
    // drops the call, and prints it.
    (@positional $mode:tt $p:ty; ($emit:path, $level:literal); $tgt:literal, $err:expr, $msg:literal; $($a:expr),* $(,)?) => {
        $crate::__dl_bind!(__dl_e_done { $mode $p; $tgt, $msg; ($emit, $level); $err } [] $($a),*)
    };
}

/// An `error!` call, once each of its values is bound.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_e_done {
    (@bound { $mode:tt $p:ty; $tgt:literal, $msg:literal; (); $err:expr } [$($b:ident)*]) => {
        $crate::__dl_values!($mode $p; "E+", $tgt, $msg; [$($b)*] $err)
    };
    (@bound { $mode:tt $p:ty; $tgt:literal, $msg:literal; ($emit:path, $level:literal); $err:expr } [$($b:ident)*]) => {{
        let __text_err = &$err;
        $crate::__dl_rec!($mode $p; error_shape, $tgt, $msg, $crate::__dl_count!($($b),*), 1; {
            $crate::__dl_values!($mode $p; "E+", $tgt, $msg; [$($b)*] *__text_err)
        });
        $crate::__dl_print!(
            $emit, $level, $tgt,
            ::core::format_args!("{} [err:{:08x}]", ::core::format_args!($msg, $(*$b),*), __text_err.0)
        );
    }};
}

/// Binds a reference to each value, in order, as `format_args!` borrows it,
/// and continues with `$cb!(@bound ...)` and the bindings. Each step's
/// binding is its own variable.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_bind {
    ($cb:ident { $($ctx:tt)* } [$($b:ident)*] $a:expr $(, $($rest:tt)*)?) => {{
        let __v = &$a;
        $crate::__dl_bind!($cb { $($ctx)* } [$($b)* __v] $($($rest)*)?)
    }};
    ($cb:ident { $($ctx:tt)* } [$($b:ident)*]) => {
        $crate::$cb!(@bound { $($ctx)* } [$($b)*])
    };
}

/// The number of a call's values, without evaluating any.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_count {
    ($($a:expr),*) => {
        <[&str]>::len(&[$(::core::stringify!($a)),*])
    };
}

/// Checks a call's number of values and its form, and runs `$body` if both
/// fit; otherwise, drops the call.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_rec {
    ($mode:tt $p:ty; $shape:ident, $tgt:literal, $msg:literal, $count:expr, $code:literal; $body:block) => {{
        let (__fits_values, __fits_form): (bool, bool) =
            $crate::__dl_head!($mode $p; $tgt, $msg, $count, $code);
        if !__fits_values {
            $crate::__dl_drop_note!($shape);
        } else if !__fits_form {
            $crate::__dl_drop_note!(form);
        } else $body
    }};
}

/// Whether a call's number of values, and its form, fit the policy. In the
/// strict mode, a call that doesn't fit fails to compile, and the call leaves
/// its marker.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_head {
    ([lenient] $p:ty; $tgt:literal, $msg:literal, $count:expr, $code:literal) => {
        (
            const { $crate::__dl::values_ok::<$p>($count, $code) },
            const { $crate::__dl::form_ok::<$p>($tgt, $msg, $count) },
        )
    };
    ([strict] $p:ty; $tgt:literal, $msg:literal, $count:expr, $code:literal) => {{
        const _: () = ::core::assert!(
            <$p as $crate::__dl::HsmLogPolicy>::RECORDS,
            "with debug-log output, a platform's own log call needs a log policy that keeps records"
        );
        const _: () = ::core::assert!(
            ::core::mem::size_of::<<$p as $crate::__dl::HsmLogPolicy>::Word>() * 8
                <= <$p as $crate::__dl::HsmLogPolicy>::VALUE_BITS as usize,
            "with debug-log output, a platform's own log policy needs a record word no wider than its VALUE_BITS"
        );
        const _: () = ::core::assert!(
            $crate::__dl::values_ok::<$p>($count, $code),
            "with debug-log output, a log call passes more values than the platform's log policy takes"
        );
        const _: () = ::core::assert!(
            $crate::__dl::target_ok($tgt),
            "with debug-log output, a log target must match [a-z0-9_]+"
        );
        const _: () = ::core::assert!(
            $crate::__dl::message_ok($msg),
            "with debug-log output, a log message can't be empty, end with a space, or hold a double quote, a backslash, or a control character"
        );
        const _: () = ::core::assert!(
            $crate::__dl::placeholders::<$p>($msg) == $count,
            "with debug-log output, a log message needs one placeholder per value, each one of the forms that the platform's log policy takes"
        );
        const __SITE: &str = ::core::concat!(
            ::core::env!("CARGO_PKG_NAME"),
            "\t",
            $tgt,
            "\t",
            $msg,
            "\t",
            ::core::file!(),
            ":",
            ::core::line!(),
            "\0"
        );
        #[allow(unsafe_code)]
        #[used]
        #[unsafe(link_section = ".tsra_log_sites")]
        static __SITE_MARK: [u8; __SITE.len()] = $crate::__dl::site(__SITE);
        (
            const { $crate::__dl::values_ok::<$p>($count, $code) },
            const { $crate::__dl::form_ok::<$p>($tgt, $msg, $count) },
        )
    }};
}

/// Checks the bound values' types, and the error code's for `error!`, and
/// records or drops the call. Runs after the call's head fits.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_values {
    // The lenient mode decides each value's fit from its type.
    ([lenient] $p:ty; $kind:literal, $tgt:literal, $msg:literal; [$($b:ident)*]) => {{
        #[allow(unused_imports)]
        use $crate::__dl::{SelFallback as _, SelValue as _, ViaFallback as _, ViaValue as _};
        let __fits: bool = true $(& $crate::__dl::fits::<$p>((&$crate::__dl::sel_of($b)).__tsra_bits()))*;
        if __fits {
            let __words = $crate::__dl::words([$((&$crate::__dl::Probe($b)).__tsra_value()),*]);
            $crate::__dl_record!($p; $kind, $tgt, $msg, __words);
        } else {
            $crate::__dl_drop_note!(value);
        }
    }};
    // The lenient mode decides the code's fit from its type, as a value's.
    ([lenient] $p:ty; $kind:literal, $tgt:literal, $msg:literal; [$($b:ident)*] $err:expr) => {{
        #[allow(unused_imports)]
        use $crate::__dl::{SelFallback as _, SelValue as _, ViaFallback as _, ViaValue as _};
        let __fits_values: bool = true $(& $crate::__dl::fits::<$p>((&$crate::__dl::sel_of($b)).__tsra_bits()))*;
        let __c = &$err.0;
        let __fits_code = $crate::__dl::fits::<$p>((&$crate::__dl::sel_of(__c)).__tsra_bits());
        if __fits_values & __fits_code {
            let __words = $crate::__dl::words([
                $((&$crate::__dl::Probe($b)).__tsra_value(),)*
                (&$crate::__dl::Probe(__c)).__tsra_value()
            ]);
            $crate::__dl_record!($p; $kind, $tgt, $msg, __words);
        } else if !__fits_values {
            $crate::__dl_drop_note!(value);
        } else {
            $crate::__dl_drop_note!(code);
        }
    }};
    // The strict mode converts each value, and then the code, with the
    // policy's `HsmLogValue`, and records the call.
    ([strict] $p:ty; $kind:literal, $tgt:literal, $msg:literal; [$($b:ident)*] $($err:expr)?) => {{
        let __words = $crate::__dl::words([
            $($crate::__dl::strict_word::<$p, _>($b),)*
            $($crate::__dl::strict_word::<$p, _>(&$err.0))?
        ]);
        $crate::__dl_record!($p; $kind, $tgt, $msg, __words);
    }};
}

/// A call with a named argument, which no record holds.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_named {
    ($mode:tt) => {
        $crate::__dl_drop!(
            $mode named;
            "with debug-log output, a log message needs one placeholder per value, each one of the forms that the platform's log policy takes"
        )
    };
}

/// A call that doesn't fit, whatever its values: a drop note in the lenient
/// mode, and a compile error in the strict mode.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_drop {
    ([lenient] $reason:ident; $($piece:literal),+) => {
        $crate::__dl_drop_note!($reason)
    };
    ([strict] $reason:ident; $($piece:literal),+) => {{
        const _: () = ::core::panic!(::core::concat!($($piece),+));
    }};
}

/// Prints a call in the `@text` form through `$emit`, the tracing facade's
/// text hook.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_print {
    ($emit:path, $level:literal, $tgt:expr, $args:expr) => {
        #[allow(unsafe_code, unused_unsafe)]
        // SAFETY: the facade passes its text hook, `__hsm_trace_emit`, which a
        // platform with text output defines with this signature.
        unsafe {
            $emit($level, $tgt, $args)
        }
    };
}

/// Adds a drop note, `<crate>\t<file>:<line>\t<reason>`, to a section that
/// isn't loaded. It emits no instructions. The file can't hold `{`, `}`,
/// `"`, or `\`.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_drop_note {
    ($reason:ident) => {
        #[allow(unsafe_code)]
        // SAFETY: the block only adds bytes to a section that isn't loaded.
        unsafe {
            ::core::arch::asm!(
                ".pushsection .tsra_log_drops,\"\",%progbits",
                ::core::concat!(
                    ".asciz \"",
                    ::core::env!("CARGO_PKG_NAME"),
                    "\\t",
                    ::core::file!(),
                    ":",
                    ::core::line!(),
                    "\\t",
                    ::core::stringify!($reason),
                    "\""
                ),
                ".popsection",
                options(nomem, nostack, preserves_flags)
            );
        }
    };
}

/// Takes the token's address, and records the call's words.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_record {
    ($p:ty; $kind:literal, $tgt:literal, $msg:literal, $words:ident) => {{
        #[allow(unsafe_code)]
        unsafe extern "C" {
            // Never read: the platform's linker script gives it the
            // record's descriptor as its address.
            #[link_name = $crate::__dl_token!($kind, $tgt, $msg)]
            static TOKEN: u8;
        }
        #[allow(unsafe_code, unused_unsafe)]
        // SAFETY: only the address is taken; the static is never read.
        let __token = unsafe { &raw const TOKEN };
        $crate::__dl::record::<$p>(__token, &$words);
    }};
}

/// A call's token: `__tsra_log:<crate>:<kind>:<target>:<message>`.
#[doc(hidden)]
#[macro_export]
macro_rules! __dl_token {
    ($kind:literal, $tgt:literal, $msg:literal) => {
        ::core::concat!(
            "__tsra_log:",
            ::core::env!("CARGO_PKG_NAME"),
            ":",
            $kind,
            ":",
            $tgt,
            ":",
            $msg
        )
    };
}
