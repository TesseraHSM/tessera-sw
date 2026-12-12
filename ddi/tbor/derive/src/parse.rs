// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Attribute and field parsing for the host `#[tbor]` macro.

use proc_macro2::Span;
use proc_macro2::TokenStream as TokenStream2;
use syn::meta::ParseNestedMeta;
use syn::spanned::Spanned;
use syn::Attribute;
use syn::Field;
use syn::GenericArgument;
use syn::Ident;
use syn::Path;
use syn::PathArguments;
use syn::Type;

/// Allowed struct-level option names, for error messages.
const STRUCT_OPTS: &str = "`response`, `resp = T`, `opcode = N`, `session_ctrl = variant`, \
                           `reopen = field`, `plain_close`";

/// Allowed field-level option names, for error messages.
const FIELD_OPTS: &str = "`session_id`, `key_id`, `min_len = N`, `max_len = N`, `align = N`";

/// Whether the annotated struct is a request or a response.
pub enum StructKind {
    Request,
    Response,
}

/// Struct-level `#[tbor(...)]` options.
pub struct StructAttrs {
    pub kind: StructKind,
    /// Explicit response type for a request struct (`#[tbor(resp = T)]`).
    /// Ignored on response structs.
    pub resp: Option<Path>,
    /// Required opcode for a request struct (`#[tbor(opcode = 0xNN)]`).
    /// Ignored on response structs.
    pub opcode: Option<syn::Expr>,
    /// Required `session_ctrl()` value.  Mandatory on request
    /// structs (no default — explicit only).  Accepts the
    /// lower-case identifier of a [`SessionControlKind`] variant:
    /// `no_session`, `open`, `close`, or `in_session`.  Stored as
    /// the matching CamelCase ident for code generation.
    pub session_ctrl: Option<Ident>,
    /// Field holding the id of a stale session the request reopens, or
    /// `u16::MAX` for a fresh session (`#[tbor(reopen = field)]`).  A reopen
    /// is a plaintext request bound in-session to that session.
    pub reopen: Option<Ident>,
    /// Plaintext close of the session in the `session_id` field
    /// (`#[tbor(plain_close)]`), bound to that session as a close.
    pub plain_close: bool,
}

impl StructAttrs {
    pub fn parse(attr: TokenStream2) -> syn::Result<Self> {
        if attr.is_empty() {
            return Err(syn::Error::new(
                Span::call_site(),
                format!("#[tbor] requires at least one option — expected one of: {STRUCT_OPTS}"),
            ));
        }

        let mut response: Option<()> = None;
        let mut resp: Option<Path> = None;
        let mut opcode: Option<syn::Expr> = None;
        let mut session_ctrl: Option<Ident> = None;
        let mut reopen: Option<Ident> = None;
        let mut plain_close: Option<()> = None;

        let parser = syn::meta::parser(|m| {
            if m.path.is_ident("response") {
                set_once(&mut response, &m, "response", ())
            } else if m.path.is_ident("resp") {
                let v = m.value()?.parse()?;
                set_once(&mut resp, &m, "resp", v)
            } else if m.path.is_ident("opcode") {
                let v = m.value()?.parse()?;
                set_once(&mut opcode, &m, "opcode", v)
            } else if m.path.is_ident("session_ctrl") {
                let raw: Ident = m.value()?.parse()?;
                let variant = session_ctrl_variant(&raw).ok_or_else(|| {
                    m.error(
                        "session_ctrl must be one of: \
                         no_session, open, close, in_session",
                    )
                })?;
                set_once(&mut session_ctrl, &m, "session_ctrl", variant)
            } else if m.path.is_ident("reopen") {
                let field: Ident = m.value()?.parse()?;
                set_once(&mut reopen, &m, "reopen", field)
            } else if m.path.is_ident("plain_close") {
                set_once(&mut plain_close, &m, "plain_close", ())
            } else {
                Err(unknown_option(&m, "#[tbor]", STRUCT_OPTS))
            }
        });
        syn::parse::Parser::parse2(parser, attr)?;

        if response.is_some() && resp.is_some() {
            return Err(syn::Error::new(
                Span::call_site(),
                "#[tbor(response)] is mutually exclusive with `resp = ...`",
            ));
        }

        if response.is_some() && opcode.is_some() {
            return Err(syn::Error::new(
                Span::call_site(),
                "#[tbor(response)] does not accept `opcode = ...` \
                 (responses do not carry an opcode)",
            ));
        }

        if response.is_some() && session_ctrl.is_some() {
            return Err(syn::Error::new(
                Span::call_site(),
                "#[tbor(response)] does not accept `session_ctrl = ...` \
                 (session control lives on the request)",
            ));
        }

        if response.is_some() && (reopen.is_some() || plain_close.is_some()) {
            return Err(syn::Error::new(
                Span::call_site(),
                "#[tbor(response)] does not accept `reopen = ...` or `plain_close` \
                 (session control lives on the request)",
            ));
        }

        if reopen.is_some() && plain_close.is_some() {
            return Err(syn::Error::new(
                Span::call_site(),
                "`reopen = ...` is mutually exclusive with `plain_close`",
            ));
        }

        let kind = if response.is_some() {
            StructKind::Response
        } else {
            StructKind::Request
        };

        Ok(Self {
            kind,
            resp,
            opcode,
            session_ctrl,
            reopen,
            plain_close: plain_close.is_some(),
        })
    }
}

/// Map a lower-case `session_ctrl` identifier to its `SessionControlKind`
/// CamelCase variant ident, preserving the source span for diagnostics.
fn session_ctrl_variant(ident: &Ident) -> Option<Ident> {
    let camel = match ident.to_string().as_str() {
        "no_session" => "NoSession",
        "open" => "Open",
        "close" => "Close",
        "in_session" => "InSession",
        _ => return None,
    };
    Some(Ident::new(camel, ident.span()))
}

/// Wire shape of a field, inferred from the Rust type plus any
/// field-level `#[tbor(...)]` attributes.
pub enum FieldShape {
    U8,
    U16,
    U32,
    U64,
    /// `tbor_int` little-endian wrappers (`U16`/`U32`/`U64`): a zerocopy
    /// `little_endian::U*` value. Same inline `Uint*` wire encoding as
    /// the primitives, but the in-memory field is the wrapper, so
    /// encode/decode bridge via `.get()` / `::new()`. (`U8` aliases the
    /// native `u8`, so it maps to `U8` above with no bridging.)
    LeU16,
    LeU32,
    LeU64,
    /// `u16` + `#[tbor(session_id)]`.
    SessionId,
    /// `u16` + `#[tbor(key_id)]`.
    KeyId,
    /// `[u8; N]`.  N is not tracked here — the FW codec is the length
    /// authority; we just need to know the value is a fixed-size byte
    /// array so we can use `try_into()` in the decode codegen.
    FixedBuf,
    /// `Vec<u8>`.
    VarBuf,
    /// `Vec<T>` where `T` is a fixed-layout element type (not `u8`).
    /// The wire form is the packed little-endian byte image of the
    /// elements; encode/decode go through `zerocopy`.  Carries the
    /// element type for codegen (boxed to keep the enum small).
    TypedVarBuf(Box<Type>),
    /// A fixed-size typed value `T` (e.g. `PartPolicy`): a `#[repr(C)]`
    /// zerocopy struct serialized as its raw little-endian byte image.
    /// Carries the value type for codegen (boxed to keep the enum
    /// small).
    TypedFixed(Box<Type>),
    /// `Option<Vec<u8>>`.
    OptVarBuf,
    /// `Option<u8>` / `Option<u16>` / `Option<u32>` / `Option<u64>`: the
    /// inline primitive when present, a `none` entry when absent.
    OptUint(Uint),
}

/// Width of an optional inline unsigned integer ([`FieldShape::OptUint`]).
#[derive(Clone, Copy)]
pub enum Uint {
    U8,
    U16,
    U32,
    U64,
}

impl Uint {
    /// The codec encoder method for this width (e.g. `uint16`).
    pub fn encoder_method(self) -> &'static str {
        match self {
            Uint::U8 => "uint8",
            Uint::U16 => "uint16",
            Uint::U32 => "uint32",
            Uint::U64 => "uint64",
        }
    }

    /// The `TocEntry` variant for this width (e.g. `Uint16`).
    pub fn toc_variant(self) -> &'static str {
        match self {
            Uint::U8 => "Uint8",
            Uint::U16 => "Uint16",
            Uint::U32 => "Uint32",
            Uint::U64 => "Uint64",
        }
    }
}

/// One field of the user struct, parsed.
pub struct ParsedField {
    pub name: Ident,
    pub ty: Type,
    pub shape: FieldShape,
    /// `#[tbor(align = N)]`: the field's data starts at a multiple of `N`
    /// bytes from the message start, preceded by a padding TOC entry.
    pub align: Option<usize>,
}

impl ParsedField {
    pub fn parse(f: &Field) -> syn::Result<Self> {
        let name = f
            .ident
            .clone()
            .ok_or_else(|| syn::Error::new(f.span(), "expected a named field"))?;
        let flags = FieldFlags::collect(&f.attrs)?;
        let shape = resolve_shape(f, &flags)?;
        if flags.align.is_some()
            && matches!(
                shape,
                FieldShape::U8
                    | FieldShape::U16
                    | FieldShape::LeU16
                    | FieldShape::SessionId
                    | FieldShape::KeyId
            )
        {
            return Err(syn::Error::new(
                f.span(),
                "#[tbor(align = N)] is only valid on fields stored in the data section",
            ));
        }

        Ok(Self {
            name,
            ty: f.ty.clone(),
            shape,
            align: flags.align,
        })
    }
}

/// Combine the Rust type and the parsed field-level flags into a final
/// [`FieldShape`], rejecting flag/type combinations that are invalid.
fn resolve_shape(f: &Field, flags: &FieldFlags) -> syn::Result<FieldShape> {
    let base = classify_type(&f.ty).ok_or_else(|| {
        syn::Error::new(
            f.ty.span(),
            "#[tbor] field type must be one of: u8, u16, u32, u64, \
             [u8; N], Vec<u8>, Vec<T>, Option<Vec<u8>>, Option<u8>, \
             Option<u16>, Option<u32>, Option<u64>",
        )
    })?;

    // Promote `u16 + #[tbor(session_id)]` to SessionId, or
    // `u16 + #[tbor(key_id)]` to KeyId.  The flags are invalid on any
    // other type and mutually exclusive.
    if flags.session_id && flags.key_id {
        return Err(syn::Error::new(
            f.span(),
            "#[tbor(session_id)] and #[tbor(key_id)] are mutually exclusive",
        ));
    }
    let shape = if flags.session_id {
        if matches!(base, FieldShape::U16) {
            FieldShape::SessionId
        } else {
            return Err(syn::Error::new(
                f.span(),
                "#[tbor(session_id)] requires a `u16` field",
            ));
        }
    } else if flags.key_id {
        if matches!(base, FieldShape::U16) {
            FieldShape::KeyId
        } else {
            return Err(syn::Error::new(
                f.span(),
                "#[tbor(key_id)] requires a `u16` field",
            ));
        }
    } else {
        base
    };

    // `min_len` / `max_len` are documentation parity only; reject
    // if put on a non-variable field.
    if (flags.has_max_len || flags.has_min_len)
        && !matches!(
            shape,
            FieldShape::VarBuf | FieldShape::TypedVarBuf(_) | FieldShape::OptVarBuf
        )
    {
        return Err(syn::Error::new(
            f.span(),
            "#[tbor(min_len = N)] / #[tbor(max_len = N)] are only valid \
             on `Vec<u8>` / `Vec<T>` / `Option<Vec<u8>>` fields",
        ));
    }

    Ok(shape)
}

#[derive(Default)]
struct FieldFlags {
    session_id: bool,
    key_id: bool,
    has_max_len: bool,
    has_min_len: bool,
    align: Option<usize>,
}

impl FieldFlags {
    fn collect(attrs: &[Attribute]) -> syn::Result<Self> {
        let mut out = Self::default();
        for a in attrs {
            if !a.path().is_ident("tbor") {
                continue;
            }
            a.parse_nested_meta(|m| {
                if m.path.is_ident("session_id") {
                    out.session_id = true;
                    Ok(())
                } else if m.path.is_ident("key_id") {
                    out.key_id = true;
                    Ok(())
                } else if m.path.is_ident("max_len") {
                    out.has_max_len = true;
                    m.value()?.parse::<syn::LitInt>().map(|_| ())
                } else if m.path.is_ident("min_len") {
                    out.has_min_len = true;
                    m.value()?.parse::<syn::LitInt>().map(|_| ())
                } else if m.path.is_ident("align") {
                    let lit = m.value()?.parse::<syn::LitInt>()?;
                    let n = lit.base10_parse::<usize>()?;
                    if !n.is_power_of_two() || n < 2 {
                        return Err(syn::Error::new(
                            lit.span(),
                            "#[tbor(align = N)] requires a power of two >= 2",
                        ));
                    }
                    out.align = Some(n);
                    Ok(())
                } else if m.path.is_ident("len") {
                    Err(m.error(
                        "#[tbor(len = N)] is redundant on host — \
                         the `[u8; N]` field type already encodes the \
                         length; the FW codec is the length authority",
                    ))
                } else {
                    Err(unknown_option(&m, "#[tbor] field", FIELD_OPTS))
                }
            })?;
        }
        Ok(out)
    }
}

/// Set `slot` to `value`, erroring at the meta's span if it was already set.
fn set_once<T>(
    slot: &mut Option<T>,
    m: &ParseNestedMeta<'_>,
    name: &str,
    value: T,
) -> syn::Result<()> {
    if slot.is_some() {
        return Err(m.error(format!("duplicate `{name}`")));
    }
    *slot = Some(value);
    Ok(())
}

/// Format a consistent "unknown option" diagnostic for a `#[tbor(...)]` meta.
fn unknown_option(m: &ParseNestedMeta<'_>, scope: &str, allowed: &str) -> syn::Error {
    let opt = m
        .path
        .get_ident()
        .map(|i| i.to_string())
        .unwrap_or_else(|| "<path>".to_string());
    m.error(format!(
        "unknown {scope} option `{opt}` — expected one of: {allowed}"
    ))
}

fn classify_type(ty: &Type) -> Option<FieldShape> {
    // Fixed buffer: `[u8; N]` (any N).
    if let Type::Array(arr) = ty {
        return is_u8(&arr.elem).then_some(FieldShape::FixedBuf);
    }

    let Type::Path(p) = ty else {
        return None;
    };
    if p.qself.is_some() {
        return None;
    }
    let last = p.path.segments.last()?;
    let no_args = matches!(last.arguments, PathArguments::None);

    match last.ident.to_string().as_str() {
        "u8" if no_args => Some(FieldShape::U8),
        "u16" if no_args => Some(FieldShape::U16),
        "u32" if no_args => Some(FieldShape::U32),
        "u64" if no_args => Some(FieldShape::U64),
        // `tbor_int` little-endian wrappers. `U8` aliases the native
        // `u8`; `U16`/`U32`/`U64` are zerocopy `little_endian::U*` values
        // bridged via `.get()` / `::new()`.
        "U8" if no_args => Some(FieldShape::U8),
        "U16" if no_args => Some(FieldShape::LeU16),
        "U32" if no_args => Some(FieldShape::LeU32),
        "U64" if no_args => Some(FieldShape::LeU64),
        "Vec" => {
            let inner = single_generic_type(&last.arguments)?;
            if is_u8(inner) {
                Some(FieldShape::VarBuf)
            } else {
                Some(FieldShape::TypedVarBuf(Box::new(inner.clone())))
            }
        }
        "Option" => match classify_type(single_generic_type(&last.arguments)?)? {
            FieldShape::VarBuf => Some(FieldShape::OptVarBuf),
            FieldShape::U8 => Some(FieldShape::OptUint(Uint::U8)),
            FieldShape::U16 => Some(FieldShape::OptUint(Uint::U16)),
            FieldShape::U32 => Some(FieldShape::OptUint(Uint::U32)),
            FieldShape::U64 => Some(FieldShape::OptUint(Uint::U64)),
            _ => None,
        },
        // Any other no-generics path type (e.g. `PartPolicy`) is treated
        // as a fixed-size typed buffer: a `#[repr(C)]` zerocopy value
        // serialized as its raw little-endian byte image.
        _ if no_args => Some(FieldShape::TypedFixed(Box::new(ty.clone()))),
        _ => None,
    }
}

fn is_u8(ty: &Type) -> bool {
    matches!(ty, Type::Path(p) if p.qself.is_none() && p.path.is_ident("u8"))
}

fn single_generic_type(args: &PathArguments) -> Option<&Type> {
    let PathArguments::AngleBracketed(bracketed) = args else {
        return None;
    };
    if bracketed.args.len() != 1 {
        return None;
    }
    match bracketed.args.first()? {
        GenericArgument::Type(t) => Some(t),
        _ => None,
    }
}
