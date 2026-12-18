// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Test attribute macro for `test_with_tracing` crate.

use quote::quote;
use syn::parenthesized;
use syn::parse;
use syn::parse_macro_input;
use syn::spanned::Spanned;
use syn::Error;
use syn::ItemFn;
use syn::LitInt;
use syn::ReturnType;
use syn::Token;

/// Attribute macro on tests that have tracing output.
///
/// This attribute macro acts just like the `#[test]` attribute except that it
/// first initializes the `tracing` crate.
///
/// # API Revision Bounds
///
/// For the DDI tests, `#[test(api_rev_at_least(1, 1))]` runs the test only
/// when the API revision the test run uses is 1.1 or later, and
/// `api_rev_at_most(MAJOR, MINOR)` only when it is that revision or earlier.
/// Both can be given, separated by a comma. Otherwise the test prints why it
/// is skipped and returns, or panics if it is `#[should_panic]` (which then
/// can't give `expected`); an invalid `TSRA_TEST_ARGS` fails the test either
/// way. The revision is `api_rev` from `TSRA_TEST_ARGS`,
/// or 1.1 if unset, as in the API tests' `#[session_test]`; the bounds are
/// checked by `ddi_sock_server::api_rev_gate`, so a crate that uses them
/// needs `ddi_sock_server` with its `test-args` feature.
#[proc_macro_attribute]
pub fn test(
    attr: proc_macro::TokenStream,
    item: proc_macro::TokenStream,
) -> proc_macro::TokenStream {
    let item = parse_macro_input!(item as ItemFn);
    let bounds = parse_macro_input!(attr with parse_api_rev_bounds);
    make_test(item, &bounds)
        .unwrap_or_else(|err| err.to_compile_error())
        .into()
}

/// Parses the API revision bounds of a test attribute: zero or more of
/// `api_rev_at_least(MAJOR, MINOR)` and `api_rev_at_most(MAJOR, MINOR)`,
/// separated by commas, as `::ddi_sock_server::ApiRevBound` expressions.
fn parse_api_rev_bounds(
    input: parse::ParseStream<'_>,
) -> syn::Result<Vec<proc_macro2::TokenStream>> {
    let mut bounds = Vec::new();
    while !input.is_empty() {
        let ident: syn::Ident = input.parse()?;
        let variant = match ident.to_string().as_str() {
            "api_rev_at_least" => quote!(AtLeast),
            "api_rev_at_most" => quote!(AtMost),
            _ => {
                return Err(Error::new(
                    ident.span(),
                    "expected `api_rev_at_least(MAJOR, MINOR)` or `api_rev_at_most(MAJOR, MINOR)`",
                ));
            }
        };
        let args;
        parenthesized!(args in input);
        let major: LitInt = args.parse()?;
        args.parse::<Token![,]>()?;
        let minor: LitInt = args.parse()?;
        if !args.is_empty() {
            return Err(args.error("expected `MAJOR, MINOR`"));
        }
        major.base10_parse::<u32>()?;
        minor.base10_parse::<u32>()?;
        bounds.push(quote!(::ddi_sock_server::ApiRevBound::#variant(#major, #minor)));
        if !input.is_empty() {
            input.parse::<Token![,]>()?;
        }
    }
    Ok(bounds)
}

/// The statement that skips test `item` unless the selected API revision
/// meets `bounds`, or `None` if there are no bounds. A gated test must
/// return `()`. A skipped `#[should_panic]` test panics, so it passes like
/// any other skipped test; it can't also give `expected`, which the skip's
/// panic wouldn't match. If the gate itself panics on an invalid
/// `TSRA_TEST_ARGS`, a `#[should_panic]` test returns instead, so it fails.
fn api_rev_gate(
    item: &ItemFn,
    bounds: &[proc_macro2::TokenStream],
) -> syn::Result<Option<proc_macro2::TokenStream>> {
    if bounds.is_empty() {
        return Ok(None);
    }
    if !matches!(item.sig.output, ReturnType::Default) {
        return Err(Error::new(
            item.sig.output.span(),
            "a test gated on the API revision must return `()`",
        ));
    }
    let should_panic = item
        .attrs
        .iter()
        .find(|attr| attr.path().is_ident("should_panic"));
    if let Some(attr) = should_panic {
        if !matches!(attr.meta, syn::Meta::Path(_)) {
            return Err(Error::new(
                attr.span(),
                "a test gated on the API revision can't use `should_panic(expected = ..)`",
            ));
        }
    }
    let name = &item.sig.ident;
    let gate = quote!(::ddi_sock_server::api_rev_gate(stringify!(#name), &[#(#bounds),*]));
    if should_panic.is_some() {
        return Ok(Some(quote! {
            match ::std::panic::catch_unwind(|| #gate) {
                Ok(true) => {}
                Ok(false) => panic!(),
                Err(_) => return,
            }
        }));
    }
    Ok(Some(quote! {
        if !#gate {
            return;
        }
    }))
}

fn make_test(
    item: ItemFn,
    bounds: &[proc_macro2::TokenStream],
) -> syn::Result<proc_macro2::TokenStream> {
    if item.sig.asyncness.is_some() {
        return Err(Error::new(
            item.sig.fn_token.span(),
            "test function must not be async",
        ));
    }

    let name = &item.sig.ident;
    let return_type = &item.sig.output;
    if !item.sig.inputs.is_empty() {
        return Err(Error::new(item.sig.inputs.span(), "expected 0 arguments"));
    };
    let attrs = &item.attrs;
    let skip = api_rev_gate(&item, bounds)?;

    Ok(quote! {
        #[::core::prelude::v1::test]
        #(#attrs)*
        fn #name() #return_type {
            #item
            #skip
            ::test_with_tracing::init();
            #name()
        }
    })
}
