// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Test-only DDI commands, reached through the
//! [`HsmCustomDispatch`](tsra_fw_hsm_pal_traits::HsmCustomDispatch)
//! PAL hook.
//!
//! The core matches an incoming opcode against its own handlers first,
//! and offers the request here when that yields `UnsupportedCmd`. That
//! status usually means "no handler matched", but not always — a handler
//! for a known opcode can return it too — so this module claims strictly
//! by opcode and answers `UnsupportedCmd` for anything else, which is
//! what keeps it from shadowing a real command. This is where uno adds
//! commands that exist purely to drive testing.
//!
//! Nothing above the PAL knows any of this exists: the opcode is in no
//! core table and the wire types are in no core crate. Test actions are
//! enabled independently by `tsra_test_hooks` and
//! `fips_validation_hooks`; `TestAction` exists only when at least one is.
//! A production image (neither feature) claims no opcode here, so every
//! test-hook request, `TestCapabilities` included, answers
//! `UnsupportedCmd`.
//!
//! # Layout
//!
//! - [`common`] — the `{0: hdr, 1: data}` envelope shared by every opcode.
//! - [`mbor_dispatch`] — the router: it decodes the envelope once, checks
//!   the opcode, and hands the request data to the matching handler.
//! - [`test_action`] — the `TestAction` (`DdiOp` 2004) handler.
//! - [`test_capabilities`] — the `TestCapabilities` action: which hook
//!   features this image has.
//! - [`get_priv_key`] / [`raw_key_import`] — FIPS-validation action handlers.
//! - [`get_rng`] — the `GetRng` FIPS-validation action handler.
//! - [`neg_pct`] — `TriggerNegativePctFailure` support; requires both
//!   `tsra_test_hooks` and `fips_validation_hooks`.
//!
//! # Test hooks are in-session commands
//!
//! The core classifies any opcode it does not know as in-session (the `_`
//! arm of `sess_ctrl_from_mbor_op`), and the IO layer runs session
//! validation before dispatch. So a request sent without a live session
//! fails that check and never reaches this module — it surfaces as a
//! session error rather than anything from here. Host-side callers already
//! open a session first, so this is a constraint to know about rather
//! than one to work around.
//!
//! # Wire compatibility
//!
//! `TestAction` (`DdiOp` 2004) uses an **opaque-payload** request:
//! `{1: action, 2: payload}`, where `payload` is a byte string holding
//! the MBOR encoding of the chosen action's own request-info map. The
//! opcode's wire schema is therefore fixed no matter which action is sent,
//! and parameterless actions use an empty byte string. This firmware is driven by the
//! `tsra_ddi_mbor_test_hooks` host crate, which encodes the matching opaque
//! request. Each action retains its existing typed response.
//!
//! `GetPrivKey`, `RawKeyImport`, and `GetRng` use TestAction values 25, 26,
//! and 27, respectively, enabled only by `fips_validation_hooks`. Their legacy
//! standalone opcodes 2005, 2008, and 2007 are not accepted.
//! `TestCapabilities` is TestAction value 28, enabled by either feature; it
//! replaces the standalone opcode 2009. The host package and firmware must
//! use the same action selectors and payload schemas.
//!
//! `TriggerNegativePctFailure` uses TestAction value 15 with the payload
//! `{1: neg_pct_skip_cnt: u8, 2: pct_kind: u32}`, both required, and requires
//! both `tsra_test_hooks` and `fips_validation_hooks`; see [`neg_pct`].

use core::future::Future;
use core::pin::Pin;
use core::task::Context;
use core::task::Poll;

#[cfg(feature = "tsra_test_hooks")]
mod clear_user_credentials;
#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
mod common;
#[cfg(feature = "fips_validation_hooks")]
mod get_priv_key;
#[cfg(feature = "fips_validation_hooks")]
mod get_rng;
#[cfg(all(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
pub(crate) mod neg_pct;
#[cfg(feature = "tsra_test_hooks")]
mod negative_self_test;
#[cfg(feature = "fips_validation_hooks")]
mod raw_key_import;
#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
mod test_action;
#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
mod test_capabilities;
#[cfg(feature = "tsra_test_hooks")]
mod trigger_crash;

#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
use common::ReqHdr;
#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
use tsra_fw_ddi_mbor::MborDecode;
#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
use tsra_fw_ddi_mbor::MborDecoder;
#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
use tsra_fw_ddi_mbor::MborMap;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;

use crate::UnoHsmIo;
use crate::pal::UnoHsmPal;

/// Keep test-hook polling out of the shared host-IO state machine.
pub(crate) struct Outlined<F>(pub(crate) Pin<F>);

impl<F: Future> Future for Outlined<&mut F> {
    type Output = F::Output;

    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().0.as_mut().poll(cx)
    }
}

/// `DdiOp::TestAction` — the fixed discriminant the host tooling uses.
#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
const DDI_OP_TEST_ACTION: u32 = 2004;

#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
fn handles_opcode(opcode: u32) -> bool {
    opcode == DDI_OP_TEST_ACTION
}

/// Production image (no hook feature): claim nothing, so every request the
/// core offers here answers [`HsmError::UnsupportedCmd`].
#[cfg(not(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks")))]
pub(crate) async fn mbor_dispatch<'p>(
    _pal: &'p UnoHsmPal,
    _io: &UnoHsmIo,
    _req: &mut HsmDmaBuf,
) -> HsmResult<&'p HsmDmaBuf> {
    Err(HsmError::UnsupportedCmd)
}

/// Route an MBOR request the core did not claim.
///
/// Decodes the `{0: hdr, 1: data}` envelope, then dispatches on the
/// opcode. Returns [`HsmError::UnsupportedCmd`] for any opcode not
/// handled here, which the core surfaces to the host exactly as if no
/// hook existed.
///
/// # Parameters
///
/// - `pal` — the platform, for response allocation by handlers that answer.
/// - `io` — the IO whose arena backs a handler's response buffer.
/// - `req` — the whole request, envelope included.
///
/// # Returns
///
/// - `Ok(&HsmDmaBuf)` — a claimed opcode that answers with a response.
/// - `Err(HsmError::UnsupportedCmd)` — not handled here.
/// - `Err(HsmError::DdiDecodeFailed)` — claimed, but the envelope or
///   request data is malformed.
#[cfg(any(feature = "tsra_test_hooks", feature = "fips_validation_hooks"))]
pub(crate) async fn mbor_dispatch<'p>(
    pal: &'p UnoHsmPal,
    io: &UnoHsmIo,
    req: &mut HsmDmaBuf,
) -> HsmResult<&'p HsmDmaBuf> {
    let request_len = req.len();
    let mut decoder = MborDecoder::new(req);

    // Re-parse the envelope. The core already did this, but telling the
    // core anything about this command is precisely what the hook exists
    // to avoid.
    let envelope_field_count =
        MborMap::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if envelope_field_count.0 != 2 {
        return Err(HsmError::DdiDecodeFailed);
    }

    let field_id = u8::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if field_id != 0 {
        return Err(HsmError::DdiDecodeFailed);
    }

    let hdr = ReqHdr::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)?;

    // Not ours. Give back the same answer the core would have. Claim
    // strictly by opcode so a known core command that returned
    // `UnsupportedCmd` can never be shadowed here.
    if !handles_opcode(hdr.op) {
        return Err(HsmError::UnsupportedCmd);
    }

    async {
        let field_id = u8::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
        if field_id != 1 {
            return Err(HsmError::DdiDecodeFailed);
        }

        // The decoder is now positioned at the request data map; the selected
        // handler owns it from here.
        match hdr.op {
            DDI_OP_TEST_ACTION => {
                test_action::dispatch(pal, io, &hdr, &mut decoder, request_len).await
            }
            _ => Err(HsmError::UnsupportedCmd),
        }
    }
    .await
}
