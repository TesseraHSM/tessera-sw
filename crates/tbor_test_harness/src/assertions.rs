// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Error-shape assertion helpers shared by every TBOR command test.
//!
//! These helpers exist so per-command negative-path tests can express
//! intent at the call site (`assert_fw_rejects(err, TborStatus::…)`)
//! rather than match-arm the same `DdiError` variant tree in every
//! file. They also centralise the encoding of *how* an FW logical
//! error surfaces today — see [`assert_fw_rejects`] — so a future
//! change to that contract only touches this one place.

use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_types::TborStatus;

/// CQE status for a session-transport failure (firmware `HostStatus::SESSION_TRANSPORT_ERR`).
pub const CQE_SESSION_TRANSPORT_ERR: u32 = 0xCC;

/// Assert that `err` is a backend-side "this wire encoding is not
/// implemented" rejection, as returned by a backend that has not opted
/// into TBOR.
#[track_caller]
pub fn assert_unsupported_encoding(err: &DdiError) {
    assert!(
        matches!(err, DdiError::UnsupportedEncoding),
        "expected DdiError::UnsupportedEncoding, got {err:?}",
    );
}

/// Assert that `err` is a host-side TBOR decode failure (malformed
/// response, schema mismatch, etc.). Distinct from
/// [`assert_fw_rejects`] — a `TborDecodeError` means the FW response
/// was structurally invalid, not that the FW *logically* rejected the
/// request.
#[track_caller]
pub fn assert_tbor_decode_error(err: &DdiError) {
    assert!(
        matches!(err, DdiError::TborDecodeError),
        "expected DdiError::TborDecodeError, got {err:?}",
    );
}

/// Assert that the FW dispatcher logically rejected the request with
/// the given [`TborStatus`] discriminant.
///
/// The TBOR FW dispatcher encodes such rejections via
/// `encode_tbor_err`, which writes the `TborStatus.0` u32 into the
/// response header `status` field. The host-side `decode_response`
/// short-circuits on `status != 0` and the conversion in
/// `tsra_ddi_interface::error` maps that to
/// [`DdiError::TborStatus`]. If the contract ever changes, this is the
/// single site that needs updating.
///
/// [`TborStatus::SessionTransportError`] is the exception: firmware
/// rejects a sealed frame that fails to open before dispatch, so it
/// surfaces as the CQE status [`CQE_SESSION_TRANSPORT_ERR`] rather than
/// in a TBOR response body.
#[track_caller]
pub fn assert_fw_rejects(err: &DdiError, expected: TborStatus) {
    if expected == TborStatus::SessionTransportError
        && matches!(err, DdiError::DdiError(CQE_SESSION_TRANSPORT_ERR))
    {
        return;
    }
    match err {
        DdiError::TborStatus(status) => assert_eq!(
            *status, expected,
            "FW rejected with wrong TborStatus: expected {expected:?} (0x{:08X}), \
             got {status:?} (0x{:08X})",
            expected.0, status.0,
        ),
        other => panic!("expected DdiError::TborStatus({expected:?}), got {other:?}"),
    }
}

/// Assert a session rejection for a command the transport may reject
/// before firmware sees it.
///
/// `expected` is either a firmware rejection ([`DdiError::TborStatus`]) or
/// a transport or driver rejection raised before firmware saw the command
/// ([`DdiError::DdiStatus`]): the socket ownership gate, or the device
/// driver's per-fd session bookkeeping.
///
/// For a [`DdiError::TborStatus`]: `SessionTransportError` (Uno) and
/// `InvalidSessionControlOpcode` (Duo) are firmware's checks on an unsealed
/// in-session or close command. Firmware runs them only if the transport
/// forwards the command; a transport that does not hold the session rejects
/// it first with its own status (see [`host_rejected_session`]), so either
/// outcome passes. Every other firmware status must match exactly.
///
/// A [`DdiError::DdiStatus`] must match the transport's rejection exactly:
/// [`DdiStatus::FileHandleNoExistingSession`] when the handle holds no
/// session, [`DdiStatus::FileHandleSessionIdDoesNotMatch`] when it holds a
/// session with another id, [`DdiStatus::FileHandleSessionLimitReached`]
/// when it already holds its maximum number of sessions.
#[track_caller]
pub fn assert_session_rejects(err: &DdiError, expected: &DdiError) {
    assert!(
        matches!(expected, DdiError::TborStatus(_) | DdiError::DdiStatus(_)),
        "expected must be DdiError::TborStatus or DdiError::DdiStatus, got {expected:?}",
    );
    if let DdiError::TborStatus(status) = *expected {
        // A transport that does not hold the session rejects an unsealed
        // command before firmware's unsealed-command check can run.
        let transport_rejected_first = matches!(
            status,
            TborStatus::SessionTransportError | TborStatus::InvalidSessionControlOpcode
        ) && host_rejected_session(err);
        if !transport_rejected_first {
            assert_fw_rejects(err, status);
        }
    } else {
        assert!(
            matches!((err, expected), (DdiError::DdiStatus(got), DdiError::DdiStatus(want)) if got == want),
            "expected the transport to reject with {expected:?}, got {err:?}",
        );
    }
}

/// Whether `err` is a transport's own rejection of a command for a session
/// the handle does not own, raised before firmware sees it.
fn host_rejected_session(err: &DdiError) -> bool {
    matches!(
        err,
        DdiError::DdiStatus(
            DdiStatus::FileHandleNoExistingSession | DdiStatus::FileHandleSessionIdDoesNotMatch
        )
    )
}
