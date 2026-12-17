// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![no_main]

#[path = "../../common.rs"]
mod common;

use libfuzzer_sys::arbitrary;
use libfuzzer_sys::arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tsra_ddi_interface::DdiError;
use tsra_ddi_tbor_test_harness::*;
use tsra_ddi_tbor_types::*;

#[derive(Arbitrary, Debug)]
struct FuzzInput {
    /// Session identifier supplied in place of the original MBOR request
    /// header's session id.
    request_header: FuzzRequestHeader,
    /// Whether to skip deliberately invalidating the selected field.
    /// Key scope, usage, and label remain fuzzed and may still be invalid.
    valid_request: bool,
    /// Scope requested for the generated ECC key.
    key_scope: common::KeyScope,
    /// Selects which one field is made invalid when `valid_request` is false.
    invalid_field: InvalidField,
    /// Valid curve choice used when constructing a valid request.
    curve: common::EccCurve,
    /// Fuzzed key usage bitfield.
    key_usage: u64,
    /// Fuzzed key label, including values longer than the TBOR limit.
    key_label: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
struct FuzzRequestHeader {
    session_id: u16,
}

#[derive(Arbitrary, Debug)]
enum InvalidField {
    SessionId,
    Scope,
    Curve,
    KeyUsage,
    KeyLabel,
}

fuzz_target!(|input: FuzzInput| {
    common::common_fuzz_test(&|ctx: &TestCtx, _path: &str| {
        // A rotated CO session exercises the authenticated, in-session command
        // path and leaves the per-session masking key ready for key generation.
        let session = bootstrap_rotated_co(ctx, &ROTATED_CO_PSK);
        let key_scope_is_supported = matches!(
            input.key_scope,
            common::KeyScope::Session
                | common::KeyScope::Ephemeral
                | common::KeyScope::Local
                | common::KeyScope::SecurityDomain
        );

        if input.valid_request || !matches!(&input.invalid_field, InvalidField::Scope) {
            match input.key_scope {
                common::KeyScope::Session => {}
                common::KeyScope::Ephemeral | common::KeyScope::Local => {
                    common::finalize_partition(ctx, &session)
                }
                common::KeyScope::SecurityDomain => {
                    common::create_test_security_domain(ctx, &session)
                }
                common::KeyScope::Unspecified | common::KeyScope::Internal => {}
            }
        }

        let mut req = TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: input.key_scope.to_tbor(),
            curve: input.curve.to_tbor(),
            key_usage: input.key_usage,
            key_label: input.key_label.clone(),
        };

        if !input.valid_request {
            match input.invalid_field {
                InvalidField::SessionId => {
                    req.session_id = if input.request_header.session_id == session.session_id {
                        session.session_id.wrapping_add(1)
                    } else {
                        input.request_header.session_id
                    };
                }
                InvalidField::Scope => req.scope = 0xff,
                InvalidField::Curve => req.curve = 0xff,
                InvalidField::KeyUsage => {
                    req.key_usage = match input.key_usage {
                        KEY_USAGE_SIGN | KEY_USAGE_DERIVE => 0,
                        invalid => invalid,
                    };
                }
                InvalidField::KeyLabel => {
                    req.key_label = vec![0xA5; TBOR_KEY_LABEL_MAX_LEN + 1];
                }
            }
        }

        let result = ctx.tbor(&req);
        let key_usage_is_valid = matches!(req.key_usage, KEY_USAGE_SIGN | KEY_USAGE_DERIVE);
        let key_label_is_valid = req.key_label.len() <= TBOR_KEY_LABEL_MAX_LEN;
        let expect_success = input.valid_request
            && key_scope_is_supported
            && key_usage_is_valid
            && key_label_is_valid;
        if expect_success {
            let resp = result.expect("valid EccGenerateKey request should succeed");
            let wire_coord_len = input.curve.wire_coord_len();
            assert_eq!(resp.pub_key.len(), wire_coord_len * 2);
            assert!(
                (MASKED_ECC_KEY_MIN_LEN..=MASKED_ECC_KEY_MAX_LEN).contains(&resp.masked_key.len())
            );
            assert!(resp.pub_key.iter().any(|byte| *byte != 0));
            assert!(resp.masked_key.iter().any(|byte| *byte != 0));
        } else {
            match result {
                Err(err @ tsra_ddi_interface::DdiError::DriverError(_)) => {
                    panic!("Crash Detected: {err}")
                }
                Err(tsra_ddi_interface::DdiError::TborEncodeError) => {}
                Err(err) if req.session_id != session.session_id => {
                    ctx.assert_rejects(
                        &req,
                        &err,
                        &DdiError::DdiStatus(
                            tsra_ddi_mbor_types::DdiStatus::FileHandleSessionIdDoesNotMatch,
                        ),
                    );
                }
                Err(tsra_ddi_interface::DdiError::TborStatus(_)) => {}
                Err(err) => {
                    panic!("invalid EccGenerateKey request returned an unexpected error: {err:?}")
                }
                Ok(_) => panic!("invalid EccGenerateKey request unexpectedly succeeded"),
            }
        }

        ctx.session_close(session.session_id)
            .expect("session close should succeed");
    });
});
