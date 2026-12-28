// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(test)]

use test_with_tracing::test;
use tsra_ddi::*;

use super::common::*;

#[test(api_rev_at_most(1, 1))]
fn test_flush_app_session() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |_dev, ddi, path, _session_id| {
            let new_dev = ddi.open_dev(path).unwrap();
            let (encrypted_credential, pub_key) = encrypt_userid_pin_for_open_session(
                &new_dev,
                TEST_CRED_ID,
                TEST_CRED_PIN,
                TEST_SESSION_SEED,
            );

            let resp = helper_open_session(
                &new_dev,
                None,
                Some(selected_api_rev()),
                encrypted_credential,
                pub_key,
            );
            assert!(resp.is_ok(), "resp {:?}", resp);

            // Skip closing the session, so flush happens.
            // Confirm via debugging
        },
    );
}

#[test(api_rev_at_most(1, 1))]
#[should_panic]
fn test_flush_app_session_after_crash() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |_dev, ddi, path, _session_id| {
            let new_dev = ddi.open_dev(path).unwrap();
            let (encrypted_credential, pub_key) = encrypt_userid_pin_for_open_session(
                &new_dev,
                TEST_CRED_ID,
                TEST_CRED_PIN,
                TEST_SESSION_SEED,
            );

            let resp = helper_open_session(
                &new_dev,
                None,
                Some(selected_api_rev()),
                encrypted_credential,
                pub_key,
            );

            // Intentionally crash the test
            resp.unwrap_err();

            // Skip closing the session, so flush happens.
            // Confirm via debugging
        },
    );
}
