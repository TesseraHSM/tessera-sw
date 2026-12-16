// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Requires Uno firmware with `tsra_test_hooks` and exclusive partition access.
//! Firmware without `tsra_test_hooks` is skipped by the capability check that
//! runs first on the setup session.
//!
//! Test flow:
//! 1. Establish a fresh credential and open a session, then generate app-scoped
//!    AES keys until the vault is full.
//! 2. Retain an existing key and delete another to free one output allocation.
//! 3. Arm TriggerIoFailure and generate again. Expect InvalidKeyType after key
//!    creation, requiring rollback of the attempt-owned key.
//! 4. Retry without session cleanup: one generation must succeed and the next
//!    must report vault full, proving exactly one allocation was reclaimed.
//! 5. Encrypt and decrypt with the retained and recovered keys, then delete all
//!    generated keys. Deletion is also attempted if an assertion panics.

use test_with_tracing::test;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

use crate::common::*;
use crate::helper;

#[test]
fn test_aes_generate_with_rollback_after_exhaust_keys() {
    if !helper::api_rev_supported() {
        return;
    }
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !helper::api_rev_supported()
                || !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS)
            {
                return;
            }

            helper::check_key_rollback(
                dev,
                session_id,
                |_, _| (),
                |dev, _| {
                    helper_aes_generate(
                        dev,
                        Some(session_id),
                        helper::api_rev(),
                        DdiAesKeySize::Aes256,
                        helper_key_properties(DdiKeyUsage::EncryptDecrypt, DdiKeyAvailability::App),
                    )
                    .map(|resp| resp.data.key_id)
                },
            );
        },
    );
}
