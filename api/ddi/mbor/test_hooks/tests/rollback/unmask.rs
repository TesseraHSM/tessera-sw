// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Requires Uno firmware with `tsra_test_hooks` and exclusive partition access.
//! Firmware without `tsra_test_hooks` is skipped by the capability check that
//! runs first on the setup session.
//!
//! Test flow:
//! 1. Establish a fresh credential and open a session. Generate an app-scoped
//!    AES source key and retain its masked blob.
//! 2. Unmask that blob repeatedly until the vault is full, checking the source key
//!    with an encrypt/decrypt round trip before every request.
//! 3. Keep an existing output and delete another. Arm TriggerIoFailure and
//!    unmask again; expect InvalidKeyType after output creation.
//! 4. Retry the original blob without session cleanup. One unmask must succeed
//!    and the next must report vault full, proving output rollback while
//!    preserving the original source key.
//! 5. Encrypt and decrypt with retained and recovered outputs, then delete all
//!    outputs and the source key, even if an assertion panics.

use test_with_tracing::test;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

use crate::common::*;
use crate::helper;

#[test]
fn test_unmask_with_rollback_after_exhaust_keys() {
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

            let rev = helper::api_rev();
            helper::check_key_rollback(
                dev,
                session_id,
                |dev, keys| {
                    let original = helper_aes_generate(
                        dev,
                        Some(session_id),
                        rev,
                        DdiAesKeySize::Aes256,
                        helper_key_properties(DdiKeyUsage::EncryptDecrypt, DdiKeyAvailability::App),
                    )
                    .expect("generate masked input key");
                    keys.push(original.data.key_id);
                    helper::assert_aes_key(dev, session_id, original.data.key_id);
                    original.data.masked_key
                },
                |dev, masked| {
                    helper_unmask_key(dev, Some(session_id), rev, *masked)
                        .map(|resp| resp.data.key_id)
                },
            );
        },
    );
}
