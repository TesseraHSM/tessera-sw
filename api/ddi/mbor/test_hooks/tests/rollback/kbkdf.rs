// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Requires Uno firmware with `tsra_test_hooks` and exclusive partition access.
//! Firmware without `tsra_test_hooks` is skipped by the capability check that
//! runs first on the setup session.
//!
//! Test flow:
//! 1. Establish a fresh credential and open a session. Generate two ECC key
//!    pairs and derive an ECDH secret to use as the KBKDF input.
//! 2. Derive app-scoped AES keys using counter-mode HMAC KBKDF with a fixed
//!    context until the vault is full. Retain one output and delete another.
//! 3. Arm TriggerIoFailure and derive again. Expect InvalidKeyType after output
//!    creation, requiring rollback of the attempt-owned AES key.
//! 4. Retry with the same secret and context, without session cleanup. One
//!    derivation must succeed and the next must report vault full.
//! 5. Encrypt and decrypt with the retained and recovered AES keys, then delete
//!    outputs, the input secret, and input key pairs, even on assertion failure.

use test_with_tracing::test;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

use crate::common::*;
use crate::helper;

#[test]
fn test_kbkdf_with_rollback_after_exhaust_keys() {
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
                |dev, keys| helper::kdf_input(dev, session_id, keys),
                |dev, key_id| {
                    helper_kbkdf_derive(
                        dev,
                        Some(session_id),
                        helper::api_rev(),
                        *key_id,
                        DdiHashAlgorithm::Sha256,
                        None,
                        Some(MborByteArray::from_slice(&[1]).expect("KDF context")),
                        DdiKeyType::Aes256,
                        helper_key_properties(DdiKeyUsage::EncryptDecrypt, DdiKeyAvailability::App),
                        None,
                    )
                    .map(|resp| resp.data.key_id)
                },
            );
        },
    );
}
