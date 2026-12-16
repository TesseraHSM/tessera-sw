// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Requires Uno firmware with `tsra_test_hooks` and exclusive partition access.
//! Firmware without `tsra_test_hooks` is skipped by the capability check that
//! runs first on the setup session.
//!
//! Test flow:
//! 1. Establish a fresh credential and open a session. Wait for the unwrapping
//!    key to become available, then RSA-AES-wrap AES key material on the host.
//! 2. Repeatedly unwrap that blob into app-scoped AES keys until the vault is full.
//!    Keep an existing output and delete another to free one allocation.
//! 3. Arm TriggerIoFailure and unwrap again. Expect InvalidKeyType after output
//!    creation, requiring rollback of the attempt-owned AES key.
//! 4. Retry with the same unwrapping key and blob, without session cleanup. One
//!    unwrap must succeed and the next must report vault full.
//! 5. Encrypt and decrypt with the retained and recovered AES keys, then delete
//!    all output keys, also attempting cleanup if an assertion panics.

use test_with_tracing::test;
use tsra_crypto::*;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

use crate::common::*;
use crate::helper;

#[test]
fn test_rsa_unwrap_with_rollback_after_exhaust_keys() {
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
                |dev, _keys| {
                    let unwrapping = helper::wait_for_unwrapping_key(dev, session_id, rev);
                    let public = RsaPublicKey::from_bytes(unwrapping.pub_key.der.as_slice())
                        .expect("unwrapping public key");
                    let mut wrapper = RsaAesKeyWrap::new(HashAlgo::sha256(), 32);
                    let wrapped = Encrypter::encrypt_vec(
                        &mut wrapper,
                        &public,
                        &helper::random_bytes::<32>(),
                    )
                    .expect("wrap AES-256 key");
                    // The DDI pre-encode hook handles the RSA ciphertext byte order.
                    (
                        unwrapping.key_id,
                        MborByteArray::from_slice(&wrapped).expect("wrapped key"),
                    )
                },
                |dev, (key_id, wrapped)| {
                    helper_rsa_unwrap(
                        dev,
                        Some(session_id),
                        rev,
                        *key_id,
                        *wrapped,
                        DdiKeyClass::Aes,
                        DdiRsaCryptoPadding::Oaep,
                        DdiHashAlgorithm::Sha256,
                        helper_key_properties(DdiKeyUsage::EncryptDecrypt, DdiKeyAvailability::App),
                    )
                    .map(|resp| resp.data.key_id)
                },
            );
        },
    );
}
