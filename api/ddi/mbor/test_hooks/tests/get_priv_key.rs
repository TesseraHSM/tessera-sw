// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the `TestAction::GetPrivKey` FIPS-validation hook.
//!
//! These generate a key on the device and read its private material back
//! with `GetPrivKey`. They only run on a device whose firmware is built
//! with `fips_validation_hooks`; [`common::has_test_capabilities`] checks
//! it first, on the setup session, and skips the case otherwise.
//!
#![allow(clippy::unwrap_used)]

mod common;
#[path = "helper/get_priv_key.rs"]
mod helper;

use common::*;
use helper::*;
use test_with_tracing::test;
use tsra_crypto::EccCurve;
use tsra_crypto::HashAlgo;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_test_hooks::helper_get_priv_key;
use tsra_ddi_mbor_test_hooks::TEST_CAP_FIPS_VALIDATION_HOOKS;
use tsra_ddi_mbor_types::DdiAesKeySize;
use tsra_ddi_mbor_types::DdiKeyType;
use tsra_ddi_mbor_types::DdiStatus;

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_aes_get_and_validate_key() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let key_id = create_aes_key(dev, session_id);
            let (key_type, raw_key) = retrieve_private_key(dev, session_id, key_id);
            assert_eq!(key_type, DdiKeyType::Aes128);
            assert_eq!(raw_key.len(), 16);

            let plaintext = [0x5a; 32];
            let ciphertext = aes_encrypt_hardware(dev, session_id, key_id, &plaintext);
            assert_eq!(aes_decrypt_local(&raw_key, &ciphertext), plaintext);
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_aes_bulk_get_and_validate_key() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let resp =
                generate_aes_bulk_256_key(dev, session_id, DdiAesKeySize::AesGcmBulk256Unapproved);
            if matches!(
                &resp,
                Err(DdiError::DdiStatus(
                    DdiStatus::InvalidArg | DdiStatus::UnsupportedCmd
                ))
            ) {
                println!("AES-GCM bulk key generation is not supported by this firmware.");
                return;
            }
            assert!(
                resp.is_ok(),
                "Unexpected AES-GCM bulk generation error: {resp:?}"
            );
            let resp = resp.unwrap();

            let get_resp = helper_get_priv_key(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                resp.data.key_id,
            );
            assert!(matches!(
                get_resp,
                Err(DdiError::DdiStatus(DdiStatus::InvalidKeyType))
            ));
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_secret_get_and_validate_key() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let (secret_key_id1, secret_key_id2) =
                create_ecdh_secrets(session_id, dev, DdiKeyType::Secret256);
            let (key_type1, secret1) = retrieve_private_key(dev, session_id, secret_key_id1);
            let (key_type2, secret2) = retrieve_private_key(dev, session_id, secret_key_id2);

            assert_eq!(key_type1, DdiKeyType::Secret256);
            assert_eq!(key_type2, DdiKeyType::Secret256);
            assert_eq!(secret1, secret2);
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_get_privkey() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let (private_key_id, public_key) = generate_ecc_key(dev, session_id);
            let (key_type, mut private_key) = retrieve_private_key(dev, session_id, private_key_id);
            assert_eq!(key_type, DdiKeyType::Ecc256Private);
            assert_eq!(private_key.len(), 32);

            private_key.reverse();
            let signature = ecc_sign_local(private_key, EccCurve::P256, &DIGEST);
            assert!(ecc_verify_local(&signature, &public_key, &DIGEST));
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_get_privkey_key_not_found() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let probe_key = generate_ecc_key(dev, session_id).0;
            helper_get_priv_key(dev, Some(session_id), Some(selected_api_rev()), probe_key)
                .unwrap();

            let resp = helper_get_priv_key(dev, Some(session_id), Some(selected_api_rev()), 9999);
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(DdiStatus::KeyNotFound))
            ));
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_get_privkey_deleted_key() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let private_key_id = generate_ecc_key(dev, session_id).0;
            helper_get_priv_key(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                private_key_id,
            )
            .unwrap();

            helper_delete_key(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                private_key_id,
            )
            .unwrap();
            let resp = helper_get_priv_key(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                private_key_id,
            );
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(DdiStatus::KeyNotFound))
            ));
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_get_privkey_no_session() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let private_key_id = generate_ecc_key(dev, session_id).0;
            helper_get_priv_key(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                private_key_id,
            )
            .unwrap();

            let resp = helper_get_priv_key(dev, None, Some(selected_api_rev()), private_key_id);

            assert!(resp.is_err(), "resp {:?}", resp);
            assert!(
                matches!(
                    resp.as_ref().unwrap_err(),
                    DdiError::DdiStatus(DdiStatus::FileHandleSessionIdDoesNotMatch)
                ),
                "Expected FileHandleSessionIdDoesNotMatch error, got {:?}",
                resp
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_get_privkey_incorrect_session() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let private_key_id = generate_ecc_key(dev, session_id).0;
            helper_get_priv_key(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                private_key_id,
            )
            .unwrap();

            let resp = helper_get_priv_key(dev, Some(20), Some(selected_api_rev()), private_key_id);
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(
                    DdiStatus::FileHandleSessionIdDoesNotMatch
                ))
            ));
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_var_hmac_sha256() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            validate_variable_hmac_key(
                dev,
                session_id,
                DdiKeyType::VarHmac256,
                32,
                33,
                HashAlgo::sha256(),
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_var_hmac_sha384() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            validate_variable_hmac_key(
                dev,
                session_id,
                DdiKeyType::VarHmac384,
                48,
                81,
                HashAlgo::sha384(),
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_var_hmac_sha512() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            validate_variable_hmac_key(
                dev,
                session_id,
                DdiKeyType::VarHmac512,
                64,
                65,
                HashAlgo::sha512(),
            );
        },
    );
}
