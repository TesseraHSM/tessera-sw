// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the `TestAction::RawKeyImport` FIPS-validation hook.
//!
//! These drive raw key material into the device and read it back with
//! `GetPrivKey`. They only run on a device whose firmware is built with
//! `fips_validation_hooks`; [`common::has_test_capabilities`] checks it
//! first, on the setup session, and skips the case otherwise.
//!
#![allow(clippy::unwrap_used)]

mod common;
#[path = "helper/raw_key_import.rs"]
mod helper;

use common::*;
use helper::*;
use test_with_tracing::test;
use tsra_crypto::Rng;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_test_hooks::helper_raw_key_import;
use tsra_ddi_mbor_test_hooks::TEST_CAP_FIPS_VALIDATION_HOOKS;
use tsra_ddi_mbor_types::DdiKeyAvailability;
use tsra_ddi_mbor_types::DdiKeyType;
use tsra_ddi_mbor_types::DdiKeyUsage;
use tsra_ddi_mbor_types::DdiStatus;

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_invalid_session() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let key = [0x5au8; 32];
            let properties = helper_key_properties(DdiKeyUsage::Derive, DdiKeyAvailability::App);
            let resp = helper_raw_key_import(
                dev,
                Some(5),
                Some(selected_api_rev()),
                &key,
                DdiKeyType::Secret256,
                properties,
            );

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
fn test_raw_key_import_secret256() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let mut key = [0u8; 32];
            Rng::rand_bytes(&mut key).unwrap();
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::Secret256,
                DdiKeyUsage::Derive,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_secret384() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let mut key = [0u8; 48];
            Rng::rand_bytes(&mut key).unwrap();
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::Secret384,
                DdiKeyUsage::Derive,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_secret521() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let mut key = [0u8; 68];
            Rng::rand_bytes(&mut key).unwrap();
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::Secret521,
                DdiKeyUsage::Derive,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_hmacsha256() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let mut key = [0u8; 32];
            Rng::rand_bytes(&mut key).unwrap();
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::HmacSha256,
                DdiKeyUsage::SignVerify,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_hmacsha384() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let mut key = [0u8; 48];
            Rng::rand_bytes(&mut key).unwrap();
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::HmacSha384,
                DdiKeyUsage::SignVerify,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_hmacsha512() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let mut key = [0u8; 64];
            Rng::rand_bytes(&mut key).unwrap();
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::HmacSha512,
                DdiKeyUsage::SignVerify,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_var_hmacsha256() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let mut selector = [0u8; 1];
            Rng::rand_bytes(&mut selector).unwrap();
            let mut key = vec![0u8; 32 + selector[0] as usize % 33];
            Rng::rand_bytes(&mut key).unwrap();
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::VarHmac256,
                DdiKeyUsage::SignVerify,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_var_hmacsha384() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let mut selector = [0u8; 1];
            Rng::rand_bytes(&mut selector).unwrap();
            let mut key = vec![0u8; 48 + selector[0] as usize % 81];
            Rng::rand_bytes(&mut key).unwrap();
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::VarHmac384,
                DdiKeyUsage::SignVerify,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_var_hmacsha512() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let mut selector = [0u8; 1];
            Rng::rand_bytes(&mut selector).unwrap();
            let mut key = vec![0u8; 64 + selector[0] as usize % 65];
            Rng::rand_bytes(&mut key).unwrap();
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::VarHmac512,
                DdiKeyUsage::SignVerify,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_invalid_key_availability() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            expect_import_error(
                dev,
                session_id,
                DdiKeyType::Secret256,
                DdiKeyUsage::Derive,
                DdiKeyAvailability::Session,
                DdiStatus::InvalidArg,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_invalid_key_type_aes_bulk_key() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            expect_import_error(
                dev,
                session_id,
                DdiKeyType::AesGcmBulk256Unapproved,
                DdiKeyUsage::EncryptDecrypt,
                DdiKeyAvailability::App,
                DdiStatus::InvalidKeyType,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_invalid_key_type_rsa3kprivate() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            expect_import_error(
                dev,
                session_id,
                DdiKeyType::Rsa3kPrivate,
                DdiKeyUsage::Unwrap,
                DdiKeyAvailability::App,
                DdiStatus::InvalidKeyType,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_unwrapping_key() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let key = rsa2k_private_key();
            let properties = helper_key_properties(DdiKeyUsage::Unwrap, DdiKeyAvailability::App);
            let resp = helper_raw_key_import(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                &key,
                DdiKeyType::Rsa2kPrivate,
                properties,
            )
            .unwrap()
            .data;

            assert_ne!(resp.key_id, 0);
            assert!(!resp.masked_key.is_empty());
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_invalid_key_usage() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            expect_rsa2k_import_error(
                dev,
                session_id,
                DdiKeyUsage::SignVerify,
                DdiStatus::InvalidPermissions,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_rsa2k_decrypt_unsupported_key_usage() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            expect_rsa2k_import_error(
                dev,
                session_id,
                DdiKeyUsage::EncryptDecrypt,
                DdiStatus::InvalidPermissions,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_invalid_key_type_rsa4kprivate() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            expect_import_error(
                dev,
                session_id,
                DdiKeyType::Rsa4kPrivate,
                DdiKeyUsage::Unwrap,
                DdiKeyAvailability::App,
                DdiStatus::InvalidKeyType,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_aes256_unsupported_key() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            expect_import_error(
                dev,
                session_id,
                DdiKeyType::Aes256,
                DdiKeyUsage::EncryptDecrypt,
                DdiKeyAvailability::App,
                DdiStatus::InvalidKeyType,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_multiple_keys_and_validate() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let mut key1 = [0u8; 32];
            let mut key2 = [0u8; 32];
            Rng::rand_bytes(&mut key1).unwrap();
            Rng::rand_bytes(&mut key2).unwrap();

            import_and_verify(
                dev,
                session_id,
                &key1,
                DdiKeyType::Secret256,
                DdiKeyUsage::Derive,
            );
            import_and_verify(
                dev,
                session_id,
                &key2,
                DdiKeyType::Secret256,
                DdiKeyUsage::Derive,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_no_session() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let key = [0x5au8; 32];
            let properties = helper_key_properties(DdiKeyUsage::Derive, DdiKeyAvailability::App);
            let resp = helper_raw_key_import(
                dev,
                None,
                Some(selected_api_rev()),
                &key,
                DdiKeyType::Secret256,
                properties,
            );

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
fn test_raw_key_import_fixed_hmac_rejects_derive() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            expect_import_error(
                dev,
                session_id,
                DdiKeyType::HmacSha256,
                DdiKeyUsage::Derive,
                DdiKeyAvailability::App,
                DdiStatus::InvalidPermissions,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_fixed_hmac_readback_normalizes_type_and_preserves_bytes() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let key = [0x5au8; 32];
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::HmacSha256,
                DdiKeyUsage::SignVerify,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_fixed_hmac_masked_key_round_trip_normalizes_type() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let key = [0x5au8; 32];
            let properties =
                helper_key_properties(DdiKeyUsage::SignVerify, DdiKeyAvailability::App);
            let imported = helper_raw_key_import(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                &key,
                DdiKeyType::HmacSha256,
                properties,
            )
            .unwrap()
            .data;

            let (key_id, bulk_key_id, public_key) = helper_get_new_key_id_from_unmask(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                imported.key_id,
                imported.masked_key,
            )
            .unwrap();

            assert!(bulk_key_id.is_none());
            assert!(public_key.is_none());

            let stored = tsra_ddi_mbor_test_hooks::helper_get_priv_key(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                key_id,
            )
            .unwrap()
            .data;
            assert_eq!(stored.key_kind, DdiKeyType::VarHmac256);
            assert_eq!(stored.key_data.as_slice(), key);
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_fixed_hmac_rejects_noncanonical_lengths() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let properties =
                helper_key_properties(DdiKeyUsage::SignVerify, DdiKeyAvailability::App);
            for (key_type, invalid_len) in [
                (DdiKeyType::HmacSha256, 31),
                (DdiKeyType::HmacSha256, 33),
                (DdiKeyType::HmacSha384, 47),
                (DdiKeyType::HmacSha384, 49),
                (DdiKeyType::HmacSha512, 63),
                (DdiKeyType::HmacSha512, 65),
            ] {
                let key = vec![0x5au8; invalid_len];
                let resp = helper_raw_key_import(
                    dev,
                    Some(session_id),
                    Some(selected_api_rev()),
                    &key,
                    key_type,
                    properties,
                );
                assert!(
                    matches!(resp, Err(DdiError::DdiStatus(DdiStatus::InvalidArg))),
                    "{key_type:?} must reject {invalid_len}-byte input: {resp:?}",
                );
            }
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_var_hmac_readback_preserves_type_and_bytes() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let key = [0x5au8; 33];
            import_and_verify(
                dev,
                session_id,
                &key,
                DdiKeyType::VarHmac256,
                DdiKeyUsage::SignVerify,
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_raw_key_import_rsa2k_rejects_replacement() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let key = rsa2k_private_key();
            let properties = helper_key_properties(DdiKeyUsage::Unwrap, DdiKeyAvailability::App);
            helper_raw_key_import(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                &key,
                DdiKeyType::Rsa2kPrivate,
                properties,
            )
            .unwrap();

            let properties = helper_key_properties(DdiKeyUsage::Unwrap, DdiKeyAvailability::App);
            let resp = helper_raw_key_import(
                dev,
                Some(session_id),
                Some(selected_api_rev()),
                &key,
                DdiKeyType::Rsa2kPrivate,
                properties,
            );
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(DdiStatus::InvalidArg))
            ));
        },
    );
}
