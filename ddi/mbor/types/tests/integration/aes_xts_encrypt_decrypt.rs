// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(test)]

use test_with_tracing::test;
use tsra_crypto::*;
use tsra_ddi::*;
use tsra_ddi_mbor_types::*;

use super::common::*;

#[test]
fn test_aes_xts_encrypt_decrypt() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            let resp = helper_close_session(
                dev,
                Some(session_id),
                Some(DdiApiRev { major: 1, minor: 0 }),
            );
            assert!(resp.is_ok(), "resp: {:?}", resp);

            let (encrypted_credential, pub_key) = encrypt_userid_pin_for_open_session(
                dev,
                TEST_CRED_ID,
                TEST_CRED_PIN,
                TEST_SESSION_SEED,
            );

            let resp = helper_open_session(
                dev,
                None,
                Some(DdiApiRev { major: 1, minor: 0 }),
                encrypted_credential,
                pub_key,
            );
            assert!(resp.is_ok(), "resp: {:?}", resp);
            let resp = resp.unwrap();
            let app_sess_id = resp.data.sess_id;
            let short_app_sess_id = resp.data.short_app_id;

            // generate AES 256 bulk key 1
            let resp = generate_aes_bulk_256_key(dev, &app_sess_id, DdiAesKeySize::AesXtsBulk256);
            assert!(resp.is_ok(), "resp: {:?}", resp);
            let resp = resp.unwrap();

            assert!(resp.data.bulk_key_id.is_some());
            let key_id1_aes_bulk_256 = resp.data.bulk_key_id.unwrap() as u32;

            // generate AES 256 bulk key 2
            let resp = generate_aes_bulk_256_key(dev, &app_sess_id, DdiAesKeySize::AesXtsBulk256);
            assert!(resp.is_ok(), "resp: {:?}", resp);
            let resp = resp.unwrap();

            assert!(resp.data.bulk_key_id.is_some());
            let key_id2_aes_bulk_256 = resp.data.bulk_key_id.unwrap() as u32;

            // set up requests for the xts encrypt operations
            // A bulk IO carries at most 16 KiB.
            let data = vec![1; 16384];
            let tweak = [0x4; 16usize];
            let data_len = data.len();

            // setup params for encrypt operation
            let tsra_fp_xts_params = DdiAesXtsParams {
                key_id1: key_id1_aes_bulk_256,
                key_id2: key_id2_aes_bulk_256,
                data_unit_len: data_len,
                session_id: app_sess_id,
                short_app_id: short_app_sess_id,
                tweak,
            };

            // execute encrypt operation
            let resp =
                dev.exec_op_fp_xts(DdiAesOp::Encrypt, tsra_fp_xts_params.clone(), data.clone());

            assert!(resp.is_ok(), "resp: {:?}", resp);
            let encrypted_resp = resp.unwrap();

            // ensure encrypted data length is the same as the original data
            // ensure encrypted data is different from original data
            assert_eq!(encrypted_resp.data.len(), data.len());
            assert_ne!(data, encrypted_resp.data);

            // execute decrypt operation
            let resp = dev.exec_op_fp_xts(
                DdiAesOp::Decrypt,
                tsra_fp_xts_params.clone(),
                encrypted_resp.data.clone(),
            );

            assert!(resp.is_ok(), "resp: {:?}", resp);
            let decrypted_resp = resp.unwrap();

            assert_eq!(decrypted_resp.data.len(), data.len());
            assert_eq!(decrypted_resp.data, data);

            // Close App Session
            let resp = helper_close_session(
                dev,
                Some(app_sess_id),
                Some(DdiApiRev { major: 1, minor: 0 }),
            );
            assert!(resp.is_ok(), "resp: {:?}", resp);
        },
    );
}

#[test]
fn test_aes_xts_rejects_mixed_key_availability() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            let (session_id, short_app_id) = reopen_session_with_short_app_id(dev, session_id);
            let rev = Some(DdiApiRev { major: 1, minor: 0 });
            let generate = |availability| {
                let resp = helper_aes_generate(
                    dev,
                    Some(session_id),
                    rev,
                    DdiAesKeySize::AesXtsBulk256,
                    helper_key_properties(DdiKeyUsage::EncryptDecrypt, availability),
                )
                .expect("generate XTS key");
                u32::from(resp.data.bulk_key_id.expect("XTS bulk key ID"))
            };
            let app = generate(DdiKeyAvailability::App);
            let session = generate(DdiKeyAvailability::Session);
            assert_ne!(app, session);

            for (key_id1, key_id2) in [(app, session), (session, app)] {
                let params = DdiAesXtsParams {
                    key_id1,
                    key_id2,
                    data_unit_len: 512,
                    session_id,
                    short_app_id,
                    tweak: std::array::from_fn(|i| i as u8),
                };
                for op in [DdiAesOp::Encrypt, DdiAesOp::Decrypt] {
                    let src: Vec<u8> = (0..512u32).map(|i| i as u8).collect();
                    // Pre-filled with bytes the operation cannot produce from `src`,
                    // so any device write into the destination is detected.
                    let untouched: Vec<u8> = src.iter().map(|b| !b).collect();
                    let mut dst = untouched.clone();
                    let mut fips_approved = false;
                    let result = dev.exec_op_fp_xts_slice(
                        op,
                        params.clone(),
                        &src,
                        &mut dst,
                        &mut fips_approved,
                    );
                    // The DDI error carries only the completion status; the bulk
                    // crate tests pin its `DIFFERENT_EPHEMERAL_FLAGS` detail.
                    let invalid_field = u32::from(tsra_fw_hsm_bulk::sts::INVALID_FIELD_XTS);
                    assert!(
                        matches!(result, Err(DdiError::FpError(sts)) if sts == invalid_field),
                        "expected invalid XTS field for keys {key_id1}/{key_id2}, got {result:?}"
                    );
                    assert_eq!(dst, untouched, "rejected XTS IO must transfer no bytes");
                    assert!(!fips_approved);
                }
            }
            close_app_session(dev, session_id);
        },
    );
}

#[test]
fn test_aes_xts_encrypt_with_identical_key_content() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            let resp = helper_close_session(
                dev,
                Some(session_id),
                Some(DdiApiRev { major: 1, minor: 0 }),
            );
            assert!(resp.is_ok(), "resp: {:?}", resp);

            let (encrypted_credential, pub_key) = encrypt_userid_pin_for_open_session(
                dev,
                TEST_CRED_ID,
                TEST_CRED_PIN,
                TEST_SESSION_SEED,
            );

            let resp = helper_open_session(
                dev,
                None,
                Some(DdiApiRev { major: 1, minor: 0 }),
                encrypted_credential,
                pub_key,
            );
            assert!(resp.is_ok(), "resp: {:?}", resp);
            let resp = resp.unwrap();

            let app_sess_id = resp.data.sess_id;
            let short_app_sess_id = resp.data.short_app_id;

            // generate AES 256 bulk key; 32 bytes of random data
            let mut buf = [0u8; 32];
            let buf = &mut buf;
            let _ = Rng::rand_bytes(buf);

            // set AES 256 bulk key 2 == key 1
            // import key 1
            let resp = rsa_secure_import_key(
                dev,
                Some(app_sess_id),
                Some(DdiApiRev { major: 1, minor: 0 }),
                buf.as_slice(),
                DdiKeyClass::AesXtsBulk,
                DdiKeyUsage::EncryptDecrypt,
            );

            assert!(resp.is_ok(), "resp {:?}", resp);

            let resp = resp.unwrap();
            assert!(resp.data.bulk_key_id.is_some());
            let key_id1_aes_bulk_256 = resp.data.bulk_key_id.unwrap() as u32;

            // import key 2
            let resp = rsa_secure_import_key(
                dev,
                Some(app_sess_id),
                Some(DdiApiRev { major: 1, minor: 0 }),
                buf.as_slice(),
                DdiKeyClass::AesXtsBulk,
                DdiKeyUsage::EncryptDecrypt,
            );

            assert!(resp.is_ok(), "resp {:?}", resp);

            let resp = resp.unwrap();
            assert!(resp.data.bulk_key_id.is_some());
            let key_id2_aes_bulk_256 = resp.data.bulk_key_id.unwrap() as u32;

            assert_ne!(key_id1_aes_bulk_256, key_id2_aes_bulk_256);

            // set up requests for the xts encrypt operations
            // A bulk IO carries at most 16 KiB.
            let data = vec![1; 16384];
            let tweak = [0x4; 16usize];
            let data_len = data.len();

            // setup params for encrypt operation
            let tsra_fp_xts_params: DdiAesXtsParams = DdiAesXtsParams {
                key_id1: key_id1_aes_bulk_256,
                key_id2: key_id2_aes_bulk_256,
                data_unit_len: data_len,
                session_id: app_sess_id,
                short_app_id: short_app_sess_id,
                tweak,
            };

            // execute encrypt operation
            let resp =
                dev.exec_op_fp_xts(DdiAesOp::Encrypt, tsra_fp_xts_params.clone(), data.clone());

            assert!(resp.is_err(), "resp: {:?}", resp);

            // Close App Session
            let resp = helper_close_session(
                dev,
                Some(app_sess_id),
                Some(DdiApiRev { major: 1, minor: 0 }),
            );
            assert!(resp.is_ok(), "resp: {:?}", resp);
        },
    );
}

#[test]
fn test_aes_xts_encrypt_with_gcm_key_in_the_mix() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            let resp = helper_close_session(
                dev,
                Some(session_id),
                Some(DdiApiRev { major: 1, minor: 0 }),
            );
            assert!(resp.is_ok(), "resp: {:?}", resp);

            let (encrypted_credential, pub_key) = encrypt_userid_pin_for_open_session(
                dev,
                TEST_CRED_ID,
                TEST_CRED_PIN,
                TEST_SESSION_SEED,
            );

            let resp = helper_open_session(
                dev,
                None,
                Some(DdiApiRev { major: 1, minor: 0 }),
                encrypted_credential,
                pub_key,
            );
            assert!(resp.is_ok(), "resp: {:?}", resp);
            let resp = resp.unwrap();

            let app_sess_id = resp.data.sess_id;
            let short_app_sess_id = resp.data.short_app_id;

            // generate AES 256 bulk key; 32 bytes of random data
            let mut buf = [0u8; 32];
            let buf = &mut buf;
            let _ = Rng::rand_bytes(buf);

            let mut gcm_key_buf = [0u8; 32];
            let gcm_key_buf = &mut gcm_key_buf;
            let _ = Rng::rand_bytes(gcm_key_buf);

            // set AES 256 bulk key 2 == key 1
            // import key 1
            let resp = rsa_secure_import_key(
                dev,
                Some(app_sess_id),
                Some(DdiApiRev { major: 1, minor: 0 }),
                buf.as_slice(),
                DdiKeyClass::AesXtsBulk,
                DdiKeyUsage::EncryptDecrypt,
            );

            assert!(resp.is_ok(), "resp {:?}", resp);

            let resp = resp.unwrap();
            assert!(resp.data.bulk_key_id.is_some());
            let key_id1_aes_bulk_256 = resp.data.bulk_key_id.unwrap() as u32;

            // import key 2
            let resp = rsa_secure_import_key(
                dev,
                Some(app_sess_id),
                Some(DdiApiRev { major: 1, minor: 0 }),
                gcm_key_buf.as_slice(),
                DdiKeyClass::AesGcmBulkUnapproved,
                DdiKeyUsage::EncryptDecrypt,
            );

            assert!(resp.is_ok(), "resp {:?}", resp);

            let resp = resp.unwrap();
            assert!(resp.data.bulk_key_id.is_some());
            let key_id2_aes_bulk_256 = resp.data.bulk_key_id.unwrap() as u32;

            assert_ne!(key_id1_aes_bulk_256, key_id2_aes_bulk_256);

            // set up requests for the xts encrypt operations
            // A bulk IO carries at most 16 KiB.
            let data = vec![1; 16384];
            let tweak = [0x4; 16usize];
            let data_len = data.len();

            // setup params for encrypt operation
            let tsra_fp_xts_params: DdiAesXtsParams = DdiAesXtsParams {
                key_id1: key_id1_aes_bulk_256,
                key_id2: key_id2_aes_bulk_256,
                data_unit_len: data_len,
                session_id: app_sess_id,
                short_app_id: short_app_sess_id,
                tweak,
            };

            // execute encrypt operation
            let resp =
                dev.exec_op_fp_xts(DdiAesOp::Encrypt, tsra_fp_xts_params.clone(), data.clone());

            assert!(resp.is_err(), "resp: {:?}", resp);

            // Close App Session
            let resp = helper_close_session(
                dev,
                Some(app_sess_id),
                Some(DdiApiRev { major: 1, minor: 0 }),
            );
            assert!(resp.is_ok(), "resp: {:?}", resp);
        },
    );
}
