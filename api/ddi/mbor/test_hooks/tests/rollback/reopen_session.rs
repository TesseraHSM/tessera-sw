// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Requires Uno firmware with `tsra_test_hooks` and exclusive partition access.
//! Simulates migration with NSSR, preserving both native handles and session IDs.
//! Firmware without `tsra_test_hooks` is skipped by the capability check that
//! runs first on the setup session; that session is then closed and the
//! partition erased before the test provisions its own state.
//!
//! Test flow:
//! 1. Provision the partition and open control and target sessions on separate
//!    handles with distinct seeds. Retain partition and session recovery blobs.
//! 2. Simulate migration with NSSR and restore provisioning using the saved
//!    partition material, keeping both original handles and logical session IDs.
//! 3. Reopen the control session and prepare the target credentials. Arm
//!    TriggerIoFailure from the control session, then immediately reopen the
//!    target using its original seed and session BMK; expect InvalidKeyType
//!    after recreation. Close the control session.
//! 4. Probe the target with a session-scoped AES request and expect
//!    SessionNeedsRenegotiation, confirming rollback restored its prior state.
//!    Verify the nonce changed and replaying the failed reopen returns NonceMismatch.
//! 5. Retry with fresh credentials but the same seed, session BMK, and logical ID.
//!    Require a successful reopen with that original ID and a nonempty BMK.
//! 6. Close remaining sessions, also attempting cleanup if an assertion panics.

use std::panic::AssertUnwindSafe;

use test_with_tracing::test;
use tsra_cred_encrypt::DeviceCredKey;
use tsra_ddi::Ddi;
use tsra_ddi::DdiDev;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

use crate::common::*;
use crate::helper;

fn establish_with_bmk(
    dev: &<DdiTest as Ddi>::Dev,
    masked_bk3: MborByteArray<1024>,
    bmk: MborByteArray<1024>,
) -> MborByteArray<1024> {
    let rev = helper::api_rev();
    let key = helper_get_establish_cred_encryption_key(dev, None, rev)
        .expect("get provisioning encryption key");
    let nonce = key.data.nonce;
    let transport = DeviceCredKey::new(&key.data.pub_key, nonce).expect("credential transport");
    let (encryption_key, public) = transport
        .create_credential_key_from_der(&TEST_ECC_384_PRIVATE_KEY)
        .expect("credential encryption key");
    let encrypted = encryption_key
        .encrypt_establish_credential(TEST_CRED_ID, TEST_CRED_PIN, nonce)
        .expect("encrypt provisioning credential");
    let (signature, pota_public) = helper_get_pota_endorsement(dev);
    helper_establish_credential(
        dev,
        None,
        rev,
        encrypted,
        public,
        masked_bk3,
        bmk,
        MborByteArray::from_slice(&[]).expect("empty unwrapping key"),
        MborByteArray::from_slice(&signature).expect("POTA signature"),
        DdiDerPublicKey {
            der: MborByteArray::from_slice(&pota_public).expect("POTA public key"),
            key_kind: DdiKeyType::Ecc384Public,
        },
    )
    .expect("establish or restore provisioning")
    .data
    .bmk
}

#[test]
fn test_reopen_session_with_rollback_after_migration() {
    if !helper::api_rev_supported() {
        return;
    }
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, ddi, path, session_id| {
            if !helper::api_rev_supported()
                || !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS)
            {
                return;
            }
            common_cleanup(dev, ddi, path, Some(session_id));
            let dev2 = ddi.open_dev(path).expect("open second native handle");
            let setup_dev = ddi.open_dev(path).expect("open provisioning handle");
            let rev = helper::api_rev();
            let mut first_id = None;
            let mut second_id = None;
            let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
                let masked_bk3 = helper_get_or_init_bk3(&setup_dev);
                let partition_bmk = establish_with_bmk(
                    &setup_dev,
                    masked_bk3,
                    MborByteArray::from_slice(&[]).expect("empty initial BMK"),
                );
                let first_seed = TEST_SESSION_SEED;
                let mut second_seed = first_seed;
                second_seed[0] ^= 1;
                let (credential, public) = encrypt_userid_pin_for_open_session(
                    &setup_dev,
                    TEST_CRED_ID,
                    TEST_CRED_PIN,
                    first_seed,
                );
                let first = helper_open_session(dev, None, rev, credential, public)
                    .expect("open control session");
                first_id = Some(first.data.sess_id);
                let (credential, public) = encrypt_userid_pin_for_open_session(
                    &setup_dev,
                    TEST_CRED_ID,
                    TEST_CRED_PIN,
                    second_seed,
                );
                let second = helper_open_session(&dev2, None, rev, credential, public)
                    .expect("open target session");
                second_id = Some(second.data.sess_id);
                assert_ne!(first_id, second_id);

                dev.erase().expect("simulate migration with NSSR");
                let _ = establish_with_bmk(dev, masked_bk3, partition_bmk);
                let (credential, public) = encrypt_userid_pin_for_open_session(
                    dev,
                    TEST_CRED_ID,
                    TEST_CRED_PIN,
                    first_seed,
                );
                let control = helper_reopen_session(
                    dev,
                    first.data.sess_id,
                    rev,
                    credential,
                    public,
                    first.data.bmk_session,
                )
                .expect("reopen control session");
                assert_eq!(control.hdr.sess_id, first_id);
                assert_eq!(control.hdr.op, DdiOp::ReopenSession);
                assert_eq!(control.hdr.status, DdiStatus::Success);
                assert!(!control.data.bmk_session.is_empty());

                let (credential, public) = encrypt_userid_pin_for_open_session(
                    &dev2,
                    TEST_CRED_ID,
                    TEST_CRED_PIN,
                    second_seed,
                );
                let nonce = credential.nonce;
                // The armed failure is consumed by the partition's next IO.
                helper::arm_io_failure(dev, first.data.sess_id);
                let failed = helper_reopen_session(
                    &dev2,
                    second.data.sess_id,
                    rev,
                    credential.clone(),
                    public.clone(),
                    second.data.bmk_session,
                );
                helper_close_session(dev, first_id, rev).expect("close control session");
                first_id = None;
                assert!(
                    matches!(failed, Err(DdiError::DdiStatus(DdiStatus::InvalidKeyType))),
                    "expected failure after recreation, got {failed:?}"
                );
                let session_probe = helper_aes_generate(
                    &dev2,
                    second_id,
                    rev,
                    DdiAesKeySize::Aes256,
                    helper_key_properties(DdiKeyUsage::EncryptDecrypt, DdiKeyAvailability::Session),
                );
                assert!(
                    matches!(
                        session_probe,
                        Err(DdiError::DdiStatus(DdiStatus::SessionNeedsRenegotiation))
                    ),
                    "rollback must restore the session to NeedsRenegotiation: {session_probe:?}"
                );
                let next_nonce = helper_get_session_encryption_key(&dev2, None, rev)
                    .expect("nonce after rollback")
                    .data
                    .nonce;
                assert_ne!(next_nonce, nonce, "rollback must not restore the nonce");
                let replay = helper_reopen_session(
                    &dev2,
                    second.data.sess_id,
                    rev,
                    credential,
                    public,
                    second.data.bmk_session,
                );
                assert!(
                    matches!(replay, Err(DdiError::DdiStatus(DdiStatus::NonceMismatch))),
                    "consumed credentials must not be replayable: {replay:?}"
                );

                let (credential, public) = encrypt_userid_pin_for_open_session(
                    &dev2,
                    TEST_CRED_ID,
                    TEST_CRED_PIN,
                    second_seed,
                );
                let recovered = helper_reopen_session(
                    &dev2,
                    second.data.sess_id,
                    rev,
                    credential,
                    public,
                    second.data.bmk_session,
                )
                .expect("fresh-nonce retry with original seed, BMK and logical ID");
                assert_eq!(recovered.hdr.sess_id, second_id);
                assert_eq!(recovered.data.sess_id, second.data.sess_id);
                assert_eq!(recovered.hdr.op, DdiOp::ReopenSession);
                assert_eq!(recovered.hdr.status, DdiStatus::Success);
                assert!(!recovered.data.bmk_session.is_empty());
            }));

            let mut cleanup_errors = Vec::new();
            if let Some(id) = first_id {
                if let Err(err) = helper_close_session(dev, Some(id), rev) {
                    cleanup_errors.push(err);
                }
            }
            if let Some(id) = second_id {
                if let Err(err) = helper_close_session(&dev2, Some(id), rev) {
                    cleanup_errors.push(err);
                }
            }
            if let Err(payload) = outcome {
                std::panic::resume_unwind(payload);
            }
            assert!(
                cleanup_errors.is_empty(),
                "Session cleanup: {cleanup_errors:?}"
            );
        },
    );
}
