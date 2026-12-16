// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Requires Uno firmware with `tsra_test_hooks` and exclusive partition access.
//! Capacity is checked before session cleanup so teardown cannot hide a leak.
//! Firmware without `tsra_test_hooks` is skipped by the capability check that
//! runs first on the setup session.
//!
//! Test flow:
//! 1. Establish a fresh credential and open a session, then generate app-scoped
//!    signing key pairs until the vault is full.
//! 2. Keep an existing key and delete another to free one key-pair allocation.
//! 3. Arm TriggerIoFailure and generate again. Expect InvalidKeyType after key
//!    creation, requiring rollback of the attempt-owned key pair.
//! 4. Retry in the same session: one generation must succeed and the next must
//!    report vault full, proving exactly one allocation was reclaimed.
//! 5. Sign a digest with the retained key to check it survived rollback.
//! 6. Delete every generated key, also attempting cleanup if an assertion panics.

use std::panic::AssertUnwindSafe;

use test_with_tracing::test;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

use crate::common::*;
use crate::helper;

#[test]
fn test_ecc_generate_with_rollback_after_exhaust_keys() {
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
            let generate = |dev: &<DdiTest as tsra_ddi::Ddi>::Dev| {
                helper_ecc_generate_key_pair(
                    dev,
                    Some(session_id),
                    rev,
                    DdiEccCurve::P256,
                    helper_key_properties(DdiKeyUsage::SignVerify, DdiKeyAvailability::App),
                )
            };
            let mut keys = Vec::new();
            let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
                let mut full = false;
                // Key IDs are u16; exceeding their namespace is not exhaustion.
                for _ in 0..=u16::MAX {
                    match generate(dev) {
                        Ok(resp) => keys.push(resp.data.private_key_id),
                        Err(err) if helper::vault_full(&err) => {
                            full = true;
                            break;
                        }
                        Err(err) => panic!("Unexpected ECC generation error: {err:?}"),
                    }
                }
                assert!(full, "Vault did not reach its capacity limit");
                assert!(
                    keys.len() >= 2,
                    "Need a retained key and a reclaimable slot"
                );

                let released = *keys.last().expect("full vault has generated keys");
                helper_delete_key(dev, Some(session_id), rev, released)
                    .expect("free one ECC allocation");
                keys.pop();

                helper::arm_io_failure(dev, session_id);

                let failed = generate(dev);
                if let Ok(resp) = &failed {
                    keys.push(resp.data.private_key_id);
                }
                assert!(
                    matches!(failed, Err(DdiError::DdiStatus(DdiStatus::InvalidKeyType))),
                    "Expected post-create injected failure, got {failed:?}"
                );

                // Without undo this fails: the injected command leaked the slot.
                let recovered = generate(dev).expect("rollback must reclaim the ECC allocation");
                keys.push(recovered.data.private_key_id);
                let full_again = generate(dev);
                if let Ok(resp) = &full_again {
                    keys.push(resp.data.private_key_id);
                }
                assert!(
                    full_again.as_ref().is_err_and(helper::vault_full),
                    "Expected exactly one reclaimed allocation, got {full_again:?}"
                );

                helper_ecc_sign(
                    dev,
                    Some(session_id),
                    rev,
                    keys[0],
                    MborByteArray::from_slice(&helper::random_bytes::<32>())
                        .expect("SHA-256 digest"),
                    DdiHashAlgorithm::Sha256,
                )
                .expect("rollback must preserve an existing ECC key");
            }));

            // Attempt every deletion even if an assertion above failed.
            let cleanup_errors: Vec<_> = keys
                .into_iter()
                .filter_map(|key_id| helper_delete_key(dev, Some(session_id), rev, key_id).err())
                .collect();
            if let Err(payload) = outcome {
                std::panic::resume_unwind(payload);
            }
            assert!(cleanup_errors.is_empty(), "Key cleanup: {cleanup_errors:?}");
        },
    );
}
