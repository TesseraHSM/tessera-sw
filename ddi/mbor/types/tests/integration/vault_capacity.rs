// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Vault capacity regression across resource counts and backends.

use test_with_tracing::test;
use tsra_ddi_mbor_types::*;

use super::common::*;

/// The vault holds exactly [`expected_p256_key_capacity`] App-scoped P-256
/// keys, rejects the next one with `NotEnoughSpace`, frees the space when the
/// keys are deleted, and keeps the unwrapping key throughout.
#[test(api_rev_at_most(1, 1))]
fn test_ecc_generate_vault_capacity() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            let rev = Some(selected_api_rev());

            // Obtain this key before filling the vault: backends may provision
            // it in the background or create it lazily.
            let (unwrapping_key_id, unwrapping_pub_key, _) = get_unwrapping_key(dev, session_id);

            let keys = fill_vault_with_app_p256_keys(dev, session_id);

            for key_id in &keys {
                let resp = helper_delete_key(dev, Some(session_id), rev, *key_id);
                assert!(
                    resp.is_ok(),
                    "deleting a retained P-256 key failed: {:?}",
                    resp.as_ref().err()
                );
            }
            let resp = helper_ecc_generate_key_pair(
                dev,
                Some(session_id),
                rev,
                DdiEccCurve::P256,
                helper_key_properties(DdiKeyUsage::SignVerify, DdiKeyAvailability::App),
            );
            assert!(
                resp.is_ok(),
                "allocation after cleanup failed: {:?}",
                resp.as_ref().err()
            );
            let key_id = resp.unwrap().data.private_key_id;
            let resp = helper_delete_key(dev, Some(session_id), rev, key_id);
            assert!(
                resp.is_ok(),
                "deleting the replacement P-256 key failed: {:?}",
                resp.as_ref().err()
            );

            let (key_id, pub_key, _) = get_unwrapping_key(dev, session_id);
            assert_eq!(key_id, unwrapping_key_id);
            assert_eq!(pub_key, unwrapping_pub_key);
            println!(
                "Vault capacity verified: {} P-256 keys, key {} rejected with NotEnoughSpace; \
                 cleanup and reallocation succeeded",
                keys.len(),
                keys.len() + 1,
            );
        },
    );
}
