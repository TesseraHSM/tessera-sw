// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Single-resource vault capacity regression across backends.

use test_with_tracing::test;
use tsra_ddi::*;
use tsra_ddi_mbor_types::*;

use super::common::*;

/// Expected P-256 capacity for the single-resource test workload.
/// Allocation beyond this count must return NotEnoughSpace.
/// Keep independent of PAL constants to detect capacity drift.
const EXPECTED_KEYS: usize = 91;

#[test]
fn test_ecc_generate_single_resource_capacity() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            let rev = Some(DdiApiRev { major: 1, minor: 0 });
            let resp = helper_get_device_info(dev, None, rev);
            assert!(
                resp.is_ok(),
                "GetDeviceInfo failed: {:?}",
                resp.as_ref().err()
            );
            let tables = resp.unwrap().data.tables;
            if tables != 1 {
                println!(
                    "skipping: single-resource vault capacity test: device has {tables} tables"
                );
                return;
            }

            // Obtain this key before filling the vault: backends may provision
            // it in the background or create it lazily.
            let (unwrapping_key_id, unwrapping_pub_key, _) = get_unwrapping_key(dev, session_id);

            let generate_key = || {
                helper_ecc_generate_key_pair(
                    dev,
                    Some(session_id),
                    rev,
                    DdiEccCurve::P256,
                    helper_key_properties(DdiKeyUsage::SignVerify, DdiKeyAvailability::App),
                )
            };
            let mut keys = Vec::with_capacity(EXPECTED_KEYS);
            for index in 0..EXPECTED_KEYS {
                let resp = generate_key();
                assert!(
                    resp.is_ok(),
                    "P-256 key {} failed: {:?}",
                    index + 1,
                    resp.as_ref().err()
                );
                keys.push(resp.unwrap().data.private_key_id);
            }

            let resp = generate_key();
            assert!(
                matches!(&resp, Err(DdiError::DdiStatus(DdiStatus::NotEnoughSpace))),
                "P-256 key {} must fail with NotEnoughSpace, got {:?}",
                EXPECTED_KEYS + 1,
                resp.as_ref().map(|_| ())
            );

            for key_id in keys {
                let resp = helper_delete_key(dev, Some(session_id), rev, key_id);
                assert!(
                    resp.is_ok(),
                    "deleting a retained P-256 key failed: {:?}",
                    resp.as_ref().err()
                );
            }
            let resp = generate_key();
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
                "Single-resource vault capacity verified: {EXPECTED_KEYS} P-256 keys, \
                 key {} rejected with NotEnoughSpace; cleanup and reallocation succeeded",
                EXPECTED_KEYS + 1,
            );
        },
    );
}
