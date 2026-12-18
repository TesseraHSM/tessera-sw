// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Vault capacity regression across resource counts and backends.

use test_with_tracing::test;
use tsra_ddi::*;
use tsra_ddi_mbor_types::*;

use super::common::*;

/// P-256 private keys that fit in an empty vault table.
///
/// This regression expects an 8192-byte vault table: 1024 bytes for 128 metadata
/// entries, 128 bytes for the allocation bitmap, and 7040 bytes for attributes and keys.
///
/// Each P-256 private key uses 32 attribute bytes plus a 32-byte scalar, already
/// aligned to 8 bytes. Thus 7040 / 64 = 110 keys fit per table. Keep this
/// expectation independent of PAL constants so changes to either implementation
/// cannot silently change the expected capacity.
const EXPECTED_KEYS_PER_TABLE: usize = 110;

/// Setup footprint, measured in 64-byte P-256 private-key allocations.
///
/// Setup uses 1216 bytes: identity key (80), establish-credential and
/// session-encryption keys (176 each), masking key (112), session (120), and
/// RSA-2048 unwrapping key (552). Thus 1216 / 64 = 19 key allocations are
/// consumed once per partition, not once per table.
const SETUP_KEY_EQUIVALENTS: usize = 19;

#[test(api_rev_at_most(1, 1))]
fn test_ecc_generate_vault_capacity() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            let rev = Some(selected_api_rev());
            let resp = helper_get_device_info(dev, None, rev);
            assert!(
                resp.is_ok(),
                "GetDeviceInfo failed: {:?}",
                resp.as_ref().err()
            );
            let tables = usize::from(resp.unwrap().data.tables);
            assert!(tables > 0, "GetDeviceInfo reported zero vault tables");
            let expected_keys = (EXPECTED_KEYS_PER_TABLE * tables) - SETUP_KEY_EQUIVALENTS;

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
            let mut keys = Vec::with_capacity(expected_keys);
            for index in 0..expected_keys {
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
                expected_keys + 1,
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
                "Vault capacity verified: {tables} tables, {expected_keys} P-256 keys, \
                 key {} rejected with NotEnoughSpace; cleanup and reallocation succeeded",
                expected_keys + 1,
            );
        },
    );
}
