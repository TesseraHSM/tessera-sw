// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Suite-private helpers for the negative PCT integration tests: getting the
//! partition's unwrapping key while the firmware reports it pending.

use std::thread;
use std::time::Duration;
use std::time::Instant;

use tsra_ddi::*;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_types::*;

use crate::common::*;

/// Upper bound on waiting for the unwrapping key to stop being pending, as in
/// the DDI test suite.
pub(super) const UNWRAPPING_KEY_WAIT: Duration = Duration::from_secs(30 * 60);

/// Interval between `GetUnwrappingKey` retries while the key is pending.
pub(super) const UNWRAPPING_KEY_RETRY: Duration = Duration::from_secs(5);

/// Send `GetUnwrappingKey` until the firmware stops reporting the key pending,
/// or until [`UNWRAPPING_KEY_WAIT`] has passed, and return the last response.
pub(super) fn poll_unwrapping_key(
    dev: &mut <DdiTest as Ddi>::Dev,
    sess_id: u16,
) -> DdiResult<DdiGetUnwrappingKeyCmdResp> {
    let deadline = Instant::now() + UNWRAPPING_KEY_WAIT;
    loop {
        let resp =
            helper_get_unwrapping_key(dev, Some(sess_id), Some(DdiApiRev { major: 1, minor: 0 }));
        if !matches!(
            resp,
            Err(DdiError::DdiStatus(DdiStatus::PendingKeyGeneration))
        ) || Instant::now() >= deadline
        {
            return resp;
        }
        println!("Unwrapping key pending, retrying after {UNWRAPPING_KEY_RETRY:?}");
        thread::sleep(UNWRAPPING_KEY_RETRY);
    }
}

/// Get the partition's unwrapping key, waiting while the firmware reports it
/// pending. Fails on any other error, or if the key isn't ready in time.
///
/// Returns the key id, the DER public key and the masked key.
pub(super) fn get_unwrapping_key(
    dev: &mut <DdiTest as Ddi>::Dev,
    sess_id: u16,
) -> (u16, Vec<u8>, MborByteArray<1024>) {
    let resp = poll_unwrapping_key(dev, sess_id);
    assert!(resp.is_ok(), "GetUnwrappingKey failed: {resp:?}");
    let resp = resp.unwrap();
    assert!(!resp.data.masked_key.is_empty());

    (
        resp.data.key_id,
        resp.data.pub_key.der.as_slice().to_vec(),
        resp.data.masked_key,
    )
}
