// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared capacity checks for the native rollback tests.
//! Each test returns before setup when [`api_rev_supported`] rejects the
//! selected API revision, then calls [`has_test_capabilities`] on its setup
//! session and returns when the firmware lacks `tsra_test_hooks`, so these
//! helpers treat TriggerIoFailure as supported. Commands use the revision
//! selected by [`api_rev`].
//!
//! Test flow:
//! 1. Prepare and track command-specific input keys, then create outputs until
//!    the vault is full (NotEnoughSpace or DefragmentationNeeded). Retain one output and delete another to free an allocation.
//! 2. Arm TriggerIoFailure and require InvalidKeyType
//!    from the next creation.
//! 3. Retry in the same session: exactly one creation must succeed before
//!    the vault is full again, checking rollback before teardown can hide leaks.
//! 4. Run the caller's retained/recovered-key verification. The ordinary AES
//!    wrapper uses encrypt/decrypt round trips; bulk tests supply their own checks.
//! 5. Attempt deletion of every tracked output and input, including on panic.
#![allow(dead_code)]

use std::panic::AssertUnwindSafe;
use std::time::Duration;
use std::time::Instant;

use tsra_ddi::Ddi;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_types::*;

use crate::common::*;

/// Lowest and highest API revisions served by the MBOR interface.
const MBOR_API_REV_MIN: DdiApiRev = DdiApiRev { major: 1, minor: 0 };
const MBOR_API_REV_MAX: DdiApiRev = DdiApiRev { major: 1, minor: 1 };

/// API revision selected by `api_rev` in `TSRA_TEST_ARGS`, as for the API
/// tests. An unset `api_rev` selects revision 1.1.
///
/// # Panics
///
/// Panics if `TSRA_TEST_ARGS` is invalid.
pub fn api_rev() -> Option<DdiApiRev> {
    let (major, minor) = ddi_sock_server::TestArgs::from_env()
        .api_rev_parts()
        .unwrap_or((1, 1));
    Some(DdiApiRev { major, minor })
}

/// Whether the selected API revision is served over MBOR. Tests skip other
/// revisions, such as 2.x.
pub fn api_rev_supported() -> bool {
    let rev = api_rev().expect("API revision");
    let supported = (MBOR_API_REV_MIN..=MBOR_API_REV_MAX).contains(&rev);
    if !supported {
        println!(
            "skipping: API revision {}.{} is not served over MBOR",
            rev.major, rev.minor
        );
    }
    supported
}

/// The vault cannot fit another key of this size. On a fragmented vault the
/// firmware reports DefragmentationNeeded instead of NotEnoughSpace.
pub fn vault_full(err: &DdiError) -> bool {
    matches!(
        err,
        DdiError::DdiStatus(DdiStatus::NotEnoughSpace | DdiStatus::DefragmentationNeeded)
    )
}

pub fn check_key_rollback<T>(
    dev: &mut <DdiTest as Ddi>::Dev,
    session_id: u16,
    setup: impl FnOnce(&<DdiTest as Ddi>::Dev, &mut Vec<u16>) -> T,
    create: impl Fn(&<DdiTest as Ddi>::Dev, &T) -> Result<u16, DdiError>,
) {
    check_key_rollback_with_verify(
        dev,
        session_id,
        setup,
        create,
        |key_id| key_id,
        |dev, _, retained, recovered| {
            assert_aes_key(dev, session_id, retained);
            assert_aes_key(dev, session_id, recovered);
        },
    );
}

pub fn check_key_rollback_with_verify<T, K: Copy + std::fmt::Debug>(
    dev: &mut <DdiTest as Ddi>::Dev,
    session_id: u16,
    setup: impl FnOnce(&<DdiTest as Ddi>::Dev, &mut Vec<u16>) -> T,
    create: impl Fn(&<DdiTest as Ddi>::Dev, &T) -> Result<K, DdiError>,
    key_id: impl Fn(K) -> u16,
    verify: impl Fn(&<DdiTest as Ddi>::Dev, &T, K, K),
) {
    let rev = api_rev();
    let mut input_keys = Vec::new();
    let mut keys = Vec::new();
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let input = setup(dev, &mut input_keys);
        let mut full = false;
        // Key IDs are u16; exceeding their namespace is not exhaustion.
        for _ in 0..=u16::MAX {
            match create(dev, &input) {
                Ok(key_id) => keys.push(key_id),
                Err(err) if vault_full(&err) => {
                    full = true;
                    break;
                }
                Err(err) => panic!("Unexpected key creation error: {err:?}"),
            }
        }
        assert!(full, "Vault did not reach its capacity limit");
        assert!(keys.len() >= 2, "Need retained and reclaimable output keys");
        let retained = keys[0];
        let released = *keys.last().expect("reclaimable key");
        helper_delete_key(dev, Some(session_id), rev, key_id(released))
            .expect("free one allocation");
        keys.pop();

        arm_io_failure(dev, session_id);

        let failed = create(dev, &input);
        if let Ok(key_id) = &failed {
            keys.push(*key_id);
        }
        assert!(
            matches!(failed, Err(DdiError::DdiStatus(DdiStatus::InvalidKeyType))),
            "Expected post-create injected failure, got {failed:?}"
        );

        let recovered = create(dev, &input).expect("rollback must reclaim the allocation");
        keys.push(recovered);
        let full_again = create(dev, &input);
        if let Ok(key_id) = &full_again {
            keys.push(*key_id);
        }
        assert!(
            full_again.as_ref().is_err_and(vault_full),
            "Expected exactly one reclaimed allocation, got {full_again:?}"
        );
        verify(dev, &input, retained, recovered);
    }));

    // Attempt every deletion before resuming an assertion panic.
    let cleanup_errors: Vec<_> = keys
        .into_iter()
        .map(key_id)
        .chain(input_keys)
        .filter_map(|key_id| helper_delete_key(dev, Some(session_id), rev, key_id).err())
        .collect();
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
    assert!(cleanup_errors.is_empty(), "Key cleanup: {cleanup_errors:?}");
}

/// Arms TriggerIoFailure for the partition's next IO. Callers have already
/// passed [`has_test_capabilities`], so any error fails the test.
pub fn arm_io_failure(dev: &mut <DdiTest as Ddi>::Dev, session_id: u16) {
    let resp = helper_test_action_cmd(dev, session_id, TestActionRequest::TriggerIoFailure);
    assert_eq!(
        resp.expect("arm rollback injection").hdr.status,
        DdiStatus::Success
    );
}

pub fn kdf_input(dev: &<DdiTest as Ddi>::Dev, session_id: u16, keys: &mut Vec<u16>) -> u16 {
    let rev = api_rev();
    let properties = helper_key_properties(DdiKeyUsage::Derive, DdiKeyAvailability::App);
    let input =
        helper_ecc_generate_key_pair(dev, Some(session_id), rev, DdiEccCurve::P256, properties)
            .expect("generate KDF input ECC key");
    keys.push(input.data.private_key_id);
    let peer =
        helper_ecc_generate_key_pair(dev, Some(session_id), rev, DdiEccCurve::P256, properties)
            .expect("generate peer ECC key");
    keys.push(peer.data.private_key_id);
    let secret = helper_ecdh_key_exchange(
        dev,
        Some(session_id),
        rev,
        input.data.private_key_id,
        MborByteArray::from_slice(peer.data.pub_key.der.as_slice()).expect("peer public key"),
        DdiKeyType::Secret256,
        properties,
    )
    .expect("derive KDF input secret");
    keys.push(secret.data.key_id);
    secret.data.key_id
}

/// How long to wait for the device to generate its unwrapping key.
const UNWRAPPING_KEY_TIMEOUT: Duration = Duration::from_secs(120);

/// Interval between unwrapping-key polls while generation is pending.
const UNWRAPPING_KEY_POLL: Duration = Duration::from_millis(100);

/// Polls GetUnwrappingKey until the device has generated the key.
pub fn wait_for_unwrapping_key(
    dev: &<DdiTest as Ddi>::Dev,
    session_id: u16,
    rev: Option<DdiApiRev>,
) -> DdiGetUnwrappingKeyResp {
    let deadline = Instant::now() + UNWRAPPING_KEY_TIMEOUT;
    loop {
        match helper_get_unwrapping_key(dev, Some(session_id), rev) {
            Ok(resp) => return resp.data,
            Err(DdiError::DdiStatus(DdiStatus::PendingKeyGeneration))
                if Instant::now() < deadline =>
            {
                std::thread::sleep(UNWRAPPING_KEY_POLL);
            }
            Err(err) => panic!("Unwrapping key unavailable: {err:?}"),
        }
    }
}

/// `N` random bytes for test inputs.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    tsra_crypto::Rng::rand_bytes(&mut buf).expect("generate random test data");
    buf
}

pub fn assert_aes_key(dev: &<DdiTest as Ddi>::Dev, session_id: u16, key_id: u16) {
    let rev = api_rev();
    let plaintext: [u8; 16] = random_bytes();
    let iv = MborByteArray::from_slice(&random_bytes::<16>()).expect("AES IV");
    let encrypted = helper_aes_encrypt_decrypt(
        dev,
        Some(session_id),
        rev,
        key_id,
        DdiAesOp::Encrypt,
        MborByteArray::from_slice(&plaintext).expect("AES plaintext"),
        iv,
    )
    .expect("retained AES key must encrypt");
    let decrypted = helper_aes_encrypt_decrypt(
        dev,
        Some(session_id),
        rev,
        key_id,
        DdiAesOp::Decrypt,
        encrypted.data.msg,
        iv,
    )
    .expect("retained AES key must decrypt");
    assert_eq!(decrypted.data.msg.as_slice(), plaintext);
}

pub fn measure_aes_capacity(dev: &<DdiTest as Ddi>::Dev, session_id: u16) -> usize {
    let rev = api_rev();
    let mut keys = Vec::new();
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for _ in 0..=u16::MAX {
            match helper_aes_generate(
                dev,
                Some(session_id),
                rev,
                DdiAesKeySize::Aes256,
                helper_key_properties(DdiKeyUsage::EncryptDecrypt, DdiKeyAvailability::App),
            ) {
                Ok(resp) => keys.push(resp.data.key_id),
                Err(err) if vault_full(&err) => return keys.len(),
                Err(err) => panic!("Unexpected capacity probe error: {err:?}"),
            }
        }
        panic!("Vault did not reach its capacity limit");
    }));
    let cleanup_errors: Vec<_> = keys
        .into_iter()
        .filter_map(|key_id| helper_delete_key(dev, Some(session_id), rev, key_id).err())
        .collect();
    let capacity = match outcome {
        Ok(capacity) => capacity,
        Err(payload) => std::panic::resume_unwind(payload),
    };
    assert!(
        cleanup_errors.is_empty(),
        "Probe cleanup: {cleanup_errors:?}"
    );
    capacity
}
