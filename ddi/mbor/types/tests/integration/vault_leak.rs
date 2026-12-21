// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Vault-leak regression: a partition reset must release every vault key.
//!
//! # Background
//!
//! A key generated with [`DdiKeyAvailability::App`] is not bound to any
//! session. Deleting a session's keys (`CloseSession`, or the per-session
//! cleanup a partition Disable performs) therefore never releases it; only
//! an explicit `DeleteKey` or a wipe of the whole vault does.
//!
//! Both partition resets must therefore wipe the whole vault:
//!
//! | Host event                               | Firmware action                |
//! |------------------------------------------|--------------------------------|
//! | Controller reset / driver reload         | partition Disable, then Enable |
//! | NSSR ([`DdiDev::erase`], live migration) | partition Migrate              |
//!
//! If a reset keeps App-scoped keys, they leak: their vault space (and, for
//! bulk keys with the `bulk_crypto` firmware, their fast-path engine key
//! slots) is never returned, and their key IDs stay usable after the
//! credential has been reset and re-established.
//!
//! Both resets keep established sessions reserved for renegotiation: an
//! in-session command fails with `SessionNeedsRenegotiation` until the host
//! reopens the session (`ReopenSession`) or closes it. App-scoped keys are
//! restored by unmasking their masked key blobs once the credential has
//! been re-established with the partition BMK.
//!
//! # Tests
//!
//! | Test                                                 | Reset            | Checks                                  |
//! |------------------------------------------------------|------------------|-----------------------------------------|
//! | [`test_ctrl_reset_releases_app_keys`]                | controller reset | App P-256 keys released                 |
//! | [`test_nssr_releases_app_keys`]                      | NSSR             | control for the test above              |
//! | [`test_ctrl_reset_releases_bulk_keys`]               | controller reset | App bulk keys and engine slots released |
//! | [`test_repeated_ctrl_resets_release_app_keys`]       | 3 × controller   | no per-reset (internal key) leak        |
//! | [`test_ctrl_reset_restores_app_key_from_masked_key`] | controller reset | masked App key restorable afterwards    |
//!
//! Reopening a session after a controller reset is covered by
//! `reopen_session::test_reopen_session_after_ctrl_reset`.
//!
//! # Backends
//!
//! The controller reset is the driver's level-two abort with a controller
//! Disable/Enable (`DdiNixDev::ctrl_reset` / `DdiWinDev::ctrl_reset`) on
//! hardware, and the socket `CtrlReset` frame on the simulator. Every test
//! runs on either transport, with either fast-path firmware. The
//! controller-reset tests are skipped when `TSRA_USE_TPM` is set, because
//! the reset also deletes the TPM-provisioned sealed BK3 (see
//! [`controller_reset`]); the NSSR test still runs.

use test_with_tracing::test;
use tsra_ddi::*;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_types::*;

use super::common::*;

/// SHA-256-sized digest signed by the tests.
const DIGEST: [u8; 32] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
];

/// Kind of App-scoped key a scenario fills the vault with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AppKeys {
    /// P-256 signing keys: vault space only.
    EccP256,
    /// AES-256 GCM bulk keys: vault space, plus a fast-path engine key slot
    /// each with the `bulk_crypto` firmware.
    AesBulk256,
}

impl AppKeys {
    fn name(self) -> &'static str {
        match self {
            Self::EccP256 => "App P-256 key",
            Self::AesBulk256 => "App AES-256 GCM bulk key",
        }
    }

    fn fill(self, dev: &<DdiTest as Ddi>::Dev, session_id: u16) -> Vec<u16> {
        match self {
            Self::EccP256 => fill_vault_with_app_keys(dev, session_id),
            Self::AesBulk256 => fill_vault_with_bulk_keys(dev, session_id),
        }
    }
}

/// Signs [`DIGEST`] with `key_id` in `session_id`.
fn sign(dev: &<DdiTest as Ddi>::Dev, session_id: u16, key_id: u16) -> DdiResult<DdiEccSignCmdResp> {
    helper_ecc_sign(
        dev,
        Some(session_id),
        Some(selected_api_rev()),
        key_id,
        MborByteArray::from_slice(&DIGEST).unwrap(),
        DdiHashAlgorithm::Sha256,
    )
}

/// Asserts that `session_id` survived the reset reserved for
/// renegotiation: an in-session command is refused with
/// `SessionNeedsRenegotiation`. `GetUnwrappingKey` is used because it
/// creates no key, so a full vault cannot mask the status.
fn assert_session_needs_renegotiation(
    dev: &<DdiTest as Ddi>::Dev,
    session_id: u16,
    reset_name: &str,
) {
    let resp = helper_get_unwrapping_key(dev, Some(session_id), Some(selected_api_rev()));
    assert!(
        matches!(
            &resp,
            Err(DdiError::DdiStatus(DdiStatus::SessionNeedsRenegotiation))
        ),
        "an in-session command after the {reset_name} must fail with \
         SessionNeedsRenegotiation, got {:?}",
        resp.as_ref().map(|_| ())
    );
}

/// Establishes the test credential and opens a new session, returning its
/// ID.
///
/// [`common_setup`] cannot be used after the reset under test: it erases
/// the device first, and that NSSR would wipe any leaked keys and hide the
/// leak. Establishing the credential may fail if the reset kept it, as in
/// `common_setup`; opening the session must succeed either way.
fn open_session_after_reset(dev: &mut <DdiTest as Ddi>::Dev, ddi: &DdiTest, path: &str) -> u16 {
    let mut setup_dev = ddi.open_dev(path).unwrap();
    let _ =
        helper_common_establish_credential_no_unwrap(&mut setup_dev, TEST_CRED_ID, TEST_CRED_PIN);

    let (encrypted_credential, pub_key) = encrypt_userid_pin_for_open_session(
        &setup_dev,
        TEST_CRED_ID,
        TEST_CRED_PIN,
        TEST_SESSION_SEED,
    );
    let resp = helper_open_session(
        dev,
        None,
        Some(selected_api_rev()),
        encrypted_credential,
        pub_key,
    );
    assert!(
        resp.is_ok(),
        "opening a session after the reset failed: {resp:?}"
    );
    resp.unwrap().hdr.sess_id.unwrap()
}

/// Re-establishes the credential with the partition BMK saved by
/// [`common_setup_for_lm`] and reopens its session under the same ID, as a
/// host recovering from a reset does.
fn reestablish_and_reopen(dev: &mut <DdiTest as Ddi>::Dev, setup: &LMSetupResult) {
    let _ = helper_common_establish_credential_with_bmk(
        dev,
        TEST_CRED_ID,
        TEST_CRED_PIN,
        setup.masked_bk3,
        setup.partition_bmk,
        MborByteArray::from_slice(&[]).expect("empty masked unwrapping key"),
    );
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(dev, TEST_CRED_ID, TEST_CRED_PIN, setup.random_seed);
    let resp = helper_reopen_session(
        dev,
        setup.session_id,
        Some(selected_api_rev()),
        encrypted_credential,
        pub_key,
        setup.session_bmk,
    );
    assert!(
        resp.is_ok(),
        "ReopenSession after the reset failed: {resp:?}"
    );
    assert_eq!(
        resp.unwrap().data.sess_id,
        setup.session_id,
        "ReopenSession must reuse the session ID"
    );
}

/// Fills the vault with `kind` keys, then applies `reset` `cycles` times;
/// after each reset checks that the earlier keys are gone and that the
/// vault holds exactly as many again.
///
/// Each cycle:
///
/// 1. Applies `reset` while the vault is full.
/// 2. Asserts the session survived reserved for renegotiation, then closes
///    it, establishes the credential and opens a new session.
/// 3. For P-256 keys, asserts that signing with every earlier key fails
///    with `KeyNotFound`. Bulk keys have no non-destructive probe, so for
///    them the refill count alone detects the leak.
/// 4. Refills the vault and asserts it took exactly as many keys as the
///    first fill. A shortfall is the number of key slots leaked.
///
/// Repeating the reset catches a leak of internal keys too (identity,
/// enable-time, masking or session keys recreated on every Enable), which
/// would shrink each refill a little further.
///
/// `session_id` is the session opened by [`common_setup`]; `reset_name`
/// labels the assertion messages.
#[allow(clippy::too_many_arguments)]
fn assert_reset_releases_app_keys(
    dev: &mut <DdiTest as Ddi>::Dev,
    ddi: &DdiTest,
    path: &str,
    session_id: u16,
    reset: fn(&<DdiTest as Ddi>::Dev) -> DdiResult<()>,
    reset_name: &str,
    kind: AppKeys,
    cycles: usize,
) {
    // The unwrapping key is imported on first use. Import it before each
    // fill so every fill starts with the same internal keys and measures the
    // same free space.
    get_unwrapping_key(dev, session_id);
    let mut keys = kind.fill(dev, session_id);
    let capacity = keys.len();
    assert!(
        capacity > 0,
        "no {} fit before the {reset_name}",
        kind.name()
    );

    let mut session_id = session_id;
    for cycle in 1..=cycles {
        let resp = reset(dev);
        assert!(
            resp.is_ok(),
            "{reset_name} {cycle}/{cycles} failed: {resp:?}"
        );

        // The reset keeps the session reserved for renegotiation; release
        // it and authenticate afresh, as the host does after a reset.
        assert_session_needs_renegotiation(dev, session_id, reset_name);
        let resp = helper_close_session(dev, Some(session_id), Some(selected_api_rev()));
        assert!(
            resp.is_ok(),
            "closing the session after {reset_name} {cycle}/{cycles} failed: {resp:?}"
        );
        session_id = open_session_after_reset(dev, ddi, path);

        // The internal keys recreated after the reset take the same low slots
        // as before, so every earlier App key ID must now be free. Checked
        // before the refill, whose allocations a leak would make fail first.
        if kind == AppKeys::EccP256 {
            for &key_id in &keys {
                let resp = sign(dev, session_id, key_id);
                assert!(
                    matches!(&resp, Err(DdiError::DdiStatus(DdiStatus::KeyNotFound))),
                    "App key {key_id:#x} must be KeyNotFound after {reset_name} \
                     {cycle}/{cycles}, got {:?}",
                    resp.as_ref().map(|_| ())
                );
            }
        }

        // A leak that filled the vault leaves no room to re-import the
        // unwrapping key; report that as the leak it is.
        let resp = helper_get_unwrapping_key(dev, Some(session_id), Some(selected_api_rev()));
        assert!(
            !matches!(&resp, Err(DdiError::DdiStatus(DdiStatus::NotEnoughSpace))),
            "{reset_name} {cycle}/{cycles} leaked vault space: no room left to \
             re-import the unwrapping key"
        );
        get_unwrapping_key(dev, session_id);
        keys = kind.fill(dev, session_id);
        assert_eq!(
            keys.len(),
            capacity,
            "{reset_name} {cycle}/{cycles} leaked {} of {capacity} {} slots",
            capacity.saturating_sub(keys.len()),
            kind.name()
        );
    }

    delete_keys(dev, session_id, &keys);
    let resp = helper_close_session(dev, Some(session_id), Some(selected_api_rev()));
    assert!(resp.is_ok(), "closing the last session failed: {resp:?}");
    println!(
        "{cycles} {reset_name}(s) released all {capacity} {}s each time",
        kind.name()
    );
}

/// A controller reset must release every App-scoped P-256 key.
///
/// The firmware sees the controller reset as a partition Disable followed by
/// an Enable, the same sequence as a driver reload. Disable must wipe the
/// whole vault, not only the keys bound to sessions; a firmware that deletes
/// only session-bound keys fails here with "App key ... still signs after
/// controller reset 1/1".
///
/// Skipped when `TSRA_USE_TPM` is set (see [`controller_reset`]).
#[test(api_rev_at_most(1, 1))]
fn test_ctrl_reset_releases_app_keys() {
    if skip_controller_reset_with_tpm() {
        return;
    }
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, ddi, path, session_id| {
            assert_reset_releases_app_keys(
                dev,
                ddi,
                path,
                session_id,
                controller_reset,
                "controller reset",
                AppKeys::EccP256,
                1,
            );
        },
    );
}

/// Control for [`test_ctrl_reset_releases_app_keys`]: an NSSR must release
/// every App-scoped P-256 key.
///
/// The firmware sees the NSSR as a partition Migrate, which wipes the whole
/// vault. Running the same scenario confirms the check itself, so a failure
/// of the controller-reset test points at the Disable/Enable path rather
/// than at the test.
#[test(api_rev_at_most(1, 1))]
fn test_nssr_releases_app_keys() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, ddi, path, session_id| {
            assert_reset_releases_app_keys(
                dev,
                ddi,
                path,
                session_id,
                |dev| dev.erase(),
                "NSSR",
                AppKeys::EccP256,
                1,
            );
        },
    );
}

/// A controller reset must release every App-scoped bulk key, including its
/// fast-path engine key slot.
///
/// With the `bulk_crypto` firmware each bulk key also holds one of a few
/// engine key slots per table, which run out long before the vault does, so
/// a leak of those slots is invisible to the P-256 test. Without
/// `bulk_crypto`, bulk keys are stored only in the vault and the test checks
/// vault space. The test needs no knowledge of the firmware: the fill stops
/// at whichever limit is reached and the refill must match it. Only bulk key
/// creation is used, never bulk encryption, which the non-`bulk_crypto`
/// firmware does not support.
///
/// Skipped when `TSRA_USE_TPM` is set (see [`controller_reset`]).
#[test(api_rev_at_most(1, 1))]
fn test_ctrl_reset_releases_bulk_keys() {
    if skip_controller_reset_with_tpm() {
        return;
    }
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, ddi, path, session_id| {
            assert_reset_releases_app_keys(
                dev,
                ddi,
                path,
                session_id,
                controller_reset,
                "controller reset",
                AppKeys::AesBulk256,
                1,
            );
        },
    );
}

/// Back-to-back controller resets must each release every App-scoped key
/// without shrinking the vault.
///
/// Every Enable recreates the partition's internal keys (identity copy,
/// establish-credential and session-encryption keys), and every new
/// credential and session adds a masking and session key. If any of them
/// survived its Disable, each cycle would fit fewer App keys than the last.
/// Three cycles with a full vault make such a slow leak visible.
///
/// Skipped when `TSRA_USE_TPM` is set (see [`controller_reset`]).
#[test(api_rev_at_most(1, 1))]
fn test_repeated_ctrl_resets_release_app_keys() {
    if skip_controller_reset_with_tpm() {
        return;
    }
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, ddi, path, session_id| {
            assert_reset_releases_app_keys(
                dev,
                ddi,
                path,
                session_id,
                controller_reset,
                "controller reset",
                AppKeys::EccP256,
                3,
            );
        },
    );
}

/// After a controller reset, a host must be able to restore an App-scoped
/// key from its masked key blob.
///
/// Because Disable wipes the vault, the key ID returned at generation no
/// longer works, and the masked key blob is the only way back to the key.
/// The test generates an App-scoped P-256 key, applies the controller reset,
/// re-establishes the credential with the partition BMK, reopens the session
/// and unmasks the blob. The restored key must report the original public
/// key and produce signatures that verify under it.
///
/// Skipped when `TSRA_USE_TPM` is set (see [`controller_reset`]).
#[test(api_rev_at_most(1, 1))]
fn test_ctrl_reset_restores_app_key_from_masked_key() {
    if skip_controller_reset_with_tpm() {
        return;
    }
    ddi_dev_test(
        |_, _, _| 0,
        common_cleanup,
        |dev, ddi, path, _session_id| {
            let setup = common_setup_for_lm(dev, ddi, path);

            let resp = helper_ecc_generate_key_pair(
                dev,
                Some(setup.session_id),
                Some(selected_api_rev()),
                DdiEccCurve::P256,
                helper_key_properties(DdiKeyUsage::SignVerify, DdiKeyAvailability::App),
            );
            assert!(resp.is_ok(), "generating the App key failed: {resp:?}");
            let generated = resp.unwrap().data;

            let resp = controller_reset(dev);
            assert!(resp.is_ok(), "controller reset failed: {resp:?}");
            reestablish_and_reopen(dev, &setup);

            // The vault was wiped, so the old ID must no longer name a key.
            let resp = sign(dev, setup.session_id, generated.private_key_id);
            assert!(
                matches!(&resp, Err(DdiError::DdiStatus(DdiStatus::KeyNotFound))),
                "App key {:#x} must be KeyNotFound after the controller reset, got {:?}",
                generated.private_key_id,
                resp.as_ref().map(|_| ())
            );

            let resp = helper_unmask_key(
                dev,
                Some(setup.session_id),
                Some(selected_api_rev()),
                generated.masked_key,
            );
            assert!(resp.is_ok(), "unmasking the App key failed: {resp:?}");
            let restored = resp.unwrap().data;
            let restored_pub_key = restored
                .pub_key
                .expect("unmasked ECC key must return its public key");
            assert_eq!(
                restored_pub_key.der.as_slice(),
                generated.pub_key.der.as_slice(),
                "the restored key must have the original public key"
            );

            let resp = sign(dev, setup.session_id, restored.key_id);
            assert!(
                resp.is_ok(),
                "signing with the restored key failed: {resp:?}"
            );
            let signature = resp.unwrap().data.signature;
            let mut digest = [0u8; 96];
            digest[..DIGEST.len()].copy_from_slice(&DIGEST);
            assert!(
                ecc_verify_local_openssl(
                    signature.as_slice(),
                    &generated.pub_key,
                    digest,
                    DIGEST.len()
                ),
                "the restored key's signature must verify under the original public key"
            );

            let resp = helper_delete_key(
                dev,
                Some(setup.session_id),
                Some(selected_api_rev()),
                restored.key_id,
            );
            assert!(resp.is_ok(), "deleting the restored key failed: {resp:?}");
            let resp = helper_close_session(dev, Some(setup.session_id), Some(selected_api_rev()));
            assert!(resp.is_ok(), "closing the session failed: {resp:?}");
        },
    );
}
