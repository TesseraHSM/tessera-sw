// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The provider suite against a legacy (API 1.0) partition.

#![cfg(windows)]

mod common;

common::suite::mode_suite!(common::legacy;
    provider_metadata,
    fips_policy_matches_mode,
    enumeration_matches_mode,
    wrong_provider_name_is_rejected,
    ecdsa_sign_verify_every_curve,
    ecdsa_generic_algorithm_takes_curve_property,
    ecdh_agreement_needs_matching_keys,
    aes_block_and_stream_modes_round_trip,
    aes_iv_chains_across_calls,
    aes_rejects_bad_parameters,
    aes_gcm_authenticates,
    aes_xts_round_trip,
    hmac_sign_verify,
    persisted_key_lifecycle,
    every_key_type_persists,
    machine_and_user_scopes_are_separate,
    masked_backup_restores_same_key,
    tampered_or_swapped_records_are_rejected,
    opened_keys_are_cached_until_their_record_changes,
    key_name_rules,
    handles_are_validated,
    pointers_flags_and_sizes_are_validated,
    in_place_operation_is_supported,
    enumeration_buffers_are_released,
    handles_do_not_leak,
    concurrent_operations,
    concurrent_create_and_free,
    rsa_import_sign_verify,
    rsa_decryption_keys,
    rsa_public_keys,
    rsa_keys_persist_and_back_up,
    ecc_private_imports,
    aes_known_answers,
    aes_gcm_and_xts_known_answers,
    aes_gcm_lengths_match_host,
    hmac_known_answers,
    builtin_unwrap_key,
    wrapped_imports,
    hkdf_matches_host,
    sp800_108_matches_host,
    derived_keys_agree_and_persist,
    derive_key_parameters_are_validated,
    claims_attest_hsm_keys,
    claims_bind_nonce_subject_and_chain,
    claim_parameters_are_validated,
    mldsa_signatures_verify_in_cng,
    mldsa_mu_in_hsm_with_host_fallback,
    mldsa_keys_persist_and_back_up,
    mldsa_rejects_bad_input,
    mlkem_interoperates_with_cng,
    mlkem_keys_persist_and_back_up,
    mlkem_rejects_bad_input,
);

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use common::Provider;
use common::sha;
use tsra_api::*;
use tsra_crypto::EccPrivateKey;
use tsra_crypto::ExportableKey;
use tsra_crypto::ImportableKey;
use tsra_crypto::PrivateKey;
use tsra_ddi::Ddi as _;
use tsra_ddi::DdiDev as _;
use tsra_ksp::testing;
use windows::Win32::Foundation::NTE_DEVICE_NOT_READY;
use windows::Win32::Foundation::NTE_NOT_SUPPORTED;

const NULL: *const c_void = std::ptr::null();
const LEGACY_REV: HsmApiRev = HsmApiRev { major: 1, minor: 0 };

/// State root shared by the phases of a multi-process test, set only in the
/// child processes that run them.
const PHASE_ROOT: &str = "TSRA_KSP_TEST_PHASE_ROOT";
const REALLOCATION_KEY: &str = "Reallocation ECDSA";
const POWER_CYCLE_KEY: &str = "Power cycle ECDSA";

/// Runs each phase in its own process, which starts its own simulator: a
/// newly allocated partition. The phases share one state root.
fn run_phases(prefix: &str, phases: &[&str]) {
    let root = std::env::temp_dir().join(common::unique_name(prefix));
    let mut args = ddi_sock_server::TestArgs::from_env();
    args.sock = None;
    for &phase in phases {
        let status = Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                phase,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ddi_sock_server::TEST_ARGS_ENV, args.to_string())
            .env_remove(tsra_ddi::DDI_ARGS_ENV)
            .env(PHASE_ROOT, &root)
            .status()
            .expect("run the test binary");
        assert!(status.success(), "{phase} failed");
    }
    let _ = std::fs::remove_dir_all(&root);
}

fn phase_root() -> Option<PathBuf> {
    std::env::var_os(PHASE_ROOT).map(PathBuf::from)
}

/// A cold reset or reallocation gives the partition a new boot key, so the
/// masked owner backup key that the previous incarnation stored no longer
/// unmasks. The provider must initialize the new incarnation from the owner
/// backup key and keep the keys masked before it.
#[test]
fn keys_survive_partition_reallocation() {
    if !ddi_sock_server::autostarted() {
        // Only a power cycle reallocates a hardware partition.
        return;
    }
    run_phases(
        "tsra_ksp_realloc",
        &["reallocation_before", "reallocation_after"],
    );
}

/// An open that stops between initializing a new incarnation's owner backup
/// key and storing its masked key leaves the previous incarnation's masked
/// key stored, which the device can't unmask. The next open must fail
/// without letting the SDK delete the backup keys, so the next reset
/// recovers every key.
#[test]
fn keys_survive_interrupted_initialization() {
    if !ddi_sock_server::autostarted() {
        return;
    }
    run_phases(
        "tsra_ksp_interrupted",
        &[
            "reallocation_before",
            "interrupted_open",
            "reallocation_after",
        ],
    );
}

/// The stored backup keys don't unmask under another owner backup key. An
/// open with one must fail without letting the SDK delete them, so restoring
/// the owner backup key recovers every key.
#[test]
fn keys_survive_a_wrong_owner_backup_key() {
    if !ddi_sock_server::autostarted() {
        return;
    }
    run_phases(
        "tsra_ksp_wrong_obk",
        &[
            "reallocation_before",
            "wrong_owner_backup_key",
            "reallocation_after",
        ],
    );
}

/// A live migration keeps the partition's boot key, so the SDK rejoins the
/// migrated partition under an open provider. A power cycle reallocates the
/// partition instead: the open connection fails, but the backup keys must
/// survive, so reconnecting, as a restarted process does, recovers every key.
#[test]
fn keys_survive_a_power_cycle_under_an_open_provider() {
    if !ddi_sock_server::autostarted() {
        return;
    }
    run_phases("tsra_ksp_power_cycle", &["power_cycle_while_open"]);
}

/// A process keeps its device connection when settings read from the
/// registry change. A changed FIPS policy must still apply to provider
/// handles opened afterwards; handles opened before keep the setting they
/// read.
#[test]
fn fips_setting_applies_to_new_provider_handles() {
    if !ddi_sock_server::autostarted() {
        return;
    }
    run_phases("tsra_ksp_fips_change", &["fips_change"]);
}

#[test]
#[ignore = "phase of the multi-process tests, which run it"]
fn reallocation_before() {
    let Some(root) = phase_root() else {
        return;
    };
    common::legacy_in(&root);
    let p = Provider::open();
    let key = p
        .generate("ECDSA_P256", Some(REALLOCATION_KEY), 0)
        .expect("create");
    let digest = sha(32, b"reallocation");
    let public = key.export("ECCPUBLICBLOB").expect("blob");
    let signature = key.sign(NULL, &digest, 0).expect("sign");
    std::fs::write(root.join("public.bin"), public).expect("save public key");
    std::fs::write(root.join("signature.bin"), signature).expect("save signature");
}

#[test]
#[ignore = "phase of the multi-process tests, which run it"]
fn reallocation_after() {
    let Some(root) = phase_root() else {
        return;
    };
    common::legacy_in(&root);
    let digest = sha(32, b"reallocation");
    let public = std::fs::read(root.join("public.bin")).expect("public key");
    let signature = std::fs::read(root.join("signature.bin")).expect("signature");
    // The first pass initializes the new incarnation; the second, after the
    // connection is dropped, rejoins it with the masked key the first stored.
    for _ in 0..2 {
        let p = Provider::open();
        let key = p
            .open_key(REALLOCATION_KEY, 0)
            .expect("key masked before the reallocation");
        assert_eq!(key.export("ECCPUBLICBLOB").expect("blob"), public);
        key.verify(NULL, &digest, &signature, 0)
            .expect("earlier signature verifies");
        let fresh = key.sign(NULL, &digest, 0).expect("sign");
        key.verify(NULL, &digest, &fresh, 0).expect("verify");
        drop(key);
        drop(p);
        testing::reset_device();
    }
}

#[test]
#[ignore = "phase of the multi-process tests, which run it"]
fn interrupted_open() {
    let Some(root) = phase_root() else {
        return;
    };
    let fixture = common::legacy_in(&root);
    initialize_backup_key_then_fail();
    let resiliency = fixture.state_dir.join("Resiliency");
    let stored = snapshot(&resiliency);
    assert!(
        stored.len() >= 2,
        "the earlier incarnation stored its backup masking key and masked owner backup key"
    );
    let p = Provider::open();
    let opened = p.open_key(REALLOCATION_KEY, 0).err();
    assert_eq!(snapshot(&resiliency), stored, "the backups are kept");
    assert_eq!(opened, Some(NTE_DEVICE_NOT_READY));
}

/// Initializes the partition's owner backup key and then fails, as an open
/// that stops before storing the masked key would: the POTA endorsement
/// doesn't verify, and without resiliency nothing is stored.
fn initialize_backup_key_then_fail() {
    let partition =
        HsmPartitionManager::open_partition(&simulator_path(), LEGACY_REV).expect("open partition");
    let pota = EccPrivateKey::from_bytes(&common::TEST_POTA_PRIVATE_KEY).expect("POTA key");
    let pota_public = pota
        .public_key()
        .expect("POTA public key")
        .to_vec()
        .expect("DER");
    let result = partition.init(
        HsmCredentials::new(&[1u8; 16], &[2u8; 16]),
        None,
        None,
        HsmOwnerBackupKeyConfig::new(
            HsmOwnerBackupKeySource::Caller,
            HsmOwnerBackupKey::from_obk(&common::TEST_OBK),
        ),
        HsmPotaEndorsement::new(
            HsmPotaEndorsementSource::Caller,
            Some(HsmPotaEndorsementData::new(&[0x5a; 96], &pota_public)),
        ),
        None,
    );
    assert_eq!(result.err(), Some(HsmError::EccVerifyFailed));
}

#[test]
#[ignore = "phase of the multi-process tests, which run it"]
fn wrong_owner_backup_key() {
    let Some(root) = phase_root() else {
        return;
    };
    let fixture = common::legacy_in_with_obk(&root, &[0xa5; 48]);
    let resiliency = fixture.state_dir.join("Resiliency");
    let stored = snapshot(&resiliency);
    let p = Provider::open();
    let opened = p.open_key(REALLOCATION_KEY, 0).err();
    assert_eq!(snapshot(&resiliency), stored, "the backups are kept");
    assert_eq!(opened, Some(NTE_DEVICE_NOT_READY));
}

#[test]
#[ignore = "phase of the multi-process tests, which run it"]
fn power_cycle_while_open() {
    let Some(root) = phase_root() else {
        return;
    };
    let fixture = common::legacy_in(&root);
    let digest = sha(32, b"power cycle");
    let p = Provider::open();
    let key = p
        .generate("ECDSA_P256", Some(POWER_CYCLE_KEY), 0)
        .expect("create");
    let signature = key.sign(NULL, &digest, 0).expect("sign");

    simulator().erase().expect("live migration (NSSR)");
    let migrated = key
        .sign(NULL, &digest, 0)
        .expect("sign after a live migration");
    key.verify(NULL, &digest, &migrated, 0).expect("verify");

    let resiliency = fixture.state_dir.join("Resiliency");
    let stored = snapshot(&resiliency);
    match simulator() {
        tsra_ddi::TsraDdiDev::Sock(dev) => dev.factory_reset().expect("power cycle"),
        _ => panic!("only the simulator can be power-cycled"),
    }
    // The simulator rejects the lost session, which the SDK doesn't retry,
    // and the provider doesn't reconnect yet.
    let signed = key.sign(NULL, &digest, 0);
    assert_eq!(snapshot(&resiliency), stored, "the backups are kept");
    assert!(signed.is_err(), "the open connection is lost");

    drop(key);
    drop(p);
    testing::reset_device();
    let p = Provider::open();
    let key = p
        .open_key(POWER_CYCLE_KEY, 0)
        .expect("key masked before the power cycle");
    key.verify(NULL, &digest, &signature, 0)
        .expect("earlier signature verifies");
    let fresh = key.sign(NULL, &digest, 0).expect("sign");
    key.verify(NULL, &digest, &fresh, 0).expect("verify");
}

#[test]
#[ignore = "phase of the multi-process tests, which run it"]
fn fips_change() {
    let Some(root) = phase_root() else {
        return;
    };
    common::legacy_in(&root);
    let sha1 = sha(20, b"fips change");
    let before = Provider::open();
    let key = before.generate("ECDSA_P256", None, 0).expect("create");
    key.sign(NULL, &sha1, 0)
        .expect("outside the FIPS policy, legacy partitions sign SHA-1 digests");

    testing::set_fips(true);
    let after = Provider::open();
    let fips_key = after.generate("ECDSA_P256", None, 0).expect("create");
    assert_eq!(fips_key.sign(NULL, &sha1, 0).err(), Some(NTE_NOT_SUPPORTED));
    key.sign(NULL, &sha1, 0)
        .expect("a handle opened before the change keeps its setting");
}

/// The simulator's device, to migrate or power-cycle its partition.
fn simulator() -> tsra_ddi::TsraDdiDev {
    tsra_ddi::TsraDdi::default()
        .open_dev(&simulator_path())
        .expect("open device")
}

fn simulator_path() -> String {
    HsmPartitionManager::partition_info_list()
        .into_iter()
        .next()
        .expect("simulator partition")
        .path
}

/// The files in `dir` and their contents.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    std::fs::read_dir(dir)
        .expect("resiliency directory")
        .map(|entry| {
            let path = entry.expect("directory entry").path();
            let data = std::fs::read(&path).expect("read entry");
            (path, data)
        })
        .collect()
}
