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

use std::ffi::c_void;
use std::path::PathBuf;
use std::process::Command;

use common::Provider;
use common::sha;
use tsra_ksp::testing;

const NULL: *const c_void = std::ptr::null();

/// State root shared by the halves of `keys_survive_partition_reallocation`,
/// set only in the child processes that run them.
const REALLOCATION_ROOT: &str = "TSRA_KSP_TEST_REALLOCATION_ROOT";
const REALLOCATION_KEY: &str = "Reallocation ECDSA";

/// A cold reset or reallocation gives the partition a new boot key, so the
/// masked owner backup key that the previous incarnation stored no longer
/// unmasks. The provider must initialize the new incarnation from the owner
/// backup key and keep the keys masked before it. Each half runs in its own
/// process, which starts its own simulator: a newly allocated partition.
#[test]
fn keys_survive_partition_reallocation() {
    if !ddi_sock_server::autostarted() {
        // Only a power cycle reallocates a hardware partition.
        return;
    }
    let root = std::env::temp_dir().join(common::unique_name("tsra_ksp_realloc"));
    let mut args = ddi_sock_server::TestArgs::from_env();
    args.sock = None;
    for half in ["reallocation_before", "reallocation_after"] {
        let status = Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                half,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ddi_sock_server::TEST_ARGS_ENV, args.to_string())
            .env_remove(tsra_ddi::DDI_ARGS_ENV)
            .env(REALLOCATION_ROOT, &root)
            .status()
            .expect("run the test binary");
        assert!(status.success(), "{half} failed");
    }
    let _ = std::fs::remove_dir_all(&root);
}

fn reallocation_root() -> Option<PathBuf> {
    std::env::var_os(REALLOCATION_ROOT).map(PathBuf::from)
}

#[test]
#[ignore = "half of keys_survive_partition_reallocation, which runs it"]
fn reallocation_before() {
    let Some(root) = reallocation_root() else {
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
#[ignore = "half of keys_survive_partition_reallocation, which runs it"]
fn reallocation_after() {
    let Some(root) = reallocation_root() else {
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
