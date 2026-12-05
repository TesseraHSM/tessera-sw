// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The provider suite against an EX partition under the FIPS policy: every
//! approved operation works as in `ex`, and the policy's refusals are
//! checked where a case meets one.

#![cfg(windows)]

mod common;

common::suite::mode_suite!(common::fips;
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
