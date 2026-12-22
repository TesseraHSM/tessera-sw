// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Suite-private helpers for the `RawKeyImport` integration tests.

use tsra_ddi::Ddi;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_test_hooks::helper_get_priv_key;
use tsra_ddi_mbor_test_hooks::helper_raw_key_import;
use tsra_ddi_mbor_types::DdiKeyAvailability;
use tsra_ddi_mbor_types::DdiKeyType;
use tsra_ddi_mbor_types::DdiKeyUsage;
use tsra_ddi_mbor_types::DdiStatus;

use crate::common::*;

pub(super) fn import_and_verify(
    dev: &mut <DdiTest as Ddi>::Dev,
    session_id: u16,
    raw_key: &[u8],
    key_type: DdiKeyType,
    usage: DdiKeyUsage,
) {
    let properties = helper_key_properties(usage, DdiKeyAvailability::App);
    let resp = helper_raw_key_import(
        dev,
        Some(session_id),
        Some(selected_api_rev()),
        raw_key,
        key_type,
        properties,
    );

    let resp = resp.unwrap().data;
    assert_ne!(resp.key_id, 0);
    assert!(!resp.masked_key.is_empty());
    let stored = helper_get_priv_key(dev, Some(session_id), Some(selected_api_rev()), resp.key_id)
        .unwrap()
        .data;
    assert_eq!(stored.key_kind, normalized_key_type(key_type));
    assert_eq!(stored.key_data.as_slice(), raw_key);
}

fn normalized_key_type(key_type: DdiKeyType) -> DdiKeyType {
    match key_type {
        DdiKeyType::HmacSha256 => DdiKeyType::VarHmac256,
        DdiKeyType::HmacSha384 => DdiKeyType::VarHmac384,
        DdiKeyType::HmacSha512 => DdiKeyType::VarHmac512,
        _ => key_type,
    }
}

/// Generates an RSA-2048 private key in the Uno vault layout that
/// `RawKeyImport` takes: `d ‖ n ‖ e`, each little-endian, with a 4-byte `e`.
///
/// It must be a real key, because the firmware runs the unwrapping key's
/// pairwise consistency test before it stores the key.
pub(super) fn rsa2k_private_key() -> Vec<u8> {
    let parts = RsaParts::generate(256);
    let mut key: Vec<u8> = parts.d.iter().rev().copied().collect();
    key.extend(parts.n.iter().rev());
    key.extend(parts.e.iter().rev());
    key
}

pub(super) fn expect_import_error(
    dev: &mut <DdiTest as Ddi>::Dev,
    session_id: u16,
    key_type: DdiKeyType,
    usage: DdiKeyUsage,
    availability: DdiKeyAvailability,
    expected: DdiStatus,
) {
    let key = [0x5au8; 32];
    let properties = helper_key_properties(usage, availability);
    let resp = helper_raw_key_import(
        dev,
        Some(session_id),
        Some(selected_api_rev()),
        &key,
        key_type,
        properties,
    );
    assert!(matches!(resp, Err(DdiError::DdiStatus(status)) if status == expected));
}

pub(super) fn expect_rsa2k_import_error(
    dev: &mut <DdiTest as Ddi>::Dev,
    session_id: u16,
    usage: DdiKeyUsage,
    expected: DdiStatus,
) {
    let key = rsa2k_private_key();
    let properties = helper_key_properties(usage, DdiKeyAvailability::App);
    let resp = helper_raw_key_import(
        dev,
        Some(session_id),
        Some(selected_api_rev()),
        &key,
        DdiKeyType::Rsa2kPrivate,
        properties,
    );
    assert!(matches!(resp, Err(DdiError::DdiStatus(status)) if status == expected));
}
