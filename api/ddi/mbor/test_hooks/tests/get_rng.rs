// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the `TestAction::GetRng` FIPS-validation hook.
//!
//! These require a device whose firmware is built with
//! `fips_validation_hooks`; [`common::has_test_capabilities`] checks both
//! before any setup and skips the case otherwise.
//! Random payloads are never printed.

#![allow(clippy::unwrap_used)]

mod common;
#[path = "helper/get_rng.rs"]
mod helper;

use common::*;
use helper::*;
use test_with_tracing::test;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_test_hooks::helper_get_rng;
use tsra_ddi_mbor_test_hooks::TEST_CAP_FIPS_VALIDATION_HOOKS;
use tsra_ddi_mbor_types::DdiStatus;

#[test]
fn test_get_rng_invalid_session() {
    if !has_test_capabilities(TEST_CAP_FIPS_VALIDATION_HOOKS) {
        return;
    }

    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            let resp = helper_get_rng(dev, Some(session_id ^ 1), 32);
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(
                    DdiStatus::FileHandleSessionIdDoesNotMatch
                ))
            ));
        },
    );
}

#[test]
fn test_get_rng_no_session() {
    if !has_test_capabilities(TEST_CAP_FIPS_VALIDATION_HOOKS) {
        return;
    }

    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, _session_id| {
            let resp = helper_get_rng(dev, None, 32);
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(
                    DdiStatus::FileHandleSessionIdDoesNotMatch
                ))
            ));
        },
    );
}

#[test]
fn test_get_rng_smaller_than_max() {
    if !has_test_capabilities(TEST_CAP_FIPS_VALIDATION_HOOKS) {
        return;
    }

    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            validate_random_output(dev, session_id, 32);
        },
    );
}

#[test]
fn test_get_rng_equal_to_max() {
    if !has_test_capabilities(TEST_CAP_FIPS_VALIDATION_HOOKS) {
        return;
    }

    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            validate_random_output(dev, session_id, 64);
        },
    );
}

#[test]
fn test_get_rng_greater_than_max() {
    if !has_test_capabilities(TEST_CAP_FIPS_VALIDATION_HOOKS) {
        return;
    }

    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            let resp = helper_get_rng(dev, Some(session_id), 65);
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(DdiStatus::InvalidArg))
            ));
        },
    );
}

#[test]
fn test_get_rng_boundary_lengths() {
    if !has_test_capabilities(TEST_CAP_FIPS_VALIDATION_HOOKS) {
        return;
    }

    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            for rng_len in [0, 1, 3, 63] {
                retrieve_random(dev, session_id, rng_len);
            }
        },
    );
}

#[test]
fn test_get_rng_max_u8_rejected() {
    if !has_test_capabilities(TEST_CAP_FIPS_VALIDATION_HOOKS) {
        return;
    }

    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            let resp = helper_get_rng(dev, Some(session_id), u8::MAX);
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(DdiStatus::InvalidArg))
            ));
        },
    );
}
