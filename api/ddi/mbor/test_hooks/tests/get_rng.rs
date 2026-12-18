// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the `TestAction::GetRng` FIPS-validation hook.
//!
//! These require firmware built with `fips_validation_hooks`;
//! [`common::has_test_capabilities`] checks it first, on the setup session,
//! and skips the case otherwise.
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

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_get_rng_invalid_session() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let resp = helper_get_rng(dev, Some(session_id ^ 1), Some(selected_api_rev()), 32);
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(
                    DdiStatus::FileHandleSessionIdDoesNotMatch
                ))
            ));
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_get_rng_no_session() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let resp = helper_get_rng(dev, None, Some(selected_api_rev()), 32);
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(
                    DdiStatus::FileHandleSessionIdDoesNotMatch
                ))
            ));
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_get_rng_smaller_than_max() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            validate_random_output(dev, session_id, 32);
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_get_rng_equal_to_max() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            validate_random_output(dev, session_id, 64);
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_get_rng_greater_than_max() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let resp = helper_get_rng(dev, Some(session_id), Some(selected_api_rev()), 65);
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(DdiStatus::InvalidArg))
            ));
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_get_rng_boundary_lengths() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            for rng_len in [0, 1, 3, 63] {
                retrieve_random(dev, session_id, rng_len);
            }
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_get_rng_max_u8_rejected() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let resp = helper_get_rng(dev, Some(session_id), Some(selected_api_rev()), u8::MAX);
            assert!(matches!(
                resp,
                Err(DdiError::DdiStatus(DdiStatus::InvalidArg))
            ));
        },
    );
}
